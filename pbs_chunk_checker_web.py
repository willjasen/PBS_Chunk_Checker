#!/usr/bin/env python3

"""
PBS_Chunk_Checker web service — run the chunk checker on a schedule and
serve an overall status page for every datastore on a Proxmox Backup Server.

The service reuses the helpers in ``pbs_chunk_checker.py`` (datastore lookup,
backup group discovery, index inspection via ``proxmox-backup-debug``, chunk
path resolution) and adds:

- a background scanner that walks each datastore once per interval,
- a datastore-wide view (deduplicated size, logical size, dedup factor,
  missing chunks, unreadable index files, stale backup groups),
- per backup group details (referenced size and the size only that group uses),
- an HTML status page, a JSON API and a Prometheus metrics endpoint.

Like the checker itself it depends only on Python's standard library and the
PBS CLI tools installed on the host.
"""

from __future__ import annotations

__version__ = "0.1.0"

import argparse
import concurrent.futures as futures
import html
import json
import os
import pickle
import re
import shutil
import signal
import subprocess
import sys
import ssl
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import pbs_chunk_checker as pcc

STATUS_OK = "ok"
STATUS_WARNING = "warning"
STATUS_CRITICAL = "critical"
STATUS_UNKNOWN = "unknown"
_STATUS_RANK = {STATUS_OK: 0, STATUS_UNKNOWN: 1, STATUS_WARNING: 2, STATUS_CRITICAL: 3}


def worst_status(*statuses: str) -> str:
    """Return the most severe status of the given ones."""
    return max(statuses, key=lambda s: _STATUS_RANK.get(s, 1)) if statuses else STATUS_UNKNOWN


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def log(msg: str) -> None:
    sys.stderr.write(f"[{utc_now_iso()}] {msg}\n")
    sys.stderr.flush()


# =============================================================================
# Configuration
# =============================================================================

@dataclass
class Config:
    listen: str = "0.0.0.0"
    port: int = 8099
    interval_hours: float = 24.0
    datastores: List[str] = field(default_factory=list)  # empty = all
    threads: int = min(32, (os.cpu_count() or 2) * 2)
    state_dir: str = "/var/lib/pbs-chunk-checker-web"
    stale_hours: float = 48.0
    disk_warn_pct: float = 85.0
    disk_crit_pct: float = 95.0
    allow_manual_scan: bool = True
    scan_on_start: bool = True


def env_default(name: str, default: Any) -> Any:
    raw = os.environ.get(f"PBS_CC_WEB_{name}")
    if raw is None:
        return default
    if isinstance(default, bool):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(raw)
    if isinstance(default, float):
        return float(raw)
    if isinstance(default, list):
        return [x.strip() for x in raw.split(",") if x.strip()]
    return raw


def parse_args(argv: Optional[List[str]] = None) -> Config:
    d = Config()
    p = argparse.ArgumentParser(
        description="Serve a status page for PBS datastores using PBS_Chunk_Checker.",
        epilog="Every option can also be set with an environment variable "
        "PBS_CC_WEB_<NAME>, e.g. PBS_CC_WEB_PORT=8099.",
    )
    p.add_argument("--listen", default=env_default("LISTEN", d.listen),
                   help="Address to bind (default: %(default)s)")
    p.add_argument("--port", type=int, default=env_default("PORT", d.port),
                   help="TCP port (default: %(default)s)")
    p.add_argument("--interval-hours", type=float,
                   default=env_default("INTERVAL_HOURS", d.interval_hours),
                   help="Hours between scans; 0 disables scheduled scans (default: %(default)s)")
    p.add_argument("--datastore", action="append", dest="datastores",
                   default=None,
                   help="Datastore to scan (repeatable). Default: all datastores")
    p.add_argument("--threads", type=int, default=env_default("THREADS", d.threads),
                   help="Parallel workers for index parsing and chunk stats (default: %(default)s)")
    p.add_argument("--state-dir", default=env_default("STATE_DIR", d.state_dir),
                   help="Where the last scan result is stored (default: %(default)s)")
    p.add_argument("--stale-hours", type=float,
                   default=env_default("STALE_HOURS", d.stale_hours),
                   help="Flag a backup group whose newest snapshot is older than this (default: %(default)s)")
    p.add_argument("--disk-warn-pct", type=float,
                   default=env_default("DISK_WARN_PCT", d.disk_warn_pct))
    p.add_argument("--disk-crit-pct", type=float,
                   default=env_default("DISK_CRIT_PCT", d.disk_crit_pct))
    p.add_argument("--no-manual-scan", action="store_true",
                   default=not env_default("ALLOW_MANUAL_SCAN", d.allow_manual_scan),
                   help="Hide the 'Scan now' button and reject POST /api/scan")
    p.add_argument("--no-scan-on-start", action="store_true",
                   default=not env_default("SCAN_ON_START", d.scan_on_start),
                   help="Do not scan at startup even if the last result is due")
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {__version__} (checker {pcc.__version__})")
    a = p.parse_args(argv)
    datastores = a.datastores if a.datastores else env_default("DATASTORES", [])
    return Config(
        listen=a.listen,
        port=a.port,
        interval_hours=a.interval_hours,
        datastores=datastores,
        threads=max(1, a.threads),
        state_dir=a.state_dir,
        stale_hours=a.stale_hours,
        disk_warn_pct=a.disk_warn_pct,
        disk_crit_pct=a.disk_crit_pct,
        allow_manual_scan=not a.no_manual_scan,
        scan_on_start=not a.no_scan_on_start,
    )


# =============================================================================
# Scanner
# =============================================================================

def inspect_index(index_file: str) -> Tuple[Set[str], Optional[str]]:
    """Return (digests, error) for one index file.

    Same commands and parsers as ``pcc.extract_chunks_from_file`` but reports
    failures to the caller instead of only printing them, so the status page
    can count unreadable index files.
    """
    last_err = None
    for fmt in ("json", "text"):
        try:
            cp = pcc.run_cmd(
                ["proxmox-backup-debug", "inspect", "file", "--output-format", fmt, index_file],
                check=False,
                timeout=pcc.COMMAND_TIMEOUTS["debug_inspect"],
            )
        except subprocess.TimeoutExpired:
            last_err = f"inspect timed out ({fmt})"
            continue
        if cp.returncode != 0:
            last_err = (cp.stderr or cp.stdout or f"exit code {cp.returncode}").strip()
            continue
        if fmt == "json":
            parsed = pcc._parse_chunks_from_json(cp.stdout or "")
            if parsed is not None:
                return parsed, None
            last_err = "unparseable JSON output"
            continue
        return pcc._parse_chunks_from_text(cp.stdout or ""), None
    return set(), last_err or "unknown error"


API_TOKEN_FILE = os.environ.get("PBS_CC_WEB_API_TOKEN_FILE", "/etc/pbs-chunk-checker/api-token")


def first_line(text: str, limit: int = 120) -> str:
    stripped = (text or "").strip()
    return stripped.splitlines()[0][:limit] if stripped else ""


def fetch_group_comments_cli(datastore: str, namespaces: Set[str]) -> Dict[Tuple[str, str, str], str]:
    """First line of each backup group's comment, from PBS's own group list.

    Uses the same ``proxmox-backup-debug api get`` call as the rest of the tool, so no
    token is needed. Returns an empty mapping when the call fails."""
    out: Dict[Tuple[str, str, str], str] = {}
    for ns in sorted(namespaces):
        cmd = ["proxmox-backup-debug", "api", "get", f"/admin/datastore/{datastore}/groups"]
        if ns:
            cmd += ["--ns", ns]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            rows = json.loads(proc.stdout or "[]")
        except Exception as exc:  # the description is optional; never fail the scan over it
            log(f"Could not read group comments for {datastore} ns={ns or 'root'}: {exc}")
            continue
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = (ns, row.get("backup-type", ""), str(row.get("backup-id", "")))
            out[key] = first_line(row.get("comment") or "")
    return out


def fetch_group_comments(datastore: str, namespaces: Set[str]) -> Dict[Tuple[str, str, str], str]:
    """First line of the newest snapshot's comment for each backup group, read from the local PBS API.

    Returns an empty mapping when no API token file is configured."""
    try:
        token = Path(API_TOKEN_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the local API certificate is self-signed
    out: Dict[Tuple[str, str, str], str] = {}
    for ns in sorted(namespaces):
        url = f"https://127.0.0.1:8007/api2/json/admin/datastore/{urllib.parse.quote(datastore)}/snapshots"
        if ns:
            url += "?" + urllib.parse.urlencode({"ns": ns})
        req = urllib.request.Request(url, headers={"Authorization": token})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=120) as resp:
                rows = json.load(resp).get("data", [])
        except Exception as exc:  # the description is optional; never fail the scan over it
            log(f"Could not read snapshot comments for {datastore} ns={ns or 'root'}: {exc}")
            continue
        newest: Dict[Tuple[str, str, str], Tuple[Any, str]] = {}
        for s in rows:
            key = (ns, s.get("backup-type", ""), str(s.get("backup-id", "")))
            when = s.get("backup-time", 0)
            if key not in newest or when > newest[key][0]:
                newest[key] = (when, first_line(s.get("comment") or ""))
        for key, (_, comment) in newest.items():
            out[key] = comment
    return out


def read_group_notes(group_path: Path) -> str:
    """The free-text notes stored with a backup group, if any (first line, shortened)."""
    try:
        text = (group_path / "notes").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    line = text.splitlines()[0] if text else ""
    return line[:120]


def snapshot_epoch(name: str) -> float:
    """Unix time of a PBS snapshot directory name (UTC, e.g. 2026-03-29T23:38:38Z).

    ``pcc._parse_snapshot_name`` parses the same names but as local time, which
    is fine for sorting and wrong for ages, so it is only the fallback.
    """
    try:
        return datetime.strptime(name, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return pcc._parse_snapshot_name(name)[1]


def snapshot_dirs(group_path: Path) -> List[Path]:
    try:
        return sorted(p for p in group_path.iterdir() if p.is_dir() and not p.name.startswith("."))
    except OSError:
        return []


class ScanCancelled(Exception):
    """Raised inside a scan when a stop was requested between backup groups."""


class Progress:
    """Thread-safe progress shared between the scanner and the web handlers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: Dict[str, Any] = {"running": False}
        self._partial: Optional[Dict[str, Any]] = None
        self._cancel = threading.Event()
        self.group_saved: Optional[Callable[[], None]] = None

    def request_cancel(self) -> None:
        self._cancel.set()
        self.update(cancelling=True)

    def cancel_requested(self) -> bool:
        return self._cancel.is_set()

    def clear_cancel(self) -> None:
        self._cancel.clear()

    def set_partial(self, result: Optional[Dict[str, Any]]) -> None:
        """The datastore result being built right now (groups so far), for the live page."""
        with self._lock:
            self._partial = result

    def partial(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._partial, groups=list(self._partial.get("groups", []))) if self._partial else None

    def update(self, **kw: Any) -> None:
        with self._lock:
            self._data.update(kw)
            if "phase" in kw:
                self._data["phase_started"] = time.time()

    def reset(self, **kw: Any) -> None:
        with self._lock:
            self._data = dict(kw)

    def add_completed(self, group: Dict[str, Any]) -> None:
        """Record a finished backup group so the web page can show it live."""
        entry = {
            "label": group["label"],
            "status": group["status"],
            "referenced": fmt_bytes(group.get("referenced_bytes")),
            "stale": group.get("stale", False),
            "missing_chunks": group.get("missing_chunks", 0),
        }
        with self._lock:
            self._data.setdefault("completed", []).append(entry)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            data = dict(self._data)
        if "phase_started" in data:
            elapsed = time.time() - data["phase_started"]
            data["phase_elapsed"] = fmt_duration(elapsed)
            # Estimated time left, from the rate so far in this stage (chunks already
            # known from earlier groups are not counted, they take no time).
            if data.get("phase") == "chunks" and "chunk_total" in data:
                done = data.get("chunk_done", 0) - data.get("chunk_known", 0)
                left = data["chunk_total"] - data.get("chunk_done", 0)
            elif data.get("phase") == "indexes" and data.get("index_total"):
                done = data.get("index_done", 0)
                left = data["index_total"] - done
            else:
                done, left = 0, 0
            if done > 0 and left > 0 and elapsed > 0:
                data["phase_eta"] = fmt_duration(left * elapsed / done)
        return data


OWNER_BITS = 24
OWNER_MASK = (1 << OWNER_BITS) - 1


def file_stamp(path: str) -> Tuple[int, int]:
    """Size and mtime of a file; (-1, -1) if it cannot be read."""
    try:
        st = os.stat(path)
        return st.st_size, st.st_mtime_ns
    except OSError:
        return -1, -1


def scan_datastore(name: str, cfg: Config, progress: Progress,
                   group_cache: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Scan one datastore and return its result dictionary."""
    started = time.time()
    progress.update(completed=[])
    result: Dict[str, Any] = {
        "name": name,
        "started_at": utc_now_iso(),
        "status": STATUS_UNKNOWN,
        "problems": [],
        "groups": [],
    }

    # get_datastore_path() exits the process on failure; contain that here.
    try:
        ds_path = Path(pcc.get_datastore_path(name)).resolve()
    except SystemExit:
        result["status"] = STATUS_CRITICAL
        result["problems"].append(f"Could not resolve the path of datastore '{name}'.")
        return result
    result["path"] = str(ds_path)
    chunks_root = ds_path / ".chunks"
    if not chunks_root.is_dir():
        result["status"] = STATUS_CRITICAL
        result["problems"].append(f"Chunk store not found at {chunks_root}.")
        return result

    try:
        du = shutil.disk_usage(ds_path)
        result["disk"] = {"total": du.total, "used": du.used, "free": du.free,
                          "used_pct": round(du.used / du.total * 100.0, 2) if du.total else 0.0}
    except OSError as exc:
        result["problems"].append(f"Could not read filesystem usage: {exc}")

    groups = pcc.discover_guest_paths(ds_path)
    group_namespaces: Set[str] = set()
    for gpath in groups:
        group_namespaces.add((pcc._extract_guest_location(ds_path, gpath) or ("", "", ""))[0])
    comments = fetch_group_comments_cli(name, group_namespaces)
    for key, text in fetch_group_comments(name, group_namespaces).items():
        comments.setdefault(key, text)
    # digest (32 raw bytes) -> (size << OWNER_BITS) | owner, where owner is the
    # index + 1 of the only group using the chunk, or 0 once a second group uses it.
    # One packed int per chunk keeps memory low on datastores with millions of chunks.
    chunk_map: Dict[bytes, int] = {}
    missing_set: Set[bytes] = set()
    totals = {"index_files": 0, "snapshots": 0, "references": 0, "logical_bytes": 0,
              "index_errors": 0}
    missing_examples: List[str] = []
    error_examples: List[str] = []
    now = time.time()

    def stat_digest(hexd: str) -> Tuple[int, bool]:
        path = pcc.chunk_path_for_digest(str(chunks_root), hexd)
        try:
            return int(path.stat().st_size), False
        except FileNotFoundError:
            return 0, True
        except OSError:
            return 0, True

    with futures.ThreadPoolExecutor(max_workers=cfg.threads) as pool:
        for gi, gpath in enumerate(groups):
            if progress.cancel_requested():
                raise ScanCancelled()
            loc = pcc._extract_guest_location(ds_path, gpath) or ("", gpath.parent.name, gpath.name)
            ns, btype, bid = loc
            label = (f"ns/{ns}/" if ns else "") + f"{btype}/{bid}"
            progress.update(datastore=name, group=label, group_index=gi + 1,
                            group_total=len(groups), phase="indexes", index_done=0, index_total=0)

            snaps = snapshot_dirs(gpath)
            newest_ts = 0.0
            newest_name = None
            for s in snaps:
                ts = snapshot_epoch(s.name)
                if ts > newest_ts:
                    newest_ts, newest_name = ts, s.name

            index_files: List[str] = []
            for s in snaps:
                for f in s.iterdir():
                    if f.name.endswith((".fidx", ".didx")):
                        index_files.append(str(f))

            # A group whose index files are unchanged since the last scan is not read again.
            stamp_sig = tuple((f,) + file_stamp(f) for f in sorted(index_files))
            cached = group_cache.get((name, label)) if group_cache is not None else None
            reuse = cached is not None and cached["sig"] == stamp_sig
            digest_counter: Dict[str, int] = {}
            sizes: Dict[str, Tuple[int, bool]] = {}
            g_errors = 0
            if reuse:
                digest_counter = cached["counter"]
                g_errors = cached["errors"]
                sizes = cached["sizes"]
                progress.update(phase="unchanged")
            else:
                for n, ((digests, err), fpath) in enumerate(
                        zip(pool.map(inspect_index, index_files), index_files), 1):
                    progress.update(index_done=n, index_total=len(index_files))
                    if progress.cancel_requested():
                        raise ScanCancelled()
                    if err:
                        g_errors += 1
                        if len(error_examples) < 20:
                            error_examples.append(f"{fpath}: {err}")
                        continue
                    for d in digests:
                        digest_counter[d] = digest_counter.get(d, 0) + 1

            progress.update(phase="chunks")
            new_digests = []
            for d in digest_counter:
                key = bytes.fromhex(d)
                entry = chunk_map.get(key)
                if entry is None:
                    new_digests.append(d)
                elif entry & OWNER_MASK != gi + 1:
                    chunk_map[key] = entry & ~OWNER_MASK
            to_stat = [d for d in new_digests if d not in sizes]
            stat_map: Dict[str, Tuple[int, bool]] = {}
            if to_stat:
                # Like the CLI: count chunks summed so far and the unique size so far.
                known = len(digest_counter) - len(to_stat)
                to_stat_set = set(to_stat)
                size_so_far = sum(packed >> OWNER_BITS for key, packed in chunk_map.items()
                                  if key.hex() not in to_stat_set)
                stat_futs = {pool.submit(stat_digest, d): d for d in to_stat}
                for k, fut in enumerate(futures.as_completed(stat_futs), 1):
                    if progress.cancel_requested():
                        for pending in stat_futs:
                            pending.cancel()
                        raise ScanCancelled()
                    d = stat_futs[fut]
                    stat_map[d] = fut.result()
                    size_so_far += stat_map[d][0]
                    progress.update(chunk_done=known + k, chunk_total=len(digest_counter),
                                    chunk_known=known, chunk_size=fmt_bytes(size_so_far))
            for d in new_digests:
                size, missing = sizes[d] if d in sizes else stat_map[d]
                chunk_map[bytes.fromhex(d)] = (size << OWNER_BITS) | (gi + 1)
                if missing:
                    missing_set.add(bytes.fromhex(d))
                    if len(missing_examples) < 20:
                        missing_examples.append(str(pcc.chunk_path_for_digest(str(chunks_root), d)))

            referenced = 0
            logical = 0
            for d, count in digest_counter.items():
                size = chunk_map[bytes.fromhex(d)] >> OWNER_BITS
                referenced += size
                logical += size * count
            refs = sum(digest_counter.values())
            g_missing = sum(1 for d in digest_counter if bytes.fromhex(d) in missing_set) if missing_set else 0

            if not reuse and group_cache is not None:
                sizes = {}
                for d in digest_counter:
                    packed = chunk_map[bytes.fromhex(d)]
                    sizes[d] = (packed >> OWNER_BITS, bytes.fromhex(d) in missing_set)
                group_cache[(name, label)] = {"sig": stamp_sig, "counter": digest_counter,
                                              "errors": g_errors, "sizes": sizes}
                if progress.group_saved is not None:
                    progress.group_saved()

            age_h = (now - newest_ts) / 3600.0 if newest_ts else None
            stale = age_h is None or age_h > cfg.stale_hours
            if g_missing:
                g_status = STATUS_CRITICAL
            elif g_errors:
                g_status = STATUS_WARNING
            else:
                g_status = STATUS_OK

            result["groups"].append({
                "label": label,
                "description": comments.get((ns, btype, str(bid))) or read_group_notes(gpath),
                "namespace": ns,
                "type": btype,
                "id": bid,
                "snapshots": len(snaps),
                "newest_snapshot": newest_name,
                "newest_age_hours": round(age_h, 1) if age_h is not None else None,
                "stale": stale,
                "index_files": len(index_files),
                "index_errors": g_errors,
                "unique_chunks": len(digest_counter),
                "references": refs,
                "referenced_bytes": referenced,
                "exclusive_bytes": 0,  # filled in below
                "logical_bytes": logical,
                "missing_chunks": g_missing,
                "status": g_status,
            })
            progress.add_completed(result["groups"][-1])
            progress.set_partial(result)
            totals["index_files"] += len(index_files)
            totals["snapshots"] += len(snaps)
            totals["references"] += refs
            totals["logical_bytes"] += logical
            totals["index_errors"] += g_errors

    exclusive = [0] * len(groups)
    unique_bytes = 0
    for packed in chunk_map.values():
        size = packed >> OWNER_BITS
        unique_bytes += size
        owner = packed & OWNER_MASK
        if owner:
            exclusive[owner - 1] += size
    for gi, g in enumerate(result["groups"]):
        g["exclusive_bytes"] = exclusive[gi]

    totals.update({
        "missing_chunks": len(missing_set),
        "groups": len(groups),
        "unique_chunks": len(chunk_map),
        "unique_bytes": unique_bytes,
        "dedup_factor": round(totals["logical_bytes"] / unique_bytes, 2) if unique_bytes else None,
        "stale_groups": sum(1 for g in result["groups"] if g["stale"]),
    })
    result["totals"] = totals
    result["missing_examples"] = missing_examples
    result["error_examples"] = error_examples

    statuses = [STATUS_OK]
    if totals["missing_chunks"]:
        statuses.append(STATUS_CRITICAL)
        result["problems"].append(
            f"{totals['missing_chunks']} referenced chunk(s) are missing from the chunk store.")
    if totals["index_errors"]:
        statuses.append(STATUS_WARNING)
        result["problems"].append(f"{totals['index_errors']} index file(s) could not be read.")
    if not groups:
        statuses.append(STATUS_WARNING)
        result["problems"].append("No backup groups found.")
    disk = result.get("disk")
    if disk:
        if disk["used_pct"] >= cfg.disk_crit_pct:
            statuses.append(STATUS_CRITICAL)
            result["problems"].append(f"Filesystem is {disk['used_pct']}% full.")
        elif disk["used_pct"] >= cfg.disk_warn_pct:
            statuses.append(STATUS_WARNING)
            result["problems"].append(f"Filesystem is {disk['used_pct']}% full.")
    result["status"] = worst_status(*statuses)
    result["finished_at"] = utc_now_iso()
    result["duration_seconds"] = round(time.time() - started, 1)
    return result


class Scanner:
    """Runs scans in a background thread and keeps the latest result."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.progress = Progress()
        self.progress.group_saved = self._save_cache
        # Per-group results from the last scan, reused while a group's index files are unchanged.
        self.cache_file = Path(cfg.state_dir) / "group_cache.pickle"
        self.group_cache: Dict[Tuple[str, str], Dict[str, Any]] = self._load_cache()
        self._started = time.time()
        self._run_lock = threading.Lock()
        self._result_lock = threading.Lock()
        self._wake = threading.Event()
        self._only: Optional[List[str]] = None  # datastores for the next manual scan, None = all
        self._ds_paths: Dict[str, Optional[str]] = {}
        self._stop = threading.Event()
        self._cancelled_at = 0.0
        self.state_file = Path(cfg.state_dir) / "last_scan.json"
        self.result: Optional[Dict[str, Any]] = self._load()
        self._clear_resolved_chunk_errors()

    def _load_cache(self) -> Dict[Tuple[str, str], Dict[str, Any]]:
        """Per-group results from the last scan, so a restart does not force a full re-read."""
        try:
            with self.cache_file.open("rb") as fh:
                data = pickle.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, pickle.PickleError, EOFError, AttributeError, ValueError):
            return {}

    def _save_cache(self) -> None:
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.cache_file.parent), prefix=".group_cache.")
            with os.fdopen(fd, "wb") as fh:
                pickle.dump(self.group_cache, fh, protocol=pickle.HIGHEST_PROTOCOL)
            os.replace(tmp, self.cache_file)
        except OSError as exc:
            log(f"Could not save group cache: {exc}")

    def _load(self) -> Optional[Dict[str, Any]]:
        try:
            with self.state_file.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, json.JSONDecodeError):
            return None

    def _save(self, data: Dict[str, Any]) -> None:
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.state_file.parent), prefix=".last_scan.")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1)
            os.replace(tmp, self.state_file)
        except OSError as exc:
            log(f"Could not save scan result: {exc}")

    def _clear_resolved_chunk_errors(self) -> None:
        """Drop a stored "chunk store not found" error once the chunk store is there now.

        Only the stale error is removed; a datastore left with no other results shows as
        unknown until it is scanned. The saved result is rewritten so the page matches."""
        data = self.result
        if not data:
            return
        changed = False
        for d in data.get("datastores", []):
            stale = [p for p in d.get("problems", []) if p.startswith("Chunk store not found")]
            if not stale:
                continue
            try:
                path = pcc.get_datastore_path(d["name"])
            except (Exception, SystemExit):
                continue
            if not (Path(path) / ".chunks").is_dir():
                continue
            d["problems"] = [p for p in d.get("problems", []) if not p.startswith("Chunk store not found")]
            if not d["problems"] and not d.get("groups") and not d.get("totals"):
                d["status"] = STATUS_UNKNOWN
            changed = True
            log(f"Cleared stale chunk store error for {d['name']}; chunk store found at {path}")
        if changed:
            data["status"] = worst_status(*(d.get("status", STATUS_UNKNOWN) for d in data.get("datastores", []))) \
                if data.get("datastores") else data.get("status", STATUS_UNKNOWN)
            self._save(data)

    def latest(self) -> Optional[Dict[str, Any]]:
        with self._result_lock:
            return self.result

    def is_running(self) -> bool:
        return self._run_lock.locked()

    def request_scan(self, only: Optional[List[str]] = None) -> bool:
        """Ask the background thread to scan now (only the given datastores, if any).
        Returns False if a scan is already running."""
        if self.is_running():
            return False
        self._only = list(only) if only else None
        self._wake.set()
        return True

    def request_cancel(self) -> bool:
        """Ask the running scan to stop after its current backup group. Returns False if none is running."""
        if not self.is_running():
            return False
        self.progress.request_cancel()
        return True

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _due(self) -> bool:
        if self.cfg.interval_hours <= 0:
            return False
        latest = self.latest()
        has_result = bool(latest and "finished_epoch" in latest)
        # With scan_on_start and no saved result, a scan is due at once.
        if not has_result and self.cfg.scan_on_start:
            return True
        # Count from the last finished scan, or from startup when there is none yet,
        # so a restart never triggers a scan straight away.
        last = latest["finished_epoch"] if has_result else self._started
        # A stopped scan does not count as finished, but it must not make a new one due at once.
        last = max(last, self._cancelled_at)
        return time.time() - last >= self.cfg.interval_hours * 3600

    def loop(self) -> None:
        self._started = time.time()
        first = True
        while not self._stop.is_set():
            manual = self._wake.is_set()
            self._wake.clear()
            if manual or (self._due() and (not first or self.cfg.scan_on_start)):
                only = self._only if manual else None
                self._only = None
                self.run_once(trigger="manual" if manual else "schedule", only=only)
            first = False
            self._wake.wait(timeout=60)

    def run_once(self, trigger: str = "manual", only: Optional[List[str]] = None) -> Dict[str, Any]:
        with self._run_lock:
            started = time.time()
            self.progress.reset(running=True, started_at=utc_now_iso(), trigger=trigger,
                                phase="listing datastores")
            log(f"Scan started ({trigger})")
            self.progress.clear_cancel()
            names = only or self.cfg.datastores or pcc.list_datastores()
            ds_results = []
            cancelled = False
            for i, name in enumerate(names):
                if self.progress.cancel_requested():
                    cancelled = True
                    break
                self.progress.update(datastore=name, datastore_index=i + 1,
                                     datastore_total=len(names))
                try:
                    ds_results.append(scan_datastore(name, self.cfg, self.progress, self.group_cache))
                except ScanCancelled:
                    cancelled = True
                    break
                except Exception as exc:  # keep the service alive on unexpected errors
                    log(f"Scan of datastore {name} failed: {exc!r}")
                    ds_results.append({"name": name, "status": STATUS_CRITICAL,
                                       "problems": [f"Scan failed: {exc}"], "groups": []})
                log(f"Datastore {name}: {ds_results[-1]['status']}")
            if cancelled:
                # Keep the previous saved result; the groups cached so far are reused next time.
                self._cancelled_at = time.time()
                self._save_cache()
                self.progress.set_partial(None)
                self.progress.reset(running=False)
                log("Scan stopped on request; the previous result is kept")
                return {}
            if only:
                rescanned = set(names)
                kept = [d for d in (self.result or {}).get("datastores", []) if d.get("name") not in rescanned]
                ds_results = kept + ds_results
            problems = []
            if not names:
                problems.append("No datastores found (is this a Proxmox Backup Server?).")
            overall = worst_status(*(d["status"] for d in ds_results)) if ds_results else STATUS_UNKNOWN
            data = {
                "service_version": __version__,
                "checker_version": pcc.__version__,
                "hostname": os.uname().nodename,
                "trigger": trigger,
                "started_at": datetime.fromtimestamp(started, timezone.utc).replace(microsecond=0).isoformat(),
                "finished_at": utc_now_iso(),
                "finished_epoch": time.time(),
                "duration_seconds": round(time.time() - started, 1),
                "status": overall,
                "problems": problems,
                "datastores": ds_results,
            }
            with self._result_lock:
                self.result = data
            self._save(data)
            self._save_cache()
            self.progress.set_partial(None)
            self.progress.reset(running=False)
            log(f"Scan finished: {overall} in {data['duration_seconds']}s")
            return data


# =============================================================================
# Rendering
# =============================================================================

def fmt_bytes(n: Optional[int]) -> str:
    if n is None:
        return "–"
    # Put a space between the number and its unit, e.g. "231.8 GiB".
    return re.sub(r"(\d)([KMGTPE]?iB|B)$", r"\1 \2", pcc.human_readable_size(int(n)))


def fmt_duration(sec: Optional[float]) -> str:
    if sec is None:
        return "–"
    return pcc.format_elapsed(float(sec))


def fmt_when(iso: Optional[str]) -> str:
    """'2026-12-21T20:13:19+00:00' -> 'Dec 21, 2026 20:13 UTC'."""
    if not iso:
        return "–"
    try:
        when = datetime.fromisoformat(iso).astimezone()  # the server's local timezone
    except ValueError:
        return iso
    return when.strftime("%b %-d, %Y %-I:%M %p %Z")


def fmt_snapshot(name: Optional[str], age_h: Optional[float]) -> Tuple[str, str]:
    """(relative age, full time) of the newest snapshot, e.g. ('3 hours ago', 'Dec 21, 2026 17:00 UTC')."""
    if not name:
        return "none", ""
    try:
        when = datetime.strptime(name, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone()
        full = when.strftime("%b %-d, %Y %-I:%M %p %Z")
    except ValueError:
        full = name
    if age_h is None:
        return full, full
    if age_h < 1:
        ago = "less than an hour ago"
    elif age_h < 48:
        ago = f"{round(age_h):d} hours ago"
    else:
        ago = f"{round(age_h / 24)} days ago"
    return ago, full


def prometheus_metrics(scanner: Scanner) -> str:
    lines = []
    rank = {STATUS_OK: 0, STATUS_WARNING: 1, STATUS_CRITICAL: 2, STATUS_UNKNOWN: 3}

    def esc(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

    def add(name: str, help_: str, samples: List[Tuple[Dict[str, str], Any]]) -> None:
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} gauge")
        for labels, value in samples:
            if value is None:
                continue
            lab = ",".join(f'{k}="{esc(str(v))}"' for k, v in labels.items())
            lines.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

    data = scanner.latest()
    add("pbs_cc_scan_running", "1 while a scan is in progress", [({}, int(scanner.is_running()))])
    if data:
        add("pbs_cc_status", "Overall status: 0 ok, 1 warning, 2 critical, 3 unknown",
            [({}, rank.get(data["status"], 3))])
        add("pbs_cc_last_scan_timestamp_seconds", "Unix time the last scan finished",
            [({}, round(data.get("finished_epoch", 0)))])
        add("pbs_cc_last_scan_duration_seconds", "Duration of the last scan",
            [({}, data.get("duration_seconds"))])
        dss = data.get("datastores", [])
        add("pbs_cc_datastore_status", "Datastore status: 0 ok, 1 warning, 2 critical, 3 unknown",
            [({"datastore": d["name"]}, rank.get(d["status"], 3)) for d in dss])
        for key, help_ in (
            ("unique_bytes", "Deduplicated bytes of all referenced chunks"),
            ("logical_bytes", "Logical bytes of all index references"),
            ("unique_chunks", "Number of distinct referenced chunks"),
            ("missing_chunks", "Referenced chunks missing from the chunk store"),
            ("index_errors", "Index files that could not be read"),
            ("stale_groups", "Backup groups without a recent snapshot"),
            ("groups", "Backup groups"),
            ("snapshots", "Snapshots"),
        ):
            add(f"pbs_cc_datastore_{key}", help_,
                [({"datastore": d["name"]}, d.get("totals", {}).get(key)) for d in dss])
        add("pbs_cc_group_exclusive_bytes", "Bytes referenced only by this backup group",
            [({"datastore": d["name"], "group": g["label"]}, g["exclusive_bytes"])
             for d in dss for g in d.get("groups", [])])
        add("pbs_cc_group_referenced_bytes", "Deduplicated bytes referenced by this backup group",
            [({"datastore": d["name"], "group": g["label"]}, g["referenced_bytes"])
             for d in dss for g in d.get("groups", [])])
        add("pbs_cc_group_newest_snapshot_age_hours", "Age of the newest snapshot",
            [({"datastore": d["name"], "group": g["label"]}, g["newest_age_hours"])
             for d in dss for g in d.get("groups", [])])
    return "\n".join(lines) + "\n"


PAGE_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#646c7a;--line:#e3e6eb;
--ok:#1f8a4c;--warning:#b7791f;--critical:#c53030;--unknown:#646c7a}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--fg:#e6e9ee;
--muted:#9aa3b2;--line:#2c323c}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;
background:var(--bg);color:var(--fg)}main{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0}h2{font-size:17px;margin:0 0 4px}.muted{color:var(--muted)}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-bottom:16px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;color:#fff;font-weight:600;
font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.b-ok{background:var(--ok)}.b-warning{background:var(--warning)}.b-critical{background:var(--critical)}.b-unknown{background:var(--unknown)}
.hero{display:flex;align-items:center;gap:14px}.hero .badge{font-size:15px;padding:6px 16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin:12px 0}
.tile{border:1px solid var(--line);border-radius:8px;padding:8px 10px}.tile b{display:block;font-size:17px}
.tile span{color:var(--muted);font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left}
th{color:var(--muted);font-weight:600;cursor:pointer;user-select:none;white-space:nowrap}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
td.v-ok{color:#3fb950}td.v-bad{color:#f85149;font-weight:600}
td.tip{position:relative;cursor:help}td.tip:hover::after{content:attr(data-tip);position:absolute;left:0;top:100%;z-index:10;background:#2d333b;color:#e6edf3;border:1px solid #444c56;border-radius:6px;padding:4px 8px;white-space:nowrap;font-size:12px;pointer-events:none}
ul.problems{margin:8px 0;padding-left:20px}button{font:inherit;padding:6px 14px;border-radius:8px;
border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}button:disabled{opacity:.5;cursor:default}
.scan-label{display:flex;justify-content:space-between;align-items:baseline;gap:12px}.scan-eta{margin-left:auto;white-space:nowrap}
.bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin-top:4px}.bar>i{display:block;height:100%;background:var(--fg)}
.ds-head{display:flex;justify-content:space-between;align-items:center;gap:12px}.ds-head h2{margin:0}
details summary{cursor:pointer;color:var(--muted);margin-top:8px}code{font-size:12px}
"""

PAGE_JS = """
var lastP=null;
document.addEventListener('toggle',function(e){if(e.target&&e.target.matches&&e.target.matches('details.completed'))window._detOpen=e.target.open;},true);
function setLive(msg){var s=document.getElementById('live');if(s)s.textContent=msg;}
function initSortable(root){
  root.querySelectorAll('table.sortable').forEach(function(t){
    t.querySelectorAll('th').forEach(function(th,i){th.addEventListener('click',function(){
      var rows=Array.from(t.tBodies[0].rows),asc=th.dataset.dir!=='asc';
      t.querySelectorAll('th').forEach(function(x){delete x.dataset.dir});th.dataset.dir=asc?'asc':'desc';
      rows.sort(function(a,b){var x=a.cells[i].dataset.v||a.cells[i].textContent,y=b.cells[i].dataset.v||b.cells[i].textContent;
        var nx=parseFloat(x),ny=parseFloat(y);var c=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?c:-c});
      rows.forEach(function(r){t.tBodies[0].appendChild(r)});});});});
}
initSortable(document);
document.addEventListener('click',function(e){
  var db=e.target.closest?e.target.closest('.ds-scan'):null;
  if(db&&!db.disabled){db.disabled=true;fetch('api/scan?datastore='+encodeURIComponent(db.dataset.ds),{method:'POST'});return;}
  var b=e.target.closest?e.target.closest('#scan'):null;
  if(b&&!b.disabled){
    if(b.dataset.running==='1'){b.disabled=true;b.textContent='Stopping...';fetch('api/scan/stop',{method:'POST'});}
    else{b.disabled=true;fetch('api/scan',{method:'POST'});}
  }
});
function mixBlueGreen(f){
  var a=[59,130,246],b=[34,197,94];
  var c=a.map(function(v,i){return Math.round(v+(b[i]-v)*f);});
  return 'rgb('+c[0]+','+c[1]+','+c[2]+')';
}
function stageBar(p){
  var done=0,total=0;
  if(p.phase==='indexes'&&p.index_total){done=p.index_done;total=p.index_total;}
  else if(p.phase==='chunks'&&p.chunk_total){done=p.chunk_done;total=p.chunk_total;}
  return total?{done:done,total:total,f:done/total}:null;
}
function stageText(p){
  if(p.phase==='indexes'&&p.index_total){
    var ip=(p.index_done*100/p.index_total).toFixed(2);
    return 'Index '+p.index_done+'/'+p.index_total+' ('+ip+'%) | '+(p.phase_elapsed||'')+(p.phase_eta?' | about '+p.phase_eta+' left':'');}
  if(p.phase==='chunks'&&p.chunk_total){
    var cp=(p.chunk_done*100/p.chunk_total).toFixed(2);
    return 'Chunk '+p.chunk_done+'/'+p.chunk_total+' ('+cp+'%) | Size so far: '+(p.chunk_size||'0 B')+' | '+(p.phase_elapsed||'')+(p.phase_eta?' | about '+p.phase_eta+' left':'');}
  return '';
}
function renderProgress(p){
  lastP=p;
  document.querySelectorAll('.ds-scan').forEach(function(x){x.disabled=!!p.running;});
  var btn=document.getElementById('scan');
  if(btn){
    if(p.running){btn.dataset.running='1';btn.textContent=p.cancelling?'Stopping...':'Stop scan';btn.disabled=!!p.cancelling;}
    else{btn.dataset.running='0';btn.textContent='Scan now';btn.disabled=false;}
  }
  var el=document.getElementById('progress');if(!el)return;
  if(p.running){
    var t='Scanning';if(p.datastore)t+=' '+p.datastore;if(p.group_total)t+=' \\u2014 group '+p.group_index+'/'+p.group_total+' ('+p.group.replace(/^ns\\//,'')+', '+p.phase+')';
    var head=el.querySelector('.scan-line');
    if(!head){el.textContent='';head=document.createElement('div');head.className='scan-line';el.appendChild(head);}
    head.textContent=t;
    var stg=el.querySelector('.scan-stage');
    if(!stg){stg=document.createElement('div');stg.className='scan-stage';head.parentNode.insertBefore(stg,head.nextSibling);}
    stg.textContent='';
    var sb=stageBar(p);
    if(sb){
      var col=mixBlueGreen(sb.f);
      var lab=document.createElement('div');lab.className='scan-label';
      var full=stageText(p),m=full.match(/^(.*?)( \\| about .*)$/);
      lab.style.color=col;
      var lt=document.createElement('span');lt.textContent=m?m[1]:full;lab.appendChild(lt);
      if(m){var et=document.createElement('span');et.className='scan-eta';et.textContent=m[2].slice(3);lab.appendChild(et);}
      var track=document.createElement('div');track.className='bar scan-bar';
      var fill=document.createElement('i');fill.style.width=(sb.f*100).toFixed(2)+'%';fill.style.background=col;
      track.appendChild(fill);
      stg.appendChild(lab);stg.appendChild(track);
    }
    var done=p.completed||[];
    var det=el.querySelector('details.completed');
    if(!det){det=document.createElement('details');det.className='completed';det.open=!!window._detOpen;
      var sm=document.createElement('summary');det.appendChild(sm);
      var ul0=document.createElement('ul');ul0.className='problems';det.appendChild(ul0);
      el.appendChild(det);}
    det.hidden=done.length===0;
    var pctTxt=p.group_total?' of '+p.group_total+' ('+Math.round(done.length*100/p.group_total)+'%)':'';
    det.querySelector('summary').textContent='Completed groups: '+done.length+pctTxt;
    var ul=det.querySelector('ul');ul.textContent='';
    done.slice().reverse().forEach(function(g){var li=document.createElement('li');
      li.textContent=g.label.replace(/^ns\\//,'')+': '+g.status+' ('+g.referenced+' referenced'+(g.stale?', stale':'')+(g.missing_chunks?', '+g.missing_chunks+' missing chunks':'')+')';
      ul.appendChild(li);});
    el.hidden=false;window._wasRunning=true;
  } else {
    el.hidden=true;
    if(window._wasRunning){window._wasRunning=false;refreshResults();}
  }
}
function refreshResults(){
  fetch('./',{cache:'no-store'}).then(function(r){if(!r.ok)throw new Error('HTTP '+r.status);return r.text()}).then(function(h){
    var doc=new DOMParser().parseFromString(h,'text/html');
    var od=document.querySelector('details.completed');if(od)window._detOpen=od.open;
    var nm=doc.querySelector('main'),om=document.querySelector('main');
    if(nm&&om){om.replaceWith(nm);initSortable(document);}
    if(lastP)renderProgress(lastP);
  }).catch(function(){setLive('Could not refresh results; reload the page');});
}
if(window.EventSource){
  var es=new EventSource('api/events');
  es.onmessage=function(e){var p;try{p=JSON.parse(e.data)}catch(x){return}
    renderProgress(p);
    var n=(p.completed||[]).length;
    if(p.running&&n!==window._lastN){window._lastN=n;refreshResults();}
    if(!p.running)window._lastN=-1;};
  es.onerror=function(){setLive('Live updates paused, reconnecting…');};
}
"""


def live_view(data: Optional[Dict[str, Any]], partial: Dict[str, Any]) -> Dict[str, Any]:
    """The last saved result with groups re-scanned so far shown with their new values.

    Groups not yet re-scanned keep their last values, and the last totals stay visible,
    so nothing disappears while a scan runs."""
    base = dict(data) if data else {"status": STATUS_UNKNOWN, "problems": [], "datastores": []}
    base["live"] = True
    old = next((d for d in base.get("datastores", []) if d.get("name") == partial.get("name")), None)
    # Exclusive sizes need the whole datastore, so they stay blank until the scan finishes.
    new_groups = [dict(g, exclusive_bytes=None) for g in partial.get("groups", [])]
    if old:
        done = {g["label"] for g in new_groups}
        kept = [g for g in old.get("groups", []) if g.get("label") not in done]
        rows = dict(old, groups=new_groups + kept, live=True)
    else:
        rows = dict(partial, status=STATUS_UNKNOWN, problems=[], totals={}, live=True, groups=new_groups)
    base["datastores"] = [d for d in base.get("datastores", []) if d.get("name") != partial.get("name")] + [rows]
    return base


def live_disk(scanner: Scanner, name: str) -> Optional[Dict[str, Any]]:
    """Filesystem usage of a datastore read now, so the box shows before any scan."""
    if name not in scanner._ds_paths:
        try:
            scanner._ds_paths[name] = pcc.get_datastore_path(name)
        except (Exception, SystemExit):
            scanner._ds_paths[name] = None
    path = scanner._ds_paths[name]
    if not path:
        return None
    try:
        du = shutil.disk_usage(path)
    except OSError:
        return None
    return {"total": du.total, "used": du.used, "free": du.free,
            "used_pct": round(du.used / du.total * 100.0, 2) if du.total else 0.0}


def configured_path(name: str) -> str:
    """The on-disk path of a configured datastore, or '' if it cannot be resolved."""
    try:
        return str(pcc.get_datastore_path(name))
    except (Exception, SystemExit):  # the checker exits when a datastore cannot be found
        return ""


def disk_color(pct: float) -> str:
    """Green at 0%, yellow at 50%, red at 100% (the fill colour of the disk-used bar)."""
    stops = [(0.0, (34, 197, 94)), (50.0, (234, 179, 8)), (100.0, (239, 68, 68))]
    pct = max(0.0, min(100.0, pct))
    for (p0, c0), (p1, c1) in zip(stops, stops[1:]):
        if pct <= p1:
            f = (pct - p0) / (p1 - p0)
            r, g, b = (round(a + (b_ - a) * f) for a, b_ in zip(c0, c1))
            return f"rgb({r},{g},{b})"
    return "rgb(239,68,68)"


def disk_tile(disk: Dict[str, Any]) -> str:
    e = html.escape
    pct = min(100, disk['used_pct'])
    return (f"<div class='tile'><b style='color:{disk_color(pct)}'>{disk['used_pct']}%</b><span>Disk used · "
            f"{e(fmt_bytes(disk['used']))} of {e(fmt_bytes(disk['total']))}</span>"
            f"<div class='bar'><i style='width:{pct}%;background:{disk_color(pct)}'></i></div></div>")


def ds_scan_button(scanner: Scanner, name: str) -> str:
    """A Scan now button for one datastore section (empty when manual scans are disabled)."""
    if not scanner.cfg.allow_manual_scan:
        return ""
    disabled = " disabled" if scanner.is_running() else ""
    return f"<button class='ds-scan' data-ds='{html.escape(name)}'{disabled}>Scan now</button>"


def render_page(scanner: Scanner) -> str:
    e = html.escape
    data = scanner.latest()
    partial = scanner.progress.partial() if scanner.is_running() else None
    if partial:
        data = live_view(data, partial)
    cfg = scanner.cfg
    out: List[str] = []
    w = out.append
    host = e((data or {}).get("hostname") or os.uname().nodename)
    w("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>")
    w("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    w(f"<title>PBS chunk status · {host}</title><style>{PAGE_CSS}</style></head><body><main>")
    w("<header><div><h1>PBS datastore status</h1>")
    w(f"<div class='muted'>{host} · checker {e(pcc.__version__)} · service {e(__version__)}</div></div><div>")
    if cfg.allow_manual_scan:
        running = scanner.is_running()
        w(f"<button id='scan' data-running='{'1' if running else '0'}'>{'Stop scan' if running else 'Scan now'}</button>")
    w("</div></header>")
    w("<div id='progress' class='card muted' hidden></div>")
    w("<div id='live' class='muted'></div>")

    # A saved result only counts as a finished scan if a datastore in it finished
    # (a scan that failed or was stopped before any datastore finished does not).
    if data and not any(d.get("finished_at") for d in data.get("datastores", [])) and not data.get("live"):
        data = None
    if not data:
        w("<div class='card'><div class='hero'><span class='badge b-unknown'>unknown</span>"
          "<div>No scan has finished yet. The first scan runs at startup and can take a long time "
          "on large datastores.</div></div></div>")
    else:
        st = data["status"]
        w(f"<div class='card'><div class='hero'><span class='badge b-{e(st)}'>{e(st)}</span><div>")
        if data.get("live"):
            w("<b>Overall status</b><div class='muted'>Scan in progress: groups appear as they complete")
        else:
            w(f"<b>Overall status</b><div class='muted'>Last scan finished {e(fmt_when(data['finished_at']))} "
              f"(took {e(fmt_duration(data.get('duration_seconds')))}, {e(data.get('trigger', ''))})")
        if cfg.interval_hours > 0:
            w(f" · scans every {cfg.interval_hours:g} h")
        w("</div></div></div>")
        all_problems = list(data.get("problems", []))
        for d in data.get("datastores", []):
            all_problems += [f"{d['name']}: {p}" for p in d.get("problems", [])]
        if all_problems:
            w("<ul class='problems'>" + "".join(f"<li>{e(p)}</li>" for p in all_problems) + "</ul>")
        w("</div>")

        for d in data.get("datastores", []):
            t = d.get("totals", {})
            w(f"<div class='card'><div class='ds-head'><h2>{e(d['name'])} <span class='badge b-{e(d['status'])}'>"
              f"{e(d['status'])}</span></h2>{ds_scan_button(scanner, d['name'])}</div>")
            if d.get("path"):
                took = (f" · scanned in {e(fmt_duration(d['duration_seconds']))}"
                        if d.get("duration_seconds") is not None else "")
                w(f"<div class='muted'><code>{e(d['path'])}</code>{took}</div>")
            tiles = [
                ("Deduplicated size", fmt_bytes(t.get("unique_bytes"))),
                ("Logical size", fmt_bytes(t.get("logical_bytes"))),
                ("Dedup factor", f"{t['dedup_factor']}×" if t.get("dedup_factor") else "–"),
                ("Backup groups", t.get("groups", "–")),
                ("Snapshots", t.get("snapshots", "–")),
                ("Unique chunks", f"{t['unique_chunks']:,}" if "unique_chunks" in t else "–"),
                ("Missing chunks", t.get("missing_chunks", "–")),
                ("Unreadable indexes", t.get("index_errors", "–")),
                ("Stale groups", t.get("stale_groups", "–")),
            ]
            # The disk box comes first and is always shown; the other boxes only once
            # this datastore's first scan has completed.
            disk = d.get("disk") or live_disk(scanner, d["name"])
            w("<div class='tiles'>")
            if disk:
                w(disk_tile(disk))
            if d.get("finished_at"):
                for lab, val in tiles:
                    w(f"<div class='tile'><b>{e(str(val))}</b><span>{e(lab)}</span></div>")
            w("</div>")
            groups = d.get("groups", [])
            if groups:
                w("<table class='sortable'><thead><tr><th>Status</th>"
                  "<th>Description</th><th class='n'>Snapshots</th><th>Newest snapshot</th>"
                  "<th class='n'>Referenced</th><th class='n'>Only this group</th>"
                  "<th class='n'>Missing</th><th class='n'>Index errors</th></tr></thead><tbody>")
                for g in sorted(groups, key=lambda x: -x["referenced_bytes"]):
                    age = g.get("newest_age_hours")
                    age_txt, age_full = fmt_snapshot(g.get("newest_snapshot"), age)
                    w(f"<tr><td data-v='{_STATUS_RANK.get(g['status'], 1)}'>"
                      f"<span class='badge b-{e(g['status'])}'>{e(g['status'])}</span></td>"
                      f"<td class='tip' data-tip='{e(g['label'].removeprefix('ns/'))}'>{e(g.get('description') or '–')}</td>"
                      f"<td class='n'>{g['snapshots']}</td>"
                      f"<td class='tip' data-tip='{e(age_full)}' data-v='{age if age is not None else 1e9}'>{e(age_txt)}</td>"
                      f"<td class='n' data-v='{g['referenced_bytes']}'>{e(fmt_bytes(g['referenced_bytes']))}</td>"
                      f"<td class='n' data-v='{g['exclusive_bytes']}'>{e(fmt_bytes(g['exclusive_bytes']))}</td>"
                      f"<td class='n {'v-ok' if not g['missing_chunks'] else 'v-bad'}'>{g['missing_chunks']}</td>"
                      f"<td class='n {'v-ok' if not g['index_errors'] else 'v-bad'}'>{g['index_errors']}</td></tr>")
                w("</tbody></table>")
            for key, title in (("missing_examples", "Missing chunk files (first 20)"),
                               ("error_examples", "Unreadable index files (first 20)")):
                if d.get(key):
                    w(f"<details><summary>{e(title)}</summary><ul>"
                      + "".join(f"<li><code>{e(x)}</code></li>" for x in d[key]) + "</ul></details>")
            w("</div>")
    # Configured datastores that have no result yet still get a section, so the page
    # shows them on first load and before their first scan.
    shown = {d.get("name") for d in (data or {}).get("datastores", [])}
    for name in cfg.datastores:
        if name not in shown:
            w(f"<div class='card'><div class='ds-head'><h2>{e(name)} <span class='badge b-unknown'>unknown</span></h2>"
              f"{ds_scan_button(scanner, name)}</div>"
              + (f"<div class='muted'><code>{e(path)}</code></div>" if (path := configured_path(name)) else "")
              + (f"<div class='tiles'>{disk_tile(disk)}</div>" if (disk := live_disk(scanner, name)) else "")
              + "<div class='muted'>Not scanned yet.</div></div>")
    w("<div class='muted'>“Referenced” is the deduplicated size of all chunks a group uses "
      "(what PBS_Chunk_Checker reports). “Only this group” is the space that would be freed "
      "after pruning the group and running garbage collection. "
      "JSON: <a href='api/status'>api/status</a> · Prometheus: <a href='metrics'>metrics</a></div>")
    w(f"</main><script>{PAGE_JS}</script></body></html>")
    return "".join(out)


# =============================================================================
# HTTP server
# =============================================================================

def make_handler(scanner: Scanner):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"pbs-chunk-checker-web/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:  # quieter access log
            if os.environ.get("PBS_CC_WEB_ACCESS_LOG"):
                log(f"{self.address_string()} {fmt % args}")

        def _send(self, code: int, body: str, ctype: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, indent=1), "application/json")

        def _stream_progress(self) -> None:
            """Server-sent events: push the scan progress once a second until the client leaves."""
            if self.command == "HEAD":
                self._send(200, "", "text/event-stream")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                while True:
                    payload = json.dumps(scanner.progress.snapshot())
                    self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    time.sleep(1)
            except (BrokenPipeError, ConnectionResetError):
                return

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, render_page(scanner), "text/html; charset=utf-8")
            elif path == "/api/status":
                data = scanner.latest()
                self._json(200, data if data else {"status": STATUS_UNKNOWN, "datastores": []})
            elif path == "/api/progress":
                self._json(200, scanner.progress.snapshot())
            elif path == "/api/events":
                self._stream_progress()
            elif path == "/metrics":
                self._send(200, prometheus_metrics(scanner), "text/plain; version=0.0.4")
            elif path == "/healthz":
                self._send(200, "ok\n", "text/plain")
            else:
                self._send(404, "not found\n", "text/plain")

        def do_POST(self) -> None:
            path, _, query = self.path.partition("?")
            if path == "/api/scan/stop":
                if scanner.request_cancel():
                    self._json(HTTPStatus.ACCEPTED, {"stopping": True})
                else:
                    self._json(HTTPStatus.CONFLICT, {"stopping": False, "error": "no scan running"})
                return
            if path != "/api/scan":
                self._send(404, "not found\n", "text/plain")
                return
            if not scanner.cfg.allow_manual_scan:
                self._json(HTTPStatus.FORBIDDEN, {"error": "manual scans are disabled"})
                return
            params = urllib.parse.parse_qs(query)
            only = None
            if params.get("datastore"):
                name = params["datastore"][0]
                known = set(scanner.cfg.datastores) | {d.get("name") for d in (scanner.latest() or {}).get("datastores", [])}
                if name not in known:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": f"unknown datastore: {name}"})
                    return
                only = [name]
            if scanner.request_scan(only):
                self._json(HTTPStatus.ACCEPTED, {"started": True, "datastores": only or "all"})
            else:
                self._json(HTTPStatus.CONFLICT, {"started": False, "error": "scan already running"})

    return Handler


def main(argv: Optional[List[str]] = None) -> int:
    cfg = parse_args(argv)
    pcc.ensure_required_tools()
    scanner = Scanner(cfg)
    server = ThreadingHTTPServer((cfg.listen, cfg.port), make_handler(scanner))
    server.daemon_threads = True
    worker = threading.Thread(target=scanner.loop, name="scanner", daemon=True)
    worker.start()

    def _shutdown(signum: int, _frame: Any) -> None:
        log(f"Signal {signum} received, shutting down")
        scanner.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    log(f"Listening on http://{cfg.listen}:{cfg.port}/ (datastores: "
        f"{', '.join(cfg.datastores) or 'all'}, interval {cfg.interval_hours:g} h)")
    server.serve_forever()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
