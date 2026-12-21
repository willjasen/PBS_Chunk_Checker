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
import gzip
import html
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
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


_GROUP_COMMENTS: Dict[Tuple[str, str], Dict[Tuple[str, str], str]] = {}
# index file path -> (mtime_ns, size, digests). PBS index files are written once and
# not changed afterwards, so an unchanged file is never inspected twice.
_INDEX_CACHE: Dict[str, Tuple[int, int, Set[str]]] = {}


def load_index_cache(path: Path) -> None:
    """Load the saved index cache, so a restart does not inspect every file again."""
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return
    for f, (mtime_ns, size, digests) in data.items():
        _INDEX_CACHE[f] = (int(mtime_ns), int(size), set(digests))


def save_index_cache(path: Path) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {f: [mt, sz, sorted(d)] for f, (mt, sz, d) in list(_INDEX_CACHE.items())}
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, path)
    except OSError as exc:
        log(f"Could not save the index cache: {exc}")


def inspect_indexes_cached(
    pool: futures.ThreadPoolExecutor, index_files: List[str]
) -> Dict[str, Tuple[Set[str], Optional[str], bool]]:
    """Return {path: (digests, error, from_cache)} for the given index files."""
    out: Dict[str, Tuple[Set[str], Optional[str], bool]] = {}
    todo: List[Tuple[str, int, int]] = []
    for f in index_files:
        try:
            st = os.stat(f)
        except OSError as exc:
            out[f] = (set(), str(exc), False)
            continue
        hit = _INDEX_CACHE.get(f)
        if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
            out[f] = (hit[2], None, True)
        else:
            todo.append((f, st.st_mtime_ns, st.st_size))
    results = pool.map(inspect_index, [t[0] for t in todo])
    for (f, mtime_ns, size), (digests, err) in zip(todo, results):
        out[f] = (digests, err, False)
        if err is None:
            _INDEX_CACHE[f] = (mtime_ns, size, digests)
    return out


def first_line(text: Any) -> str:
    """First non-empty line of a comment, as the PBS interface shows it in the list."""
    for line in str(text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def group_comments(datastore: str, namespace: str) -> Dict[Tuple[str, str], str]:
    """Map (backup type, backup id) to the group comment for one namespace (cached).

    The comment is the one PBS shows for the backup group itself, so this uses
    the groups API rather than the snapshot list. Best effort: empty on error.
    """
    key = (datastore, namespace)
    if key in _GROUP_COMMENTS:
        return _GROUP_COMMENTS[key]
    cmd = ["proxmox-backup-debug", "api", "get", f"/admin/datastore/{datastore}/groups",
           "--output-format", "json"]
    if namespace:
        cmd += ["--ns", namespace]
    result: Dict[Tuple[str, str], str] = {}
    try:
        cp = pcc.run_cmd(cmd, check=False, timeout=pcc.COMMAND_TIMEOUTS.get("debug_snapshots"))
        payload: Any = json.loads(cp.stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        payload = []
    items = payload.get("data") if isinstance(payload, dict) else payload
    for item in items or []:
        if isinstance(item, dict):
            result[(str(item.get("backup-type", "")), str(item.get("backup-id", "")))] = \
                first_line(item.get("comment"))
    _GROUP_COMMENTS[key] = result
    return result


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


class Progress:
    """Thread-safe progress shared between the scanner and the web handlers."""

    def __init__(self, on_change: Optional[Callable[[], None]] = None) -> None:
        self._lock = threading.Lock()
        self._data: Dict[str, Any] = {"running": False}
        self._on_change = on_change

    def update(self, **kw: Any) -> None:
        with self._lock:
            self._data.update(kw)
        if self._on_change:
            self._on_change()

    def reset(self, **kw: Any) -> None:
        with self._lock:
            self._data = dict(kw)
        if self._on_change:
            self._on_change()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._data)


OWNER_BITS = 24
OWNER_MASK = (1 << OWNER_BITS) - 1


def scan_datastore(
    name: str,
    cfg: Config,
    progress: Progress,
    on_update: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Scan one datastore and return its result dictionary."""
    started = time.time()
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
    # digest (32 raw bytes) -> (size << OWNER_BITS) | owner, where owner is the
    # index + 1 of the only group using the chunk, or 0 once a second group uses it.
    # One packed int per chunk keeps memory low on datastores with millions of chunks.
    chunk_map: Dict[bytes, int] = {}
    missing_set: Set[bytes] = set()
    totals = {"index_files": 0, "snapshots": 0, "references": 0, "logical_bytes": 0,
              "index_errors": 0, "index_cached": 0}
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
            loc = pcc._extract_guest_location(ds_path, gpath) or ("", gpath.parent.name, gpath.name)
            ns, btype, bid = loc
            label = (f"ns/{ns}/" if ns else "") + f"{btype}/{bid}"
            description = group_comments(name, ns).get((btype, bid), "")
            progress.update(datastore=name, group=label, group_index=gi + 1,
                            group_total=len(groups), phase="indexes")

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

            digest_counter: Dict[str, int] = {}
            g_errors = 0
            inspected = inspect_indexes_cached(pool, index_files)
            for fpath in index_files:
                digests, err, from_cache = inspected[fpath]
                if from_cache:
                    totals["index_cached"] += 1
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
            for d, (size, missing) in zip(new_digests, pool.map(stat_digest, new_digests)):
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
                "description": description,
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
            if on_update:
                on_update(result)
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
        self._started = time.time()
        # Bumped on every change; the event stream waits on it.
        self.version = 0
        self._changed = threading.Condition()
        self.progress = Progress(on_change=self.bump)
        self._run_lock = threading.Lock()
        self._result_lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.state_file = Path(cfg.state_dir) / "last_scan.json"
        self.result: Optional[Dict[str, Any]] = self._load()
        self.index_cache_file = Path(cfg.state_dir) / "index_cache.json.gz"
        load_index_cache(self.index_cache_file)
        # Result of the scan in progress, updated after every backup group.
        self.partial: Optional[Dict[str, Any]] = None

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

    def latest(self) -> Optional[Dict[str, Any]]:
        with self._result_lock:
            return self.result

    def bump(self) -> None:
        """Signal every open event stream that the page content may have changed."""
        with self._changed:
            self.version += 1
            self._changed.notify_all()

    def current(self) -> Optional[Dict[str, Any]]:
        """Partial result while a scan runs, otherwise the latest finished result."""
        with self._result_lock:
            return self.partial or self.result

    def is_running(self) -> bool:
        return self._run_lock.locked()

    def request_scan(self) -> bool:
        """Ask the background thread to scan now. Returns False if already running."""
        if self.is_running():
            return False
        self._wake.set()
        return True

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _due(self) -> bool:
        """True when a timer scan should start.

        With scan_on_start, a missing or old result is due at once. Without it,
        the timer counts from the last result or from service start, whichever is
        later, so nothing scans just because the service started.
        """
        if self.cfg.interval_hours <= 0:
            return False
        latest = self.latest()
        has_result = bool(latest and "finished_epoch" in latest)
        if not has_result and self.cfg.scan_on_start:
            return True
        base = latest["finished_epoch"] if has_result else self._started
        if not self.cfg.scan_on_start:
            base = max(base, self._started)
        return time.time() - base >= self.cfg.interval_hours * 3600

    def loop(self) -> None:
        while not self._stop.is_set():
            manual = self._wake.is_set()
            self._wake.clear()
            if manual or self._due():
                self.run_once(trigger="manual" if manual else "schedule")
            self._wake.wait(timeout=60)

    def run_once(self, trigger: str = "manual") -> Dict[str, Any]:
        with self._run_lock:
            started = time.time()
            self.progress.reset(running=True, started_at=utc_now_iso(), trigger=trigger,
                                phase="listing datastores")
            log(f"Scan started ({trigger})")
            names = self.cfg.datastores or pcc.list_datastores()
            ds_results: List[Dict[str, Any]] = []
            # Results from the last complete scan stay on the page until each
            # group is scanned again, so a scan never blanks out saved data.
            prev_map = {d["name"]: d for d in (self.result or {}).get("datastores", [])}

            def publish(current_ds: Dict[str, Any]) -> None:
                with self._result_lock:
                    base = prev_map.get(current_ds["name"])
                    merged = dict(current_ds)
                    # "Only this group" is only known once the whole datastore is
                    # scanned, so mid-scan it keeps the last known value (or shows –).
                    prev_groups = {g["label"]: g for g in (base or {}).get("groups", [])}
                    cur_groups = []
                    for g in current_ds.get("groups", []):
                        g = dict(g)
                        old = prev_groups.get(g["label"])
                        g["exclusive_bytes"] = old["exclusive_bytes"] if old else None
                        cur_groups.append(g)
                    merged["groups"] = cur_groups
                    if base:
                        done = {g["label"] for g in cur_groups}
                        merged["groups"] = cur_groups + [
                            g for g in base.get("groups", []) if g["label"] not in done]
                        for key in ("totals", "disk", "path"):
                            if key not in merged and key in base:
                                merged[key] = base[key]
                        merged["status"] = base.get("status", STATUS_UNKNOWN)
                    finished = {d["name"] for d in ds_results}
                    rest = [prev_map[n] for n in names
                            if n not in finished and n != current_ds["name"] and n in prev_map]
                    self.partial = {
                        "status": STATUS_UNKNOWN,
                        "trigger": trigger,
                        "started_at": datetime.fromtimestamp(started, timezone.utc)
                        .replace(microsecond=0).isoformat(),
                        "problems": [],
                        "datastores": ds_results + [merged] + rest,
                    }
                self.bump()

            for i, name in enumerate(names):
                self.progress.update(datastore=name, datastore_index=i + 1,
                                     datastore_total=len(names))
                try:
                    ds_results.append(
                        scan_datastore(name, self.cfg, self.progress, on_update=publish))
                except Exception as exc:  # keep the service alive on unexpected errors
                    log(f"Scan of datastore {name} failed: {exc!r}")
                    ds_results.append({"name": name, "status": STATUS_CRITICAL,
                                       "problems": [f"Scan failed: {exc}"], "groups": []})
                log(f"Datastore {name}: {ds_results[-1]['status']}")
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
            save_index_cache(self.index_cache_file)
            with self._result_lock:
                self.result = data
                self.partial = None
            self._save(data)
            self.progress.reset(running=False)
            log(f"Scan finished: {overall} in {data['duration_seconds']}s")
            return data


# =============================================================================
# Rendering
# =============================================================================

def fmt_bytes(n: Optional[int]) -> str:
    """Human-readable size with a space before the unit, e.g. '231.8 GiB'."""
    if n is None:
        return "–"
    return re.sub(r"(\d)([A-Za-z])", r"\1 \2", pcc.human_readable_size(int(n)), count=1)


def fmt_duration(sec: Optional[float]) -> str:
    if sec is None:
        return "–"
    return pcc.format_elapsed(float(sec))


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
ul.problems{margin:8px 0;padding-left:20px}button{font:inherit;padding:6px 14px;border-radius:8px;
border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}button:disabled{opacity:.5;cursor:default}
.bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin-top:4px}.bar>i{display:block;height:100%;background:var(--fg)}
details summary{cursor:pointer;color:var(--muted);margin-top:8px}code{font-size:12px}
td.ok{color:var(--ok);font-weight:600}td.bad{color:var(--critical);font-weight:600}
"""

PAGE_JS = """
function bind(){
  document.querySelectorAll('table.sortable').forEach(function(t){
    t.querySelectorAll('th').forEach(function(th,i){th.addEventListener('click',function(){
      var rows=Array.from(t.tBodies[0].rows),asc=th.dataset.dir!=='asc';
      t.querySelectorAll('th').forEach(function(x){delete x.dataset.dir});th.dataset.dir=asc?'asc':'desc';
      rows.sort(function(a,b){var x=a.cells[i].dataset.v||a.cells[i].textContent,y=b.cells[i].dataset.v||b.cells[i].textContent;
        var nx=parseFloat(x),ny=parseFloat(y);var c=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?c:-c});
      rows.forEach(function(r){t.tBodies[0].appendChild(r)});});});});
  var btn=document.getElementById('scan');
  if(btn){btn.addEventListener('click',function(){btn.disabled=true;fetch('api/scan',{method:'POST'});});}
}
var lastProgress='';
bind();
var es=new EventSource('api/events');
es.addEventListener('content',function(ev){
  var m=document.querySelector('main');
  m.innerHTML=JSON.parse(ev.data);
  if(lastProgress){m.insertAdjacentHTML('afterbegin',lastProgress);}
  bind();
});
es.addEventListener('progress',function(ev){
  lastProgress=JSON.parse(ev.data);
  var el=document.getElementById('progress');
  if(el){el.outerHTML=lastProgress;}
  else{document.querySelector('main').insertAdjacentHTML('afterbegin',lastProgress);}
});
"""


def display_label(label: str) -> str:
    """Drop the 'ns' markers from a group label: ns/a/ns/b/vm/100 -> a/b/vm/100."""
    return "/".join(part for part in label.split("/") if part != "ns")


def fmt_snapshot_cell(name: Optional[str], age_h: Optional[float]) -> str:
    """Relative age ("3 hours ago"); the full local time shows on hover."""
    if not name:
        return "<span class='muted'>none</span>"
    ts = snapshot_epoch(name)
    when = fmt_local(ts) if ts else name
    if age_h is None:
        ago = "unknown"
    elif age_h < 1:
        ago = "less than an hour ago"
    elif age_h < 48:
        hours = round(age_h)
        ago = f"{hours} hour{'s' if hours != 1 else ''} ago"
    else:
        days = round(age_h / 24)
        ago = f"{days} days ago"
    return f"<span title='{html.escape(when)}'>{html.escape(ago)}</span>"


def fmt_local(epoch: float) -> str:
    """Unix time -> 'Dec 21, 2026 15:13 EST' in the server's timezone."""
    return datetime.fromtimestamp(epoch).astimezone().strftime("%b %d, %Y %I:%M %p %Z")


def fmt_timestamp(iso: Optional[str]) -> str:
    """'2026-12-21T20:13:19+00:00' -> '21 Dec 2026, 15:13 EST' in the server's timezone (falls back to the input)."""
    if not iso:
        return "–"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    return dt.astimezone().strftime("%d %b %Y, %I:%M %p %Z")


def render_page(scanner: Scanner) -> str:
    e = html.escape
    data = scanner.current()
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
        w(f"<button id='scan'{' disabled' if scanner.is_running() else ''}>Scan now</button>")
    w("</div></header>")
    prog = scanner.progress.snapshot()
    prog_text = ""
    if prog.get("running"):
        prog_text = f"Scanning {prog.get('datastore', '')}"
        if prog.get("group_total"):
            prog_text += (f" — group {prog.get('group_index')}/{prog.get('group_total')} "
                          f"({display_label(str(prog.get('group', '')))}, {prog.get('phase', '')})")
    w(f"<div id='progress' class='card muted'{'' if prog_text else ' hidden'}>{e(prog_text)}</div>")

    if not data:
        w("<div class='card'><div class='hero'><span class='badge b-unknown'>unknown</span>"
          "<div>No scan has finished yet. The first scan runs at startup and can take a long time "
          "on large datastores.</div></div></div>")
    else:
        st = data["status"]
        w(f"<div class='card'><div class='hero'><span class='badge b-{e(st)}'>{e(st)}</span><div>")
        if scanner.is_running():
            w(f"<b>Scan in progress</b><div class='muted'>Started {e(fmt_timestamp(data.get('started_at')))}; "
              "each backup group appears here as soon as it is done")
        else:
            w(f"<b>Overall status</b><div class='muted'>Last scan finished {e(fmt_timestamp(data['finished_at']))} "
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
            w(f"<div class='card'><h2>{e(d['name'])} <span class='badge b-{e(d.get('status', STATUS_UNKNOWN))}'>"
              f"{e(d.get('status', STATUS_UNKNOWN))}</span></h2>")
            if d.get("path"):
                w(f"<div class='muted'><code>{e(d['path'])}</code> · scanned in "
                  f"{e(fmt_duration(d.get('duration_seconds')))}</div>")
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
            w("<div class='tiles'>")
            for lab, val in tiles:
                w(f"<div class='tile'><b>{e(str(val))}</b><span>{e(lab)}</span></div>")
            disk = d.get("disk")
            if disk:
                w(f"<div class='tile'><b>{disk['used_pct']}%</b><span>Disk used · "
                  f"{e(fmt_bytes(disk['used']))} of {e(fmt_bytes(disk['total']))}</span>"
                  f"<div class='bar'><i style='width:{min(100, disk['used_pct'])}%'></i></div></div>")
            w("</div>")
            groups = d.get("groups", [])
            if groups:
                w("<table class='sortable'><thead><tr><th>Status</th><th>Name</th>"
                  "<th class='n'>Snapshots</th><th>Newest snapshot</th>"
                  "<th class='n'>Referenced</th><th class='n'>Only this group</th>"
                  "<th class='n'>Missing</th><th class='n'>Index errors</th></tr></thead><tbody>")
                for g in sorted(groups, key=lambda x: -x["referenced_bytes"]):
                    age = g.get("newest_age_hours")
                    age_html = fmt_snapshot_cell(g.get("newest_snapshot"), age)
                    w(f"<tr><td data-v='{_STATUS_RANK.get(g['status'], 1)}'>"
                      f"<span class='badge b-{e(g['status'])}'>{e(g['status'])}</span></td>"
                      f"<td title='{e(display_label(g['label']))}'>{e(g.get('description', ''))}</td>"
                      f"<td class='n'>{g['snapshots']}</td>"
                      f"<td data-v='{age if age is not None else 1e9}'>{age_html}</td>"
                      f"<td class='n' data-v='{g['referenced_bytes']}'>{e(fmt_bytes(g['referenced_bytes']))}</td>"
                      f"<td class='n' data-v='{g['exclusive_bytes']}'>{e(fmt_bytes(g['exclusive_bytes']))}</td>"
                      f"<td class='n {'ok' if not g['missing_chunks'] else 'bad'}'>{g['missing_chunks']}</td>"
                      f"<td class='n {'ok' if not g['index_errors'] else 'bad'}'>{g['index_errors']}</td></tr>")
                w("</tbody></table>")
            for key, title in (("missing_examples", "Missing chunk files (first 20)"),
                               ("error_examples", "Unreadable index files (first 20)")):
                if d.get(key):
                    w(f"<details><summary>{e(title)}</summary><ul>"
                      + "".join(f"<li><code>{e(x)}</code></li>" for x in d[key]) + "</ul></details>")
            w("</div>")
    w("<div class='muted'>“Referenced” is the deduplicated size of all chunks a group uses "
      "(what PBS_Chunk_Checker reports). “Only this group” is the space that would be freed "
      "after pruning the group and running garbage collection. "
      "JSON: <a href='api/status'>api/status</a> · Prometheus: <a href='metrics'>metrics</a></div>")
    w(f"</main><script>{PAGE_JS}</script></body></html>")
    return "".join(out)


def render_main(scanner: Scanner) -> str:
    """The contents of <main>, which is what the event stream sends to the page."""
    page = render_page(scanner)
    return page.split("<main>", 1)[1].rsplit("</main>", 1)[0]


_PROGRESS_RE = re.compile(r"<div id='progress'.*?</div>", re.S)


def split_progress(main_html: str) -> Tuple[str, str]:
    """Separate the progress line from the rest of the page content."""
    m = _PROGRESS_RE.search(main_html)
    prog = m.group(0) if m else ""
    return main_html.replace(prog, "", 1), prog


def sse_event(name: str, html_text: str) -> bytes:
    """One named server-sent event carrying HTML as a JSON string."""
    return f"event: {name}\ndata: {json.dumps(html_text)}\n\n".encode("utf-8")


def sse_message(scanner: Scanner) -> bytes:
    """The content event for the current state (used by tests and the stream)."""
    content, _ = split_progress(render_main(scanner))
    return sse_event("content", content)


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

        def _events(self) -> None:
            """Keep the connection open and push the page content whenever it changes."""
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            last = -1
            last_content: Optional[str] = None
            last_progress: Optional[str] = None
            try:
                while True:
                    with scanner._changed:
                        if scanner.version == last:
                            scanner._changed.wait(timeout=15)
                    if scanner.version == last:
                        self.wfile.write(b": keepalive\n\n")
                    else:
                        last = scanner.version
                        # Send the table only when its contents change, so hover
                        # tooltips are not lost on every progress tick.
                        content, progress = split_progress(render_main(scanner))
                        if content != last_content:
                            self.wfile.write(sse_event("content", content))
                            last_content = content
                        if progress != last_progress:
                            self.wfile.write(sse_event("progress", progress))
                            last_progress = progress
                        time.sleep(0.5)  # coalesce bursts of progress updates
                    self.wfile.flush()
            except OSError:
                return  # the browser went away

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, render_page(scanner), "text/html; charset=utf-8")
            elif path == "/api/status":
                data = scanner.current()
                self._json(200, data if data else {"status": STATUS_UNKNOWN, "datastores": []})
            elif path == "/api/events":
                self._events()
            elif path == "/api/progress":
                self._json(200, scanner.progress.snapshot())
            elif path == "/metrics":
                self._send(200, prometheus_metrics(scanner), "text/plain; version=0.0.4")
            elif path == "/healthz":
                self._send(200, "ok\n", "text/plain")
            else:
                self._send(404, "not found\n", "text/plain")

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path != "/api/scan":
                self._send(404, "not found\n", "text/plain")
                return
            if not scanner.cfg.allow_manual_scan:
                self._json(HTTPStatus.FORBIDDEN, {"error": "manual scans are disabled"})
                return
            if scanner.request_scan():
                self._json(HTTPStatus.ACCEPTED, {"started": True})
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
