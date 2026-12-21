"""Tests for pbs_chunk_checker_web against a fake datastore and fake PBS CLI tools.

Run from the repository root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FAKE_BIN = Path(__file__).resolve().parent / "fake_pbs"
os.environ["PATH"] = f"{FAKE_BIN}{os.pathsep}{os.environ.get('PATH', '')}"

import pbs_chunk_checker as pcc  # noqa: E402
import pbs_chunk_checker_web as web  # noqa: E402

SIZES = {"a": 100, "b": 200, "c": 300, "d": 400, "e": 500, "f": 600}
D = {k: k * 64 for k in "abcdef"}
D["g"] = "9" * 64  # valid hex digest whose chunk file is never written (missing)


def snap_name(hours_ago: float) -> str:
    t = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_datastore(root: Path) -> None:
    chunks = root / ".chunks"
    for k, size in SIZES.items():
        p = chunks / D[k][:4] / D[k]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x" * size)

    def snapshot(group: str, hours_ago: float, files: dict) -> None:
        sdir = root / group / snap_name(hours_ago)
        sdir.mkdir(parents=True)
        for name, content in files.items():
            (sdir / name).write_text(content)
        (sdir / "index.json.blob").write_text("{}")

    snapshot("vm/100", 2, {"drive-scsi0.img.fidx": json.dumps([D["a"], D["b"], D["c"]])})
    snapshot("vm/100", 26, {"drive-scsi0.img.fidx": json.dumps([D["a"], D["b"], D["d"]])})
    snapshot("ct/200", 3, {"root.pxar.didx": json.dumps([D["c"], D["e"]])})
    snapshot("ns/prod/host/web", 24 * 10, {"root.pxar.didx": json.dumps([D["f"], D["g"]])})
    snapshot("vm/101", 1, {"drive-scsi0.img.fidx": "corrupt"})
    snapshot("ns/prod/ct/300", 5, {"root.pxar.didx": json.dumps([D["g"]])})


class WebServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.ds = base / "store1"
        build_datastore(cls.ds)
        os.environ["FAKE_PBS_DATASTORES"] = f"store1={cls.ds}"
        pcc.ensure_required_tools()
        pcc.COMMAND_ENV["FAKE_PBS_DATASTORES"] = os.environ["FAKE_PBS_DATASTORES"]
        cls.cfg = web.parse_args(["--state-dir", str(base / "state"), "--port", "0", "--threads", "4"])
        cls.scanner = web.Scanner(cls.cfg)
        cls.result = cls.scanner.run_once(trigger="test")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def group(self, label):
        ds = self.result["datastores"][0]
        return next(g for g in ds["groups"] if g["label"] == label)

    def test_totals(self):
        ds = self.result["datastores"][0]
        t = ds["totals"]
        self.assertEqual(t["groups"], 5)
        self.assertEqual(t["snapshots"], 6)
        self.assertEqual(t["unique_chunks"], 7)
        self.assertEqual(t["unique_bytes"], 2100)
        self.assertEqual(t["logical_bytes"], 2700)
        self.assertEqual(t["missing_chunks"], 1)
        self.assertEqual(t["index_errors"], 1)
        self.assertEqual(t["stale_groups"], 1)

    def test_status_is_critical_for_missing_chunk(self):
        self.assertEqual(self.result["status"], web.STATUS_CRITICAL)
        self.assertEqual(self.result["datastores"][0]["status"], web.STATUS_CRITICAL)

    def test_group_sizes(self):
        vm = self.group("vm/100")
        self.assertEqual(vm["referenced_bytes"], 1000)
        self.assertEqual(vm["logical_bytes"], 1300)
        self.assertEqual(vm["exclusive_bytes"], 700)  # c is shared with ct/200
        self.assertEqual(vm["status"], web.STATUS_OK)
        ct = self.group("ct/200")
        self.assertEqual((ct["referenced_bytes"], ct["exclusive_bytes"]), (800, 500))

    def test_group_problems(self):
        host = self.group("ns/prod/host/web")
        self.assertEqual(host["missing_chunks"], 1)
        self.assertTrue(host["stale"])
        self.assertEqual(host["status"], web.STATUS_CRITICAL)
        shared_missing = self.group("ns/prod/ct/300")
        self.assertEqual(shared_missing["missing_chunks"], 1)
        self.assertEqual(shared_missing["status"], web.STATUS_CRITICAL)
        bad = self.group("vm/101")
        self.assertEqual(bad["index_errors"], 1)
        self.assertEqual(bad["status"], web.STATUS_WARNING)

    def test_result_is_persisted(self):
        again = web.Scanner(self.cfg)
        self.assertEqual(again.latest()["status"], web.STATUS_CRITICAL)
        self.assertFalse(again._due())

    def test_unknown_datastore(self):
        r = web.scan_datastore("nope", self.cfg, web.Progress())
        self.assertEqual(r["status"], web.STATUS_CRITICAL)

    def test_stop_scan_keeps_previous_result(self):
        scanner = web.Scanner(self.cfg)
        previous = scanner.latest()
        original = web.scan_datastore

        def stop_then_scan(name, cfg, progress, cache):
            progress.request_cancel()  # stop requested while the scan runs
            return original(name, cfg, progress, cache)

        web.scan_datastore = stop_then_scan
        try:
            self.assertFalse(scanner.request_cancel())  # nothing running yet
            self.assertEqual(scanner.run_once(trigger="test"), {})
        finally:
            web.scan_datastore = original
        self.assertFalse(scanner.is_running())
        self.assertEqual(scanner.latest(), previous)
        self.assertFalse(scanner.progress.snapshot().get("running"))

    def test_progress_reports_index_and_chunk_counts(self):
        updates = []
        original_update = web.Progress.update

        def record(progress, **kw):
            updates.append(kw)
            return original_update(progress, **kw)

        # A fresh state directory has no group cache, so every group is read again.
        fresh = tempfile.mkdtemp()
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--threads", "4"])
        scanner = web.Scanner(cfg)
        web.Progress.update = record
        try:
            scanner.run_once(trigger="test")
        finally:
            web.Progress.update = original_update
        index = [u for u in updates if "index_done" in u and u["index_total"]]
        chunk = [u for u in updates if "chunk_done" in u]
        self.assertTrue(index, "no index counter updates")
        self.assertTrue(chunk, "no chunk counter updates")
        self.assertEqual(index[-1]["index_done"], index[-1]["index_total"])
        self.assertEqual(chunk[-1]["chunk_done"], chunk[-1]["chunk_total"])
        self.assertTrue(all(c["chunk_done"] <= c["chunk_total"] for c in chunk))

    def test_configured_datastore_shows_before_first_scan(self):
        fresh = tempfile.mkdtemp()
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--datastore", "resicom-ds1"])
        page = web.render_page(web.Scanner(cfg))
        self.assertIn("resicom-ds1", page)
        self.assertIn("Not scanned yet.", page)

    def test_stop_keeps_finished_groups_cached(self):
        fresh = tempfile.mkdtemp()
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--threads", "4"])
        scanner = web.Scanner(cfg)
        original_update = web.Progress.update

        def stop_in_second_group(progress, **kw):
            # Ask for a stop once the second group starts reading its index files.
            if kw.get("group_index") == 2 and kw.get("phase") == "indexes":
                progress.request_cancel()
            return original_update(progress, **kw)

        web.Progress.update = stop_in_second_group
        try:
            self.assertEqual(scanner.run_once(trigger="test"), {})
        finally:
            web.Progress.update = original_update
        cache = web.Scanner(cfg).group_cache
        self.assertTrue(cache, "finished group was not cached")
        self.assertIsNone(web.Scanner(cfg).latest())

    def test_scan_one_datastore(self):
        fresh = tempfile.mkdtemp()
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--threads", "4"])
        scanner = web.Scanner(cfg)
        result = scanner.run_once(trigger="test", only=["store1"])
        self.assertEqual([d["name"] for d in result["datastores"]], ["store1"])
        self.assertIn("class='ds-scan' data-ds='store1'", web.render_page(scanner))

    def test_relative_datastore_path_resolves_under_mnt_datastore(self):
        self.assertEqual(pcc.resolve_datastore_path("resicom-usb1"), "/mnt/datastore/resicom-usb1")
        self.assertEqual(pcc.resolve_datastore_path("/srv/pbs/ds1"), "/srv/pbs/ds1")

    def test_disk_box_shows_before_any_scan(self):
        fresh = tempfile.mkdtemp()
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--datastore", "store1"])
        page = web.render_page(web.Scanner(cfg))
        self.assertIn("Disk used", page)
        self.assertIn("Not scanned yet.", page)

    def test_stale_chunk_store_error_is_cleared(self):
        fresh = tempfile.mkdtemp()
        stored = {"status": "critical", "finished_epoch": 1.0, "datastores": [
            {"name": "store1", "status": "critical", "problems": ["Chunk store not found at /old/.chunks."],
             "groups": [], "totals": {}}]}
        Path(fresh, "last_scan.json").write_text(json.dumps(stored))
        cfg = web.parse_args(["--state-dir", fresh, "--port", "0", "--datastore", "store1"])
        scanner = web.Scanner(cfg)
        d = scanner.latest()["datastores"][0]
        self.assertEqual(d["problems"], [])
        self.assertEqual(d["status"], "unknown")
        self.assertEqual(scanner.latest()["status"], "unknown")

    def test_http_endpoints(self):
        server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(self.scanner))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            page = urllib.request.urlopen(base + "/").read().decode()
            self.assertIn("store1", page)
            self.assertIn("prod/host/web", page)
            status = json.loads(urllib.request.urlopen(base + "/api/status").read())
            self.assertEqual(status["status"], "critical")
            metrics = urllib.request.urlopen(base + "/metrics").read().decode()
            self.assertIn('pbs_cc_datastore_missing_chunks{datastore="store1"} 1', metrics)
            req = urllib.request.Request(base + "/api/scan", method="POST")
            self.assertEqual(urllib.request.urlopen(req).status, 202)
            bad = urllib.request.Request(base + "/api/scan?datastore=nope", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as bad_cm:
                urllib.request.urlopen(bad)
            self.assertEqual(bad_cm.exception.code, 400)
            bad_cm.exception.close()
            stop = urllib.request.Request(base + "/api/scan/stop", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(stop)
            self.assertEqual(cm.exception.code, 409)
            cm.exception.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
