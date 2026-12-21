"""Tests for pbs_chunk_checker_web against a fake datastore and fake PBS CLI tools.

Run from the repository root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import unittest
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

    def test_partial_updates_per_group(self):
        seen = []
        web.scan_datastore("store1", self.cfg, web.Progress(),
                           on_update=lambda ds: seen.append(len(ds["groups"])))
        self.assertEqual(seen, [1, 2, 3, 4, 5])

    def test_partial_result_visible_while_running(self):
        scanner = web.Scanner(self.cfg)
        scanner.partial = {"status": web.STATUS_UNKNOWN, "datastores": [{"name": "x", "groups": []}]}
        self.assertIs(scanner.current(), scanner.partial)
        with scanner._run_lock:  # simulate a scan in progress
            page = web.render_page(scanner)
        self.assertIn("Scan in progress", page)
        self.assertIn("<h2>x ", page)
        scanner.partial = None
        self.assertIs(scanner.current(), scanner.result)

    def test_description_is_first_comment_line(self):
        self.assertEqual(self.group("vm/100")["description"], "web server")
        self.assertEqual(self.group("ct/200")["description"], "")

    def test_first_line_helper(self):
        self.assertEqual(web.first_line("\n  \nname here\nmore"), "name here")
        self.assertEqual(web.first_line(None), "")

    def test_event_payload_carries_page_content(self):
        import json as _json
        msg = web.sse_message(self.scanner).decode()
        self.assertTrue(msg.startswith("event: content\ndata: "))
        body = _json.loads(msg.split("data: ", 1)[1].rstrip("\n"))
        self.assertIn("<h2>store1", body)
        self.assertNotIn("<main>", body)
        self.assertNotIn("id='progress'", body)

    def test_progress_is_split_from_content(self):
        content, prog = web.split_progress(web.render_main(self.scanner))
        self.assertIn("id='progress'", prog)
        self.assertNotIn("id='progress'", content)

    def test_bump_increments_version(self):
        scanner = web.Scanner(self.cfg)
        before = scanner.version
        scanner.progress.update(phase="x")
        self.assertEqual(scanner.version, before + 1)

    def test_unchanged_index_files_are_not_inspected_again(self):
        first = web.scan_datastore("store1", self.cfg, web.Progress())
        second = web.scan_datastore("store1", self.cfg, web.Progress())
        t1, t2 = first["totals"], second["totals"]
        self.assertEqual(t1["unique_bytes"], t2["unique_bytes"])
        self.assertEqual(t2["index_errors"], t1["index_errors"])
        # every readable index file came from the cache on the second scan
        self.assertEqual(t2["index_cached"], t2["index_files"] - t2["index_errors"])

    def test_index_cache_survives_restart(self):
        saved = dict(web._INDEX_CACHE)
        self.assertTrue(saved)
        path = Path(self.cfg.state_dir) / "index_cache.json.gz"
        web.save_index_cache(path)
        web._INDEX_CACHE.clear()
        web.load_index_cache(path)
        self.assertEqual(set(web._INDEX_CACHE), set(saved))
        for f, (mt, sz, d) in saved.items():
            self.assertEqual(web._INDEX_CACHE[f], (mt, sz, d))

    def test_second_scan_keeps_all_groups(self):
        scanner = web.Scanner(self.cfg)
        first = scanner.run_once(trigger="test")
        seen = []
        orig = scanner.bump
        scanner.bump = lambda: (seen.append(scanner.partial), orig())
        second = scanner.run_once(trigger="test")
        scanner.bump = orig
        self.assertEqual(len(second["datastores"][0]["groups"]), len(first["datastores"][0]["groups"]))
        # while the rescan ran, the page never had fewer groups than the saved result
        for partial in seen:
            if partial:
                self.assertGreaterEqual(len(partial["datastores"][0]["groups"]),
                                        len(first["datastores"][0]["groups"]))

    def test_no_timer_scan_at_start_when_disabled(self):
        import copy
        cfg = copy.copy(self.cfg)
        cfg.scan_on_start = False
        cfg.interval_hours = 1
        scanner = web.Scanner(cfg)
        scanner.result = None
        self.assertFalse(scanner._due())  # no saved result, no startup scan
        scanner._started -= 2 * 3600      # after the interval has passed, it is due
        self.assertTrue(scanner._due())

    def test_startup_scan_when_enabled_and_no_result(self):
        import copy
        cfg = copy.copy(self.cfg)
        cfg.scan_on_start = True
        cfg.interval_hours = 1
        scanner = web.Scanner(cfg)
        scanner.result = None
        self.assertTrue(scanner._due())

    def test_unknown_datastore(self):
        r = web.scan_datastore("nope", self.cfg, web.Progress())
        self.assertEqual(r["status"], web.STATUS_CRITICAL)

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
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
