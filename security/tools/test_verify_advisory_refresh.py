"""Offline mutation tests: inert copied metadata, never network or app code."""
import copy
import datetime as dt
import importlib.util
import json
import pathlib
import shutil
import tempfile
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("verify_advisory_refresh", HERE / "verify_advisory_refresh.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
capture = json.loads((verifier.ROOT / verifier.REPORT).read_bytes())
helper_hash = capture["inputs"][verifier.HELPER]["normalizedSha256"]
helper = verifier._helper(verifier.ROOT, {"files": {verifier.HELPER: helper_hash}}, helper_hash)


class RefreshReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = pathlib.Path(cls.temp.name)
        for name in helper.FILES + [verifier.REPORT]:
            target = cls.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(verifier.ROOT / name, target)
        cls.original = helper.parse((cls.root / verifier.REPORT).read_bytes())
        cls.now = dt.datetime.fromisoformat(cls.original["completedAt"]) + dt.timedelta(minutes=1)
        cls.snapshot_path = cls.root / "security/evidence/reviewed-inputs.json"
        cls.snapshot = helper.parse(cls.snapshot_path.read_bytes())
        # The fixture represents root's separately reviewed current patch recipe.
        # Never change the real reviewed-inputs snapshot during these tests.
        for name in helper.FILES:
            if name != "security/evidence/reviewed-inputs.json":
                cls.snapshot["files"][name] = helper.digest((cls.root / name).read_bytes().replace(b"\r\n", b"\n"))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def replay(self, document, *, now=None):
        raw = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
        (self.root / verifier.REPORT).write_bytes(raw)
        snapshot = copy.deepcopy(self.snapshot)
        snapshot["files"][verifier.REPORT] = helper.digest(raw)
        self.snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
        with patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("Network forbidden")):
            return verifier.verify(self.root, now=now or self.now)

    def test_complete_capture_replays_without_network(self):
        self.assertEqual(self.replay(self.original), [])

    def test_coverage_and_summary_mutations_fail(self):
        for mutate in (
            lambda d: d["selected"].pop(),
            lambda d: d["selected"][0]["query"].update(version="unexpected"),
            lambda d: d["summary"].update(selectedQueriesCompleted=691),
            lambda d: d["summary"]["osvSelectedMatches"].clear(),
            lambda d: d["execution"].update(buildExecuted=True),
            lambda d: d["inputs"]["backend/Dockerfile"].update(sha256="changed"),
        ):
            with self.subTest(mutation=mutate):
                document = copy.deepcopy(self.original)
                mutate(document)
                self.assertTrue(self.replay(document))

    def test_raw_response_and_unfinished_pagination_fail(self):
        for change in ("wrong-hash", "missing-result", "page-token", "new-match"):
            with self.subTest(change=change):
                document = copy.deepcopy(self.original)
                captured = document["requests"][0]
                if change == "wrong-hash":
                    captured["responseSha256"] = "bad"
                else:
                    data = json.loads(captured["responseRaw"])
                    if change == "missing-result":
                        data["results"].pop()
                    elif change == "page-token":
                        data["results"][0]["next_page_token"] = "unfetched"
                    else:
                        data["results"][0]["vulns"] = [{"id": "EXAMPLE-new"}]
                        document["selected"][0]["advisoryIds"] = ["EXAMPLE-new"]
                    captured["responseRaw"] = json.dumps(data)
                    raw = captured["responseRaw"].encode()
                    captured.update(responseSha256=helper.digest(raw), responseBytes=len(raw))
                issues = self.replay(document)
                self.assertTrue(issues)
                if change == "new-match":
                    self.assertIn("Unexpected selected-component advisory", issues[0])

    def test_controls_and_secdb_mutations_fail(self):
        for purpose in ("npm-positive-control", "secdb-main", "secdb-community"):
            with self.subTest(purpose=purpose):
                document = copy.deepcopy(self.original)
                captured = next(row for row in document["requests"] if row["purpose"] == purpose)
                data = {} if purpose.startswith("npm") else json.loads(captured["responseRaw"]) | {"packages": []}
                captured["responseRaw"] = json.dumps(data)
                raw = captured["responseRaw"].encode()
                captured.update(responseSha256=helper.digest(raw), responseBytes=len(raw))
                if purpose == "npm-positive-control":
                    document[purpose]["result"] = {}
                self.assertTrue(self.replay(document))

    def test_consistently_erasing_known_finding_is_rejected(self):
        document = copy.deepcopy(self.original)
        index = next(i for i, row in enumerate(document["selected"]) if row["query"] == verifier.EXPECTED_SELECTED_MATCH["query"])
        row = document["selected"][index]
        captured = document["requests"][row["requestIndexes"][0]]
        position = captured["queryReferences"].index(["selected", index])
        data = json.loads(captured["responseRaw"])
        data["results"][position] = {}
        captured["responseRaw"] = json.dumps(data)
        raw = captured["responseRaw"].encode()
        captured.update(responseSha256=helper.digest(raw), responseBytes=len(raw))
        row["advisoryIds"] = []
        document["summary"]["osvSelectedMatches"] = []
        issues = self.replay(document)
        self.assertIn("Known CPython advisory was removed", issues[0])

    def test_full_record_and_age_mutations_fail(self):
        document = copy.deepcopy(self.original)
        document["osvAdvisoryRecords"].pop("CVE-2026-124249")
        self.assertTrue(self.replay(document))
        self.assertTrue(self.replay(self.original, now=self.now + dt.timedelta(days=8)))

    def test_text_crlf_checkout_replays(self):
        path = self.root / "frontend/pnpm-lock.yaml"
        original = path.read_bytes()
        try:
            path.write_bytes(original.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
            self.assertEqual(self.replay(self.original), [])
        finally:
            path.write_bytes(original)

    def test_raw_feed_whitespace_change_is_rejected(self):
        path = self.root / "security/evidence/alpine-v3.25-main-security.json"
        original = path.read_bytes()
        try:
            path.write_bytes(original + b"\r\n")
            self.assertTrue(self.replay(self.original))
        finally:
            path.write_bytes(original)

    def test_changed_helper_is_rejected_before_execution(self):
        path = self.root / verifier.HELPER
        original = path.read_bytes()
        try:
            path.write_bytes(b"raise AssertionError('unverified code was executed')\n")
            issues = self.replay(self.original)
            self.assertIn("Refresh helper hash differs before loading", issues[0])
        finally:
            path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
