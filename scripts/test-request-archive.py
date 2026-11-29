import json
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import zipfile


module = runpy.run_path(str(Path(__file__).with_name("request-archive.py")))
collect = module["collect"]
render = module["render"]
ArchiveError = module["ArchiveError"]


class RequestArchiveTest(unittest.TestCase):
    day = "2026-11-29"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.capture = self.root / "archive" / "var/lib/attackbox-public-capture/requests"
        self.capture.mkdir(parents=True)
        self.data = self.root / "data"

    def tearDown(self):
        self.temporary.cleanup()

    def write_capture(self, rows, unfinished=None):
        payload = b"".join(
            (row if isinstance(row, bytes) else json.dumps(row, ensure_ascii=False).encode("utf-8")) + b"\n"
            for row in rows
        )
        if unfinished is not None:
            payload += unfinished
        (self.capture / "capture-20261129.jsonl").write_bytes(payload)

    def outside(self, second, **values):
        row = {
            "time": f"{self.day}T12:00:{second:02d}.123Z",
            "peer": "8.8.8.8",
            "method": "POST",
            "target": "/v1/chat/completions",
            "route": "/v1/chat/completions",
            "status": 200,
            "port": 443,
        }
        row.update(values)
        return row

    def write_reviewed_cases(self):
        findings = self.root / "findings"
        records = {
            ("2026-11-27", "ollama-prompt-journey"): "reviewed-one",
            ("2026-11-28", "chat-body-limit"): "reviewed-two",
        }
        digests = []
        for (day, slug), marker in records.items():
            directory = findings / day
            directory.mkdir(parents=True, exist_ok=True)
            record = {
                "time": f"{day}T01:02:03.004Z",
                "request": "POST /api/chat HTTP/1.1",
                "query": "",
                "headers": {"User-Agent": "[redacted]", "Content-Length": 1},
                "status": 200,
                "retainedBytes": 1,
                "finalUser": {"field": "messages[0].content", "text": "[redacted]", "characters": 7},
                "body": {"reviewed": marker, "fence": "``` <script>inert</script>"},
            }
            data = json.dumps([record]).encode("utf-8")
            (directory / f"{slug}.requests.json").write_bytes(data)
            digests.append((day, slug, hashlib.sha256(data).hexdigest()))
        approved = patch.dict(render.__globals__, {"CASES": tuple(digests)})
        approved.start()
        self.addCleanup(approved.stop)
        return findings

    def test_collect_sanitizes_every_complete_physical_row(self):
        exact = json.dumps({
            "messages": [
                {"role": "user", "content": "unreviewed-history"},
                {"role": "assistant", "content": "nested-assistant-secret"},
                {"role": "user", "content": [{"type": "text", "text": "hi"}]},
            ],
            "nested": {"text": "nested-body-secret", "authorization": "body-credential"},
        })
        withheld = self.outside(3, peer="9.9.9.9", body="operator-private-body", user_agent="operator-private-agent")
        unknown = self.outside(4, peer="10.0.0.1", body="private-network-body")
        rows = [
            self.outside(
                1,
                target="/v1/chat/completions?token=query-secret",
                user_agent="curl/8.0 private-agent-suffix",
                host="private-host",
                headers=[["Authorization", "Bearer header-credential"]],
                body=exact,
                body_bytes=len(exact.encode()),
            ),
            self.outside(
                2,
                method="BREW",
                target="/unreviewed-target",
                route="/unreviewed-route",
                user_agent="private-scanner/secret-version",
                body="plain-body-secret",
            ),
            withheld,
            unknown,
            b"{not-json}",
            self.outside(6, method="GET", target="/api/tags", route="/api/tags", body_bytes=23, body_truncated=True),
            self.outside(7, body=json.dumps({"prompt": "unreviewed-secret"}), body_bytes=31),
            self.outside(8, body=json.dumps({"nested": {"text": "deep-secret"}})),
        ]
        self.write_capture(rows, b'{"time":"unfinished-private-marker"')

        totals = collect(self.root / "archive", self.data, "9.9.9.9")
        self.assertEqual(
            totals,
            {"days": 1, "records": 8, "outside": 5, "test": 1, "unknown": 2, "prompts": 2, "unfinished": 1},
        )
        snapshot = json.loads((self.data / f"{self.day}.json").read_text())
        records = snapshot["records"]
        self.assertEqual([record["id"] for record in records], [1, 2, 6, 7, 8, 3, 4, 5])

        first = records[0]
        self.assertEqual(first["agent"], "curl")
        self.assertTrue(first["query"])
        self.assertEqual(first["fields"], [["messages", "array"]])
        self.assertEqual(first["prompt"], {"characters": 2, "text": "hi"})
        self.assertEqual(records[1]["method"], "Other")
        self.assertEqual(records[1]["route"], "Other")
        self.assertEqual(records[1]["agent"], "Other")
        self.assertEqual(records[2]["bodyState"], "not-retained")
        self.assertEqual(records[2]["capturedBytes"], 0)
        self.assertEqual(records[3]["prompt"], {"characters": len("unreviewed-secret"), "text": None})
        for record in records[-3:]:
            self.assertEqual(record["bodyState"], "withheld")
            self.assertIsNone(record["time"])

        public = json.dumps(json.loads((self.data / f"{self.day}.json").read_text()), ensure_ascii=False)
        for private in (
            "8.8.8.8", "9.9.9.9", "10.0.0.1", "query-secret", "private-agent-suffix",
            "private-scanner", "private-host", "header-credential", "unreviewed-route", "unreviewed-target",
            "unreviewed-history", "nested-assistant-secret", "nested-body-secret", "body-credential",
            "plain-body-secret", "operator-private-body", "operator-private-agent", "private-network-body",
            "unreviewed-secret", "deep-secret", "unfinished-private-marker",
        ):
            self.assertNotIn(private, public)

        index = json.loads((self.data / "index.json").read_text())
        self.assertEqual(index["days"][0]["count"], 8)
        self.assertEqual(index["days"][0]["outside"], 5)
        self.assertEqual(index["days"][0]["prompts"], 2)
        self.assertEqual(index["days"][0]["through"], f"{self.day}T12:00:08.123Z")

    def test_413_unknown_body_and_responses_prompt_are_distinct(self):
        responses = "/v1/responses"
        rows = [
            self.outside(1, status=413),
            self.outside(2, route=responses, target=responses, body=json.dumps({"input": "ping"})),
            self.outside(3, body=json.dumps({"prompt": "hi"}), body_truncated=True),
            self.outside(4, body=json.dumps({"messages": [{"role": "user", "content": [
                {"type": "text", "text": "hello"}, {"type": "text", "text": "world"},
            ]}]})),
        ]
        self.write_capture(rows)
        collect(self.root / "archive", self.data, "")
        records = json.loads((self.data / f"{self.day}.json").read_text())["records"]
        self.assertEqual(records[0]["bodyState"], "not-retained")
        self.assertIsNone(records[0]["prompt"])
        self.assertEqual(records[1]["prompt"], {"characters": 4, "text": "ping"})
        self.assertEqual(records[2]["prompt"], {"characters": 2, "text": None})
        self.assertEqual(records[3]["prompt"], {"characters": 11, "text": None})

    def test_refresh_keeps_expired_dates_and_rejects_changed_record(self):
        first = self.outside(1)
        self.write_capture([first])
        collect(self.root / "archive", self.data, "")
        day_file = self.data / f"{self.day}.json"
        before = day_file.read_bytes()
        capture = self.capture / "capture-20261129.jsonl"
        capture.unlink()
        collect(self.root / "archive", self.data, "")
        self.assertEqual(day_file.read_bytes(), before)
        self.write_capture([self.outside(2)])
        with self.assertRaises(ArchiveError):
            collect(self.root / "archive", self.data, "")
        self.assertEqual(day_file.read_bytes(), before)
        self.write_capture([first, self.outside(2)])
        self.assertEqual(collect(self.root / "archive", self.data, "")["records"], 2)
        withdrawn = collect(self.root / "archive", self.data, "8.8.8.8")
        self.assertEqual(withdrawn["test"], 2)
        records = json.loads(day_file.read_text())["records"]
        self.assertEqual([row["id"] for row in records], [1, 2])
        self.assertTrue(all(row["time"] is None and row["bodyState"] == "withheld" for row in records))

    def test_render_validates_snapshots_and_builds_one_to_one_artifacts(self):
        rows = [
            self.outside(1, method="GET", target="/api/tags", route="/api/tags"),
            self.outside(2, body=json.dumps({"messages": [{"role": "user", "content": "bulk-private-marker"}]})),
        ]
        self.write_capture(rows)
        collect(self.root / "archive", self.data, "")
        findings = self.write_reviewed_cases()
        output = self.root / "site" / "findings" / "prompt-library"
        output.mkdir(parents=True)
        (output / "index.html").write_text("keep the static page", encoding="utf-8")

        summary = render(self.data, findings, output)
        self.assertEqual(summary, {"bulk": 2, "cases": 2, "days": 1})
        self.assertEqual((output / "index.html").read_text(), "keep the static page")
        self.assertEqual((output / "data" / f"{self.day}.json").read_bytes(), (self.data / f"{self.day}.json").read_bytes())

        bulk = sorted((output / "requests" / self.day).glob("request-*.md"))
        cases = sorted((output / "requests" / "cases").glob("*/request-*.md"))
        self.assertEqual(len(bulk), 2)
        self.assertEqual(len(cases), 2)
        self.assertNotIn("bulk-private-marker", "".join(path.read_text() for path in bulk))
        self.assertIn("````json", cases[0].read_text())

        with zipfile.ZipFile(output / "requests.zip") as archive:
            names = set(archive.namelist())
            expected = {
                f"requests/{self.day}/request-000001.md",
                f"requests/{self.day}/request-000002.md",
                "requests/cases/ollama-prompt-journey/request-000001.md",
                "requests/cases/chat-body-limit/request-000001.md",
                "COVERAGE.md",
            }
            self.assertEqual(names, expected)
            for path in bulk + cases:
                relative = path.relative_to(output).as_posix()
                self.assertEqual(archive.read(relative), path.read_bytes())
            self.assertIn(b"do not add their counts", archive.read("COVERAGE.md"))

    def test_render_refuses_changed_case_ledger(self):
        self.write_capture([self.outside(1)])
        collect(self.root / "archive", self.data, "")
        findings = self.write_reviewed_cases()
        ledger = findings / "2026-11-27" / "ollama-prompt-journey.requests.json"
        records = json.loads(ledger.read_text())
        records[0]["body"]["reviewed"] = "new-unreviewed-marker"
        ledger.write_text(json.dumps(records), encoding="utf-8")
        with self.assertRaisesRegex(ArchiveError, "reviewed ledger digest changed"):
            render(self.data, findings, self.root / "out")
        self.assertFalse((self.root / "out").exists())

    def test_render_rejects_snapshot_with_unapproved_key(self):
        self.write_capture([self.outside(1)])
        collect(self.root / "archive", self.data, "")
        snapshot_path = self.data / f"{self.day}.json"
        snapshot = json.loads(snapshot_path.read_text())
        snapshot["records"][0]["rawTarget"] = "private"
        snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
        with self.assertRaises(ArchiveError):
            render(self.data, self.write_reviewed_cases(), self.root / "out")

    def test_collect_rejects_matching_symlink(self):
        target = self.root / "outside.jsonl"
        target.write_text("{}\n", encoding="utf-8")
        (self.capture / "capture-20261129.jsonl").symlink_to(target)
        with self.assertRaises(ArchiveError):
            collect(self.root / "archive", self.data, "")


if __name__ == "__main__":
    unittest.main()
