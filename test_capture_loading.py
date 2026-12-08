import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app


class CaptureLoadingTests(unittest.TestCase):
    def test_bad_lines_do_not_hide_valid_captures(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_file = Path(directory) / "captures.jsonl"
            capture_file.write_bytes(
                (json.dumps({"id": "one", "response": {"status": "Pending"}}) + "\n").encode()
                + b"{incomplete\n"
                + b"\xff\n"
                + (json.dumps({"id": "one", "response": {"status": 200}}) + "\n").encode()
                + b"[]\n"
                + (json.dumps({"id": "two", "response": {"status": 404}}) + "\n").encode()
            )
            with patch.object(app, "CAPTURE_FILE", capture_file):
                captures = app.read_captures()

        self.assertEqual([capture["id"] for capture in captures], ["two", "one"])
        self.assertEqual(captures[1]["response"]["status"], 200)


if __name__ == "__main__":
    unittest.main()
