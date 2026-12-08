"""Response timing and ordering regression checks."""

import asyncio
import importlib
import json
import sys
import tempfile
import threading
import types
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch
from urllib.request import Request, urlopen

import app


fake_http = types.ModuleType("mitmproxy.http")
fake_http.HTTPFlow = type("HTTPFlow", (), {})
fake_http.Response = types.SimpleNamespace(make=lambda status, body, headers: (status, body, headers))
fake_mitmproxy = types.ModuleType("mitmproxy")
fake_mitmproxy.http = fake_http
with patch.dict(sys.modules, {"mitmproxy": fake_mitmproxy, "mitmproxy.http": fake_http}):
    addon = importlib.import_module("addon")


class TimingValidationTests(unittest.TestCase):
    def test_1_timing_only_rule_is_saved(self):
        rule = app.validate_rule({"name": "slow origin", "url": "https://example.com/a",
                                  "action": "passthrough", "delay_ms": 250,
                                  "sequence_group": "startup", "sequence_order": 2})
        self.assertEqual((rule["action"], rule["delay_ms"], rule["sequence_group"], rule["sequence_order"]),
                         ("passthrough", 250, "startup", 2))

    def test_2_invalid_timing_is_rejected(self):
        base = {"name": "timing", "url": "https://example.com/a"}
        for extra in ({"delay_ms": -1}, {"delay_ms": 300001},
                      {"sequence_group": "startup", "sequence_order": 0},
                      {"sequence_order": 1},
                      {"action": "block", "delay_ms": 100}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                app.validate_rule({**base, **extra})

    def test_3_manual_hold_rule_is_saved(self):
        rule = app.validate_rule({"name": "hold", "url": "https://example.com/a",
                                  "action": "passthrough", "timing_mode": "manual"})
        self.assertEqual((rule["timing_mode"], rule["delay_ms"], rule["sequence_order"]),
                         ("manual", 0, 0))

    def test_4_release_endpoint_queues_selected_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            status_file = Path(directory) / "status.json"
            commands_file = Path(directory) / "commands.jsonl"
            status_file.write_text(json.dumps({"groups": [{"group": "named:launch",
                                                            "next_position": 2}]}), encoding="utf-8")
            process = Mock()
            process.poll.return_value = None
            with patch.object(app, "STAGE_STATUS_FILE", status_file), \
                 patch.object(app, "STAGE_COMMANDS_FILE", commands_file), \
                 patch.object(app, "PROCESS", process):
                server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    request = Request(f"http://127.0.0.1:{server.server_port}/api/stages/release",
                                      data=json.dumps({"group": "named:launch", "position": 2}).encode(),
                                      headers={"Content-Type": "application/json"}, method="POST")
                    with urlopen(request, timeout=2) as response:
                        self.assertEqual(response.status, 200)
                finally:
                    server.shutdown()
                    server.server_close()
                    worker.join(timeout=2)
            command = json.loads(commands_file.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual((command["group"], command["position"]), ("named:launch", 2))


class ResponseTimingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        addon._sequences.clear()

    async def test_1_pass_through_does_not_replace_response(self):
        flow = types.SimpleNamespace(
            request=types.SimpleNamespace(method="GET", pretty_url="https://example.com/a", headers={}),
            metadata={}, response=None,
        )
        rule = {"id": "one", "name": "slow origin", "enabled": True, "method": "GET",
                "match": "exact", "url": "https://example.com/a", "action": "passthrough",
                "delay_ms": 125}
        with patch.object(addon, "read_config", side_effect=[{"rules": [rule]}, {}]), \
             patch.object(addon, "should_capture", return_value=False):
            addon.request(flow)
        self.assertIsNone(flow.response)
        flow.response = object()
        with patch.object(addon.asyncio, "sleep", new_callable=AsyncMock) as sleep:
            await addon.response(flow)
        sleep.assert_awaited_once_with(0.125)

    async def test_2_later_response_waits_for_earlier_position(self):
        rules = [{"id": "first", "enabled": True, "action": "respond",
                  "sequence_group": "startup", "sequence_order": 1},
                 {"id": "second", "enabled": True, "action": "passthrough",
                  "sequence_group": "startup", "sequence_order": 2}]
        released = []

        async def enter(order, label):
            await addon.wait_for_sequence("startup", order)
            released.append(label)

        with patch.object(addon, "read_config", return_value={"rules": rules}):
            second = asyncio.create_task(enter(2, "second"))
            await asyncio.sleep(0.01)
            self.assertEqual(released, [])
            first = asyncio.create_task(enter(1, "first"))
            await asyncio.wait_for(asyncio.gather(first, second), 1)
        self.assertEqual(released, ["first", "second"])

    async def test_3_manual_stages_release_only_when_clicked(self):
        rules = [{"id": "first", "name": "First", "enabled": True, "action": "respond",
                  "timing_mode": "manual", "sequence_group": "launch", "sequence_order": 1},
                 {"id": "second", "name": "Second", "enabled": True, "action": "respond",
                  "timing_mode": "manual", "sequence_group": "launch", "sequence_order": 2}]
        released = []

        async def enter(order, label):
            await addon.wait_for_manual_stage({"sequence_group": "launch", "sequence_order": order})
            released.append(label)

        with tempfile.TemporaryDirectory() as directory, \
             patch.object(addon, "STAGE_COMMANDS_FILE", Path(directory) / "commands.jsonl"), \
             patch.object(addon, "STAGE_STATUS_FILE", Path(directory) / "status.json"), \
             patch.object(addon, "read_config", return_value={"rules": rules}):
            addon._manual_sequences.clear()
            addon._stage_command_offset = 0
            second = asyncio.create_task(enter(2, "second"))
            first = asyncio.create_task(enter(1, "first"))
            await asyncio.sleep(0.03)
            self.assertEqual(released, [])
            status = json.loads(addon.STAGE_STATUS_FILE.read_text(encoding="utf-8"))
            self.assertEqual(status["groups"][0]["ready_count"], 1)
            with addon.STAGE_COMMANDS_FILE.open("a", encoding="utf-8") as out:
                out.write(json.dumps({"group": "named:launch", "position": 1}) + "\n")
            await asyncio.wait_for(first, 1)
            self.assertFalse(second.done())
            with addon.STAGE_COMMANDS_FILE.open("a", encoding="utf-8") as out:
                out.write(json.dumps({"group": "named:launch", "position": 2}) + "\n")
            await asyncio.wait_for(second, 1)
        self.assertEqual(released, ["first", "second"])


if __name__ == "__main__":
    unittest.main()
