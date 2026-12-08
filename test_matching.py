"""Focused regression checks for URL rule matching and validation."""

import sys
import types
import unittest
from unittest.mock import patch

import app


class MatchingTests(unittest.TestCase):
    def test_1_prefix_does_not_cross_host_boundary(self):
        fake_http = types.ModuleType("mitmproxy.http")
        fake_http.HTTPFlow = type("HTTPFlow", (), {})
        fake_mitmproxy = types.ModuleType("mitmproxy")
        fake_mitmproxy.http = fake_http
        with patch.dict(sys.modules, {"mitmproxy": fake_mitmproxy, "mitmproxy.http": fake_http}):
            import importlib
            addon = importlib.import_module("addon")

        rule = {"enabled": True, "method": "GET", "match": "prefix", "url": "https://example.com"}
        flow = types.SimpleNamespace(request=types.SimpleNamespace(method="GET", pretty_url="https://example.com.evil/path"))
        self.assertFalse(addon.matches(rule, flow))
        flow.request.pretty_url = "https://example.com/path"
        self.assertTrue(addon.matches(rule, flow))

    def test_2_rule_requires_host(self):
        raw = {"name": "test", "url": "https://", "match": "prefix"}
        with self.assertRaises(ValueError):
            app.validate_rule(raw)

    def test_3_distinct_hosts_do_not_conflict(self):
        base = {"enabled": True, "method": "GET", "match": "prefix", "url": "https://example.com"}
        other = {**base, "url": "https://example.com.evil"}
        self.assertFalse(app.rules_overlap(base, other))


    def test_4_block_rule_validation(self):
        rule = app.validate_rule({"name": "block", "url": "https://example.com/api", "action": "block"})
        self.assertEqual(rule["action"], "block")
        with self.assertRaises(ValueError):
            app.validate_rule({"name": "bad", "url": "https://example.com/api", "action": "unknown"})

    def test_5_block_rule_kills_matching_flow(self):
        fake_http = types.ModuleType("mitmproxy.http")
        fake_http.HTTPFlow = type("HTTPFlow", (), {})
        fake_mitmproxy = types.ModuleType("mitmproxy")
        fake_mitmproxy.http = fake_http
        with patch.dict(sys.modules, {"mitmproxy": fake_mitmproxy, "mitmproxy.http": fake_http}):
            import importlib
            addon = importlib.import_module("addon")
        flow = types.SimpleNamespace(
            request=types.SimpleNamespace(method="GET", pretty_url="https://example.com/api", headers={}),
            metadata={}, response=None, killed=False,
        )
        def kill():
            flow.killed = True
        flow.kill = kill
        with patch.object(addon, "read_config", side_effect=[{"rules": [{"id": "1", "name": "block", "enabled": True, "method": "GET", "match": "exact", "url": "https://example.com/api", "action": "block"}]}, {}]), patch.object(addon, "should_capture", return_value=False):
            addon.request(flow)
        self.assertTrue(flow.killed)
        self.assertIsNone(flow.response)


if __name__ == "__main__":
    unittest.main()
