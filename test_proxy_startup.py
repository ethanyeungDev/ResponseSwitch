import unittest
from unittest.mock import Mock, patch

import app


class ProxyStartupTests(unittest.TestCase):
    def test_1_early_exit_reports_failure(self):
        process = Mock()
        process.poll.return_value = 2
        with self.assertRaisesRegex(ValueError, "exited during startup \\(code 2\\)"):
            app.wait_for_proxy_start(process, {"mode": "local"})

    def test_2_regular_mode_waits_for_listening_socket(self):
        process = Mock()
        process.poll.return_value = None
        clock = [0.0]

        def advance(seconds):
            clock[0] += seconds

        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        with patch.object(app.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(app.time, "sleep", side_effect=advance), \
             patch.object(app.socket, "create_connection", return_value=connection) as connect:
            app.wait_for_proxy_start(process, {"mode": "regular"})
        self.assertGreaterEqual(clock[0], 0.5)
        connect.assert_called_with((app.HOST, app.PROXY_PORT), timeout=0.1)

    # Test 3 (mobile connection) disabled with the mobile mode.
    # def test_3_mobile_connects_and_restores_device_proxy(self):
    #     commands = []
# 
    #     def fake_adb(*args, serial=None):
    #         commands.append((args, serial))
    #         if args == ("devices",):
    #             return "List of devices attached\nphone-1\tdevice"
    #         if args == ("shell", "settings", "get", "global", "http_proxy"):
    #             return "192.0.2.1:8888"
    #         return ""
# 
    #     with patch.object(app, "adb", side_effect=fake_adb):
    #         app.connect_mobile()
    #         self.assertEqual(app.MOBILE_DEVICE, "phone-1")
    #         app.disconnect_mobile()
    #     self.assertIn((("reverse", "tcp:8080", "tcp:8080"), "phone-1"), commands)
    #     self.assertIn((("shell", "settings", "put", "global", "http_proxy", "192.0.2.1:8888"), "phone-1"), commands)
    #     self.assertIsNone(app.MOBILE_DEVICE)


if __name__ == "__main__":
    unittest.main()
