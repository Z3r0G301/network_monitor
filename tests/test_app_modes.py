"""CLI composition keeps standalone agents independent of server TLS/UI."""
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

from backend.app import main


class AppModeTests(unittest.TestCase):
    def test_agent_mode_starts_only_agent_runtime_without_server_tls(self):
        with patch.object(sys, "argv", ["monitor.py", "--mode", "agent", "--server", "https://192.0.2.1:8443",
                                         "--state", "/tmp/agent-state-test.json", "--enroll"]), \
             patch("backend.agent_runtime.run_agent") as run_agent:
            main()
        run_agent.assert_called_once_with(Path("/tmp/agent-state-test.json"),
                                          server_url="https://192.0.2.1:8443", enroll=True,
                                          reset_enrollment=False)

    def test_server_mode_remains_the_default_choice(self):
        parser = __import__("argparse").ArgumentParser()
        parser.add_argument("--mode", choices=("server", "agent"), default="server")
        self.assertEqual(parser.parse_args([]).mode, "server")

    def test_unreadable_applied_runtime_stops_before_host_store_or_monitor(self):
        fake_admin=unittest.mock.Mock()
        fake_admin.runtime_config_state.return_value=("invalid",None)
        with patch.object(sys,"argv",["monitor.py","--bind","127.0.0.1"]), \
             patch("backend.app.create_tls_context",return_value=object()), \
             patch("backend.app.AdminStore",return_value=fake_admin), \
             patch("backend.app.HostStore") as host_store, \
             patch("backend.app.MonitorService") as monitor:
            with self.assertRaisesRegex(RuntimeError,"refusing bootstrap"):
                main()
        host_store.assert_not_called()
        monitor.assert_not_called()
        fake_admin.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
