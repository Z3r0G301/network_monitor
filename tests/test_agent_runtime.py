"""Standalone agent fail-closed lease and identity tests."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from backend.agent_runtime import ProbeLease, AgentCoordinator, _new_enrollment
from backend.config import RuntimeConfig, MonitorConfig
from backend.service import MonitorService
from backend.store import HostStore
from backend.scopes import ScopeSpec
from backend.scheduler import ScopedProbeJob
from backend.probes import RouteInfo
from backend.agent_client import AgentState
from backend.agent_runtime import AgentRuntime


class AgentRuntimeTests(unittest.TestCase):
    def test_enrollment_aborts_if_hidden_token_prompt_falls_back_to_echo(self):
        import getpass
        import warnings
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            def insecure_prompt(_prompt):
                warnings.warn("terminal echo unavailable", getpass.GetPassWarning)
                return "a-token-that-must-not-be-read-visibly"
            with patch("builtins.input", return_value="https://127.0.0.1:8443"), \
                 patch("backend.agent_runtime.getpass.getpass", side_effect=insecure_prompt):
                with self.assertRaisesRegex(RuntimeError, "sin eco"):
                    _new_enrollment(state_path, None)
            self.assertFalse(state_path.exists())

    def test_reset_enrollment_replaces_old_identity_only_after_new_enrollment(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            old = AgentState.create(path, "https://127.0.0.1:8443", "a" * 64,
                                    credential="ag1." + "a" * 43)
            old.data["agent_id"] = "old-agent"
            old.save()
            def new_enrollment(replacement_path, endpoint):
                self.assertEqual(endpoint, old.data["server_url"])
                state = AgentState.create(replacement_path, endpoint, "b" * 64,
                    credential="ag1." + "b" * 43)
                state.data["agent_id"] = "new-agent"
                state.save()
                return state
            with patch("builtins.input", return_value="REVOCADO"), \
                 patch("backend.agent_runtime._new_enrollment", side_effect=new_enrollment), \
                 patch("backend.agent_runtime.AgentRuntime") as runtime:
                from backend.agent_runtime import run_agent
                run_agent(path, reset_enrollment=True)
            loaded = AgentState.load(path)
            self.assertEqual(loaded.data["agent_id"], "new-agent")
            self.assertEqual(loaded.data["fingerprint"], "b" * 64)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertFalse(Path(str(path) + ".replacement").exists())
            runtime.return_value.run_forever.assert_called_once()

    def test_lease_expiry_blocks_probe_runner_and_revoke_is_immediate(self):
        lease = ProbeLease()
        service = MonitorService(object(), MonitorConfig(), agent_id="agent-test", lease=lease)
        runner = unittest.mock.Mock(return_value="launched")

        self.assertEqual(service._run_if_leased(runner).failure_kind, "lease_expired")
        runner.assert_not_called()
        with patch("backend.agent_runtime.time.monotonic", return_value=100):
            lease.renew(15)
        with patch("backend.agent_runtime.time.monotonic", return_value=114.9):
            self.assertEqual(service._run_if_leased(runner), "launched")
        with patch("backend.agent_runtime.time.monotonic", return_value=115):
            self.assertEqual(service._run_if_leased(runner).failure_kind, "lease_expired")
        lease.revoke()
        runner.assert_called_once()

    def test_outbox_backpressure_pauses_before_probe_dispatch(self):
        lease = ProbeLease()
        capacity = {"available": True}
        lease.set_capacity_check(lambda: capacity["available"])
        lease.renew(15)
        self.assertTrue(lease.valid())
        capacity["available"] = False
        self.assertFalse(lease.valid())

    def test_coordinator_rejects_scopes_owned_by_another_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HostStore(Path(tmp) / "hosts.db")
            coordinator = AgentCoordinator(store, "agent-test", RuntimeConfig(1, (), 4, 900))
            scope = ScopeSpec.from_mapping({"id":"d202965a-4c63-45da-94ba-6e4340d272d6",
                "slug":"foreign", "name":"Foreign", "cidr":"198.51.100.0/29",
                "mode":"l3", "collector_id":"other-agent", "interface":"eth0",
                "methods":["icmp"], "enabled":False,
                "probe_profile":{"interval_seconds":5,"timeout_seconds":1,"retry_delays_seconds":[1,2],
                    "max_in_flight":2,"discovery_rate_per_second":1,"max_candidates":16,"tcp_ports":[443]}})
            try:
                with self.assertRaisesRegex(ValueError, "another agent"):
                    coordinator.apply(RuntimeConfig(2, (scope,), 4, 900))
            finally:
                store.close()

    def test_expired_lease_prevents_actual_command_at_the_probe_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=HostStore(Path(tmp)/"hosts.db")
            scope=ScopeSpec.from_mapping({"id":"d202965a-4c63-45da-94ba-6e4340d272d6",
                "slug":"remote","name":"Remote","cidr":"198.51.100.0/29","mode":"l3",
                "collector_id":"agent-test","interface":"eth0","methods":["icmp"],"enabled":True,
                "probe_profile":{"interval_seconds":5,"timeout_seconds":1,"retry_delays_seconds":[1,2],
                    "max_in_flight":2,"discovery_rate_per_second":1,"max_candidates":16,"tcp_ports":[443]}})
            config=RuntimeConfig(2,(scope,),4,900)
            store.apply_scopes((scope,),2)
            coordinator=AgentCoordinator(store,"agent-test",config)
            lease=ProbeLease()
            service=MonitorService(store,MonitorConfig(),"agent-test",lease)
            service.apply_runtime(config)
            job=ScopedProbeJob(scope.id,"agent-test",None,"198.51.100.2","icmp","198.51.100.2",
                "discovery",2,None,1)
            try:
                with patch("backend.service.route_for_destination",return_value=RouteInfo("eth0","192.0.2.1")), \
                     patch("backend.service.ping_host") as ping:
                    result=service.execute_scoped(job,scope,coordinator)
                self.assertEqual(result.failure_kind,"lease_expired")
                ping.assert_not_called()
                self.assertEqual(store.active_hosts(scope.id),[])
            finally:
                service.stop()
                store.close()

    def test_expired_lease_skips_planning_entirely(self):
        store=Mock()
        scope=ScopeSpec.from_mapping({"id":"d202965a-4c63-45da-94ba-6e4340d272d6",
            "slug":"remote","name":"Remote","cidr":"198.51.100.0/29","mode":"l3",
            "collector_id":"agent-test","interface":"eth0","methods":["icmp"],"enabled":True,
            "probe_profile":{"interval_seconds":5,"timeout_seconds":1,"retry_delays_seconds":[1,2],
                "max_in_flight":2,"discovery_rate_per_second":1,"max_candidates":16,"tcp_ports":[443]}})
        config=RuntimeConfig(2,(scope,),4,900)
        coordinator=AgentCoordinator(store,"agent-test",config)
        lease=ProbeLease()
        service=MonitorService(store,MonitorConfig(),"agent-test",lease)
        service.apply_runtime(config)
        try:
            self.assertEqual(service.dispatch_runtime(coordinator),[])
            store.scoped_scheduler_snapshot.assert_not_called()
        finally:
            service.stop()

    def test_control_applies_only_its_configuration_and_renews_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=AgentState.create(Path(tmp)/"state.json","https://127.0.0.1:8443","a"*64)
            state.data["agent_id"]="agent-test"
            state.save()
            runtime=AgentRuntime(state)
            scope=ScopeSpec.from_mapping({"id":"d202965a-4c63-45da-94ba-6e4340d272d6",
                "slug":"remote","name":"Remote","cidr":"198.51.100.0/29","mode":"l3",
                "collector_id":"agent-test","interface":"eth0","methods":["icmp"],"enabled":False,
                "probe_profile":{"interval_seconds":5,"timeout_seconds":1,"retry_delays_seconds":[1,2],
                    "max_in_flight":2,"discovery_rate_per_second":1,"max_candidates":16,"tcp_ports":[443]}})
            runtime.client=Mock()
            runtime.client.control.return_value={"lease_seconds":15,"config":RuntimeConfig(2,(scope,),4,900).public_snapshot()}
            runtime.client.flush_outbox.return_value=0
            try:
                runtime._control_once()
                self.assertTrue(runtime.lease.valid())
                self.assertEqual(runtime.coordinator.config().scopes,(scope,))
                self.assertEqual(runtime.coordinator.config().revision,2)
                runtime.client.flush_outbox.assert_called_once_with(state,2)
            finally:
                runtime.monitor.stop()
                runtime.store.close()


if __name__ == "__main__":
    unittest.main()
