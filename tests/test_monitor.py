"""调度和生命周期测试；选路的完整场景见 test_recovery.py。"""

import unittest
from unittest.mock import Mock

from szu_guardian.connectivity import InternetStatus as Status
from szu_guardian.links import Link, Links
from szu_guardian.models import AppConfig
from szu_guardian.monitor import MonitorController, _RunContext
from szu_guardian.network import AuthStatus, ConnectionResult
from szu_guardian.recovery import Selection


WIFI = Link("en0", "172.28.1.2", True)
WIRED = Link("en6", "172.31.1.2", True)


class NetworkEnvironmentWatchTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.context = _RunContext(1)
        self.provider = Mock()
        self.controller = MonitorController(
            self.events.append, AppConfig, environment_provider=self.provider
        )

    def test_ip_change_interrupts_long_wait_immediately(self):
        self.provider.side_effect = [Links(wifi=WIFI), Links()]
        self.context.wake_event.wait = Mock(return_value=False)
        self.controller._wait_between_cycles(self.context, 1800)
        self.context.wake_event.wait.assert_called_once()
        self.assertIn("立即重新检测", self.events[0].message)

    def test_link_active_without_ip_wakes_while_wifi_still_healthy(self):
        self.provider.return_value = Links(Link("en6", active=True), WIFI)
        self.context.wake_event.wait = Mock()
        self.controller._wait_between_cycles(self.context, 1800, Links(Link("en6"), WIFI))
        self.context.wake_event.wait.assert_not_called()
        self.assertEqual(self.events[0].state, "checking")

    def test_change_during_previous_recovery_is_not_lost_as_new_baseline(self):
        self.provider.return_value = Links(WIRED, WIFI)
        self.context.wake_event.wait = Mock()
        self.controller._wait_between_cycles(self.context, 1800, Links(wifi=WIFI))
        self.context.wake_event.wait.assert_not_called()
        self.assertEqual(len(self.events), 1)

    def test_missing_snapshot_does_not_simulate_unplug(self):
        self.provider.side_effect = [OSError(), Links(WIRED)]
        self.context.wake_event.wait = Mock(side_effect=[False, True])
        self.controller._wait_between_cycles(self.context, 60, Links(WIRED))
        self.assertFalse(self.events)
        self.assertEqual(self.context.wake_event.wait.call_count, 2)

    def test_manual_check_wakes_without_polling_again(self):
        self.context.wake_event.set()
        self.controller._wait_between_cycles(self.context, 1800)
        self.provider.assert_called_once()
        self.assertFalse(self.events)

    def test_no_busy_loop_after_cancellation(self):
        self.context.stop_event.set()
        self.controller._wait_between_cycles(self.context, 60)
        self.provider.assert_not_called()

    def test_deadlines_bound_even_a_long_configured_interval(self):
        config = AppConfig(interval_minutes=30)
        for state, label, seconds in ((Status.ONLINE, "有线", 90), (Status.ONLINE, "Wi-Fi", 30),
                                      (Status.UNKNOWN, "", 15), (Status.DEGRADED, "Wi-Fi", 15)):
            with self.subTest(state=state, label=label):
                result = ConnectionResult(state, "", auth_status=AuthStatus.REJECTED)
                self.assertEqual(self.controller._next_wait_seconds(config, Selection(result, label)), seconds)


class LifecycleTests(unittest.TestCase):
    def test_restart_creates_a_new_generation_instead_of_reviving_old_thread(self):
        controller = MonitorController(lambda _event: None, AppConfig)
        entered, stopped = [], []

        def worker(context):
            entered.append(context.generation)
            context.stop_event.wait(2)
            stopped.append(context.generation)

        controller._run_loop = worker
        controller.start()
        first = controller._thread
        controller.restart()
        second = controller._thread
        controller.stop()
        self.assertIsNot(first, second)
        self.assertEqual(entered, [1, 2])
        self.assertEqual(stopped, [1, 2])

    def test_stop_suppresses_success_from_inflight_network_request(self):
        events = []
        selector = Mock()
        controller = MonitorController(events.append, AppConfig, selector=selector)

        def stop_and_return(_config, **_kwargs):
            controller.stop()
            return Selection(ConnectionResult(Status.ONLINE, "成功"))

        selector.run.side_effect = stop_and_return
        controller.start()
        controller._thread.join(timeout=3)
        self.assertFalse(any(event.state == "online" for event in events))
        self.assertEqual(events[-1].state, "stopped")

    def test_unexpected_thread_death_clears_health_and_emits_stopped(self):
        events = []
        controller = MonitorController(
            events.append, lambda: (_ for _ in ()).throw(RuntimeError("config broken")),
        )
        controller.start()
        controller._thread.join(timeout=3)
        self.assertTrue(any(event.state == "offline" for event in events))
        self.assertEqual(events[-1].state, "stopped")

    def test_one_final_verdict_per_cycle_and_transient_error_not_fatal(self):
        events = []
        selector = Mock(last_links=Links(wifi=WIFI))
        selector.run.side_effect = [
            OSError("sensitive data"),
            Selection(ConnectionResult(Status.ONLINE, "恢复", recovered=True), "Wi-Fi", "en0"),
        ]
        controller = MonitorController(events.append, AppConfig, selector=selector)
        context = _RunContext(1)

        def wait(ctx, seconds, baseline):
            if selector.run.call_count == 2:
                ctx.stop_event.set()

        controller._wait_between_cycles = wait
        controller._run_loop(context)
        self.assertEqual([e.state for e in events if e.state in ("online", "offline")],
                         ["offline", "online"])
        self.assertEqual([e.link for e in events if e.recovered], ["Wi-Fi en0"])
        self.assertNotIn("sensitive data", str(events))
        self.assertTrue(all(e.generation == 1 for e in events))

    def test_degraded_is_not_green_and_keeps_diagnostics(self):
        result = ConnectionResult(Status.DEGRADED, "未通过", auth_client_ip=WIFI.ip)
        event = MonitorController._result_event(Selection(result))
        self.assertEqual(event.state, "degraded")
        self.assertIn(WIFI.ip, event.details[0])
