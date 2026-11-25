import threading
import time
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from szu_guardian.connectivity import InternetStatus, PathReport, ProbeResult
from szu_guardian.models import AppConfig
from szu_guardian.monitor import MonitorController, _RunContext
from szu_guardian.network import AuthStatus, ConnectionResult


def path_report(status, path="direct"):
    return PathReport(
        path=path,
        status=status,
        probes=(
            ProbeResult("A", "https://a.test", status == InternetStatus.ONLINE, "test"),
            ProbeResult("B", "https://b.test", status == InternetStatus.ONLINE, "test"),
        ),
        latency_ms=20,
    )


def result(status=InternetStatus.BLOCKED, auth=AuthStatus.NOT_ATTEMPTED):
    return ConnectionResult(
        status=status,
        message=status.value,
        direct_report=path_report(status),
        system_report=path_report(status, "system"),
        latency_ms=20,
        auth_status=auth,
        auth_client_ip="172.30.1.2" if auth == AuthStatus.ACCEPTED else "",
    )


def config(**kwargs):
    values = dict(username="u", password="p", interval_minutes=60)
    values.update(kwargs)
    return AppConfig(**values)


class RecoveryCycleTests(unittest.TestCase):
    def setUp(self):
        self.context = _RunContext(1)
        self.controller = MonitorController(lambda _event: None, config)

    def test_degraded_path_never_triggers_wifi_or_reauthentication(self):
        client = Mock()
        client.ensure_connected.return_value = result(InternetStatus.DEGRADED)
        self.controller.client_factory = Mock(return_value=client)

        with patch("szu_guardian.wifi.recover_wifi") as recover:
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertEqual(final.status, InternetStatus.DEGRADED)
        recover.assert_not_called()
        client.ensure_connected.assert_called_once()

    def test_auth_rejection_never_triggers_wifi_recovery(self):
        client = Mock()
        client.ensure_connected.return_value = result(auth=AuthStatus.REJECTED)
        self.controller.client_factory = Mock(return_value=client)

        with patch("szu_guardian.wifi.recover_wifi") as recover:
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertEqual(final.auth_status, AuthStatus.REJECTED)
        recover.assert_not_called()

    def test_initial_accepted_auth_survives_recovery_exception(self):
        first = Mock()
        first.ensure_connected.return_value = result(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.check_connection.side_effect = OSError("DNS disappeared")
        self.controller.client_factory = Mock(side_effect=[first, second])

        with (
            patch("szu_guardian.wifi.recover_wifi") as recover,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
            patch("szu_guardian.monitor.RECOVERY_SETTLE_SECONDS", 0),
        ):
            recover.return_value.ready = False
            recover.return_value.changed = False
            final = self.controller._run_cycle(self.context, config())

        self.assertTrue(final.auth_succeeded)
        self.assertFalse(final.connected)
        self.assertEqual(final.auth_client_ip, "172.30.1.2")
        self.assertIn("DNS disappeared", final.message)

    def test_initial_network_exception_enters_recovery_instead_of_killing_thread(self):
        first = Mock()
        first.ensure_connected.side_effect = OSError("route changed")
        second = Mock()
        second.ensure_connected.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(side_effect=[first, second])

        with (
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
            patch("szu_guardian.monitor.RECOVERY_SETTLE_SECONDS", 0),
        ):
            final = self.controller._run_cycle(self.context, config())

        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)

    def test_accepted_auth_without_link_change_only_reruns_internet_check(self):
        first = Mock()
        first.ensure_connected.return_value = result(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.check_connection.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(side_effect=[first, second])

        with (
            patch("szu_guardian.wifi.recover_wifi") as recover,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
            patch("szu_guardian.monitor.RECOVERY_SETTLE_SECONDS", 0),
        ):
            recover.return_value.ready = True
            recover.return_value.changed = False
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)
        second.check_connection.assert_called_once()
        second.ensure_connected.assert_not_called()

    def test_changed_link_allows_fresh_full_authentication(self):
        first = Mock()
        first.ensure_connected.return_value = result(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.ensure_connected.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(side_effect=[first, second])

        with (
            patch("szu_guardian.wifi.recover_wifi") as recover,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
            patch("szu_guardian.monitor.RECOVERY_SETTLE_SECONDS", 0),
        ):
            recover.return_value.ready = True
            recover.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        second.ensure_connected.assert_called_once()


class DeadlockTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event), config
        )
        self.context = _RunContext(1)

    def test_six_cycles_reset_then_immediately_verify(self):
        verified = Mock()
        verified.ensure_connected.return_value = result()
        self.controller.client_factory = Mock(return_value=verified)

        with patch("szu_guardian.wifi.reset_wifi_interface") as reset:
            reset.return_value.changed = True
            reset.return_value.message = "链路已重建"
            for _ in range(6):
                final = self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid="SZU_WLAN"),
                    result(auth=AuthStatus.ACCEPTED),
                )

        reset.assert_called_once()
        verified.ensure_connected.assert_called_once()
        self.assertFalse(final.connected)  # 重置与重新获得 IP 都不是在线证据
        self.assertEqual(self.controller.auth_deadlock_count, 0)

    def test_no_reset_without_managed_ssid(self):
        with patch("szu_guardian.wifi.reset_wifi_interface") as reset:
            for _ in range(6):
                self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid=""),
                    result(auth=AuthStatus.ACCEPTED),
                )
        reset.assert_not_called()

    def test_system_online_does_not_count_as_campus_auth_deadlock(self):
        current = result(InternetStatus.DEGRADED, AuthStatus.ACCEPTED)
        with patch("szu_guardian.wifi.reset_wifi_interface") as reset:
            for _ in range(6):
                self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid="SZU_WLAN"),
                    current,
                )
        self.assertEqual(self.controller.auth_deadlock_count, 0)
        reset.assert_not_called()

    def test_online_resets_deadlock_counter(self):
        self.controller._auth_deadlock = 5
        self.controller._handle_auth_deadlock(
            self.context,
            config(wifi_ssid="SZU_WLAN"),
            result(InternetStatus.ONLINE),
        )
        self.assertEqual(self.controller.auth_deadlock_count, 0)


def shadowrocket_wedge(*, error_kind="dns"):
    direct = path_report(InternetStatus.ONLINE)
    kinds = (
        error_kind
        if isinstance(error_kind, (tuple, list))
        else (error_kind, error_kind, error_kind)
    )
    system = PathReport(
        path="system",
        status=InternetStatus.UNKNOWN,
        probes=tuple(
            ProbeResult(
                name,
                f"https://{name.lower()}.test",
                False,
                error_kind,
                error_kind=kind,
            )
            for name, kind in zip(("Apple", "Baidu", "Taobao"), kinds)
        ),
        latency_ms=10,
    )
    return ConnectionResult(
        status=InternetStatus.DEGRADED,
        message="物理直连正常，系统 DNS 失败",
        direct_report=direct,
        system_report=system,
        latency_ms=20,
    )


class ShadowrocketRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event), config
        )
        self.context = _RunContext(1)

    def test_feature_is_opt_in(self):
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            for _ in range(3):
                self.controller._handle_shadowrocket_transport_deadlock(
                    self.context, config(), shadowrocket_wedge()
                )
        restart.assert_not_called()

    def test_three_dns_cycles_restart_vpn_then_only_recheck(self):
        client = Mock()
        client.check_connection.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.vpn.restart_shadowrocket") as restart,
            patch("szu_guardian.monitor.SHADOWROCKET_RECOVERY_SETTLE_SECONDS", 0),
        ):
            restart.return_value.restarted = True
            restart.return_value.message = "已重建"
            for _ in range(3):
                final = self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    shadowrocket_wedge(),
                )

        restart.assert_called_once()
        client.check_connection.assert_called_once()
        client.ensure_connected.assert_not_called()
        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)

    def test_http_response_failure_does_not_restart_vpn(self):
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            for _ in range(3):
                self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    shadowrocket_wedge(error_kind="response"),
                )
        restart.assert_not_called()

    def test_mixed_proxy_tls_and_timeout_failures_can_restart_vpn(self):
        client = Mock()
        client.check_connection.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.vpn.restart_shadowrocket") as restart,
            patch("szu_guardian.monitor.SHADOWROCKET_RECOVERY_SETTLE_SECONDS", 0),
        ):
            restart.return_value.restarted = True
            restart.return_value.message = "已重建"
            for _ in range(3):
                final = self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    shadowrocket_wedge(error_kind=("tls", "proxy", "timeout")),
                )

        restart.assert_called_once()
        self.assertTrue(final.connected)

    def test_transport_wedge_uses_fast_retry_except_during_cooldown(self):
        current = shadowrocket_wedge(error_kind=("tls", "proxy", "timeout"))
        self.controller._shadowrocket_transport_failures = 1
        self.assertEqual(
            self.controller._next_wait_seconds(
                config(shadowrocket_recovery=True), current
            ),
            20,
        )
        self.controller._last_shadowrocket_restart = time.monotonic()
        self.assertEqual(
            self.controller._next_wait_seconds(
                config(shadowrocket_recovery=True), current
            ),
            5 * 60,
        )

    def test_failed_restart_stays_offline_and_obeys_cooldown(self):
        client = Mock()
        self.controller.client_factory = Mock(return_value=client)
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            restart.return_value.restarted = False
            restart.return_value.message = "启动失败"
            for _ in range(6):
                final = self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    shadowrocket_wedge(),
                )

        restart.assert_called_once()  # 第二组三轮处于冷却期
        client.check_connection.assert_not_called()
        self.assertFalse(final.connected)
        self.assertIn("冷却", final.message)

    def test_auth_evidence_covers_cycles_where_direct_dns_flaps(self):
        """11-24 22:13 形态：认证刚被接受，随后直连 DNS 失败、VPN 503/TLS EOF。"""
        client = Mock()
        client.check_connection.return_value = result(InternetStatus.ONLINE)
        self.controller.client_factory = Mock(return_value=client)
        self.controller.environment_provider = lambda: (("en0", "172.28.172.96"),)

        wedged = ConnectionResult(
            status=InternetStatus.UNKNOWN,
            message="双路径均未通过",
            direct_report=PathReport(
                path="direct",
                status=InternetStatus.UNKNOWN,
                probes=(),
                latency_ms=0,
                setup_error="无法直连解析 net.szu.edu.cn",
            ),
            system_report=PathReport(
                path="system",
                status=InternetStatus.UNKNOWN,
                probes=tuple(
                    ProbeResult(
                        name,
                        f"https://{name.lower()}.test",
                        False,
                        kind,
                        error_kind=kind,
                    )
                    for name, kind in (
                        ("Apple", "tls"),
                        ("Baidu", "proxy"),
                        ("Taobao", "proxy"),
                    )
                ),
                latency_ms=20,
            ),
            latency_ms=30,
            auth_status=AuthStatus.ACCEPTED,
            auth_client_ip="172.28.172.96",
        )

        with (
            patch("szu_guardian.vpn.restart_shadowrocket") as restart,
            patch("szu_guardian.monitor.SHADOWROCKET_RECOVERY_SETTLE_SECONDS", 0),
        ):
            restart.return_value.restarted = True
            restart.return_value.message = "已重建"
            for _ in range(3):
                final = self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    wedged,
                )

        restart.assert_called_once()
        self.assertTrue(final.connected)

    def test_recent_acceptance_counts_when_later_cycles_cannot_reauthenticate(self):
        controller = MonitorController(
            lambda _event: None,
            config,
            environment_provider=lambda: (("en0", "172.28.172.96"),),
        )
        controller._last_auth_accepted_at = time.monotonic() - 60
        later_cycle = replace(
            shadowrocket_wedge(),
            auth_status=AuthStatus.NOT_ATTEMPTED,
            auth_client_ip="",
        )
        later_cycle = replace(
            later_cycle,
            direct_report=PathReport(
                path="direct",
                status=InternetStatus.UNKNOWN,
                probes=(),
                latency_ms=0,
                setup_error="无法直连解析 net.szu.edu.cn",
            ),
        )
        self.assertTrue(controller._campus_link_evidence(later_cycle))
        self.assertTrue(
            controller._shadowrocket_transport_wedged(
                config(shadowrocket_recovery=True), later_cycle
            )
        )

    def test_expired_auth_evidence_does_not_restart_vpn(self):
        controller = MonitorController(
            lambda _event: None,
            config,
            environment_provider=lambda: (("en0", "172.28.172.96"),),
        )
        controller._last_auth_accepted_at = time.monotonic() - 3600
        cycle = replace(
            shadowrocket_wedge(),
            auth_status=AuthStatus.NOT_ATTEMPTED,
            auth_client_ip="",
            direct_report=PathReport(
                path="direct",
                status=InternetStatus.UNKNOWN,
                probes=(),
                latency_ms=0,
                setup_error="无法直连解析 net.szu.edu.cn",
            ),
        )
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            for _ in range(4):
                controller._handle_shadowrocket_transport_deadlock(
                    self.context, config(shadowrocket_recovery=True), cycle
                )
        restart.assert_not_called()

    def test_no_vpn_restart_when_physical_link_disappeared(self):
        controller = MonitorController(
            lambda _event: None,
            config,
            environment_provider=lambda: (),
        )
        controller._last_auth_accepted_at = time.monotonic() - 60
        wedged = replace(
            shadowrocket_wedge(),
            auth_status=AuthStatus.NOT_ATTEMPTED,
            auth_client_ip="",
            direct_report=PathReport(
                path="direct",
                status=InternetStatus.UNKNOWN,
                probes=(),
                latency_ms=0,
                setup_error="未找到可钉定的校园网物理网卡",
            ),
        )
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            for _ in range(4):
                controller._handle_shadowrocket_transport_deadlock(
                    self.context, config(shadowrocket_recovery=True), wedged
                )
        restart.assert_not_called()

    def test_stop_after_vpn_restart_suppresses_further_probe(self):
        self.controller.client_factory = Mock()
        with patch("szu_guardian.vpn.restart_shadowrocket") as restart:
            restart.return_value.restarted = True
            restart.return_value.message = "已重建"
            restart.side_effect = lambda **_kwargs: (
                self.context.stop_event.set(),
                restart.return_value,
            )[1]
            for _ in range(3):
                final = self.controller._handle_shadowrocket_transport_deadlock(
                    self.context,
                    config(shadowrocket_recovery=True),
                    shadowrocket_wedge(),
                )

        self.controller.client_factory.assert_not_called()
        self.assertFalse(final.connected)


class NetworkEnvironmentWatchTests(unittest.TestCase):
    def test_ip_change_interrupts_long_wait_immediately(self):
        events = []
        fingerprints = iter([(("en0", "172.28.1.2"),), ()])
        controller = MonitorController(
            lambda event: events.append(event),
            config,
            environment_provider=lambda: next(fingerprints),
        )
        context = _RunContext(1)
        context.wake_event.wait = Mock(return_value=False)

        controller._wait_between_cycles(context, 30 * 60)

        context.wake_event.wait.assert_called_once()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].state, "checking")
        self.assertIn("立即重新检测", events[0].message)

    def test_unchanged_environment_does_not_spin_or_emit(self):
        events = []
        controller = MonitorController(
            lambda event: events.append(event),
            config,
            environment_provider=lambda: (("en0", "172.28.1.2"),),
        )
        context = _RunContext(1)

        def finish_wait(_timeout):
            context.stop_event.set()
            return False

        context.wake_event.wait = Mock(side_effect=finish_wait)
        controller._wait_between_cycles(context, 30 * 60)
        self.assertEqual(events, [])

    def test_manual_check_still_wakes_without_polling_interface(self):
        provider = Mock(return_value=(("en0", "172.28.1.2"),))
        controller = MonitorController(
            lambda _event: None, config, environment_provider=provider
        )
        context = _RunContext(1)
        context.wake_event.wait = Mock(return_value=True)

        controller._wait_between_cycles(context, 30 * 60)

        provider.assert_called_once()  # 只取基线，没有再枚举接口
        context.wake_event.wait.assert_called_once()


class LifecycleTests(unittest.TestCase):
    def test_restart_creates_a_new_generation_instead_of_reviving_old_thread(self):
        controller = MonitorController(lambda _event: None, config)
        entered = []
        stopped = []

        def worker(context):
            entered.append(context.generation)
            context.stop_event.wait(2)
            stopped.append(context.generation)

        controller._run_loop = worker
        controller.start()
        first = controller._thread
        controller.restart()
        second = controller._thread

        self.assertIsNot(first, second)
        self.assertEqual(entered, [1, 2])
        controller.stop()
        self.assertEqual(stopped, [1, 2])

    def test_stop_suppresses_success_from_inflight_network_request(self):
        events = []
        controller = MonitorController(lambda event: events.append(event), config)

        def stop_and_return(_config, progress_callback=None):
            controller.stop()
            return result(InternetStatus.ONLINE)

        client = Mock()
        client.ensure_connected.side_effect = stop_and_return
        with patch.object(controller, "client_factory", return_value=client):
            controller.start()
            controller._thread.join(timeout=3)

        self.assertFalse(any(event.state == "online" for event in events))
        self.assertEqual(events[-1].state, "stopped")

    def test_unexpected_thread_death_clears_health_and_emits_stopped(self):
        events = []
        controller = MonitorController(
            lambda event: events.append(event),
            config_provider=lambda: (_ for _ in ()).throw(RuntimeError("config broken")),
        )
        with patch.object(controller, "client_factory", return_value=Mock()):
            controller.start()
            controller._thread.join(timeout=3)

        self.assertTrue(any(event.state == "offline" for event in events))
        self.assertEqual(events[-1].state, "stopped")


if __name__ == "__main__":
    unittest.main()
