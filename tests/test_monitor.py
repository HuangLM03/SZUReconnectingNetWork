import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from szu_guardian.connectivity import InternetStatus, PathReport, ProbeResult
from szu_guardian.models import AppConfig
from szu_guardian.monitor import MonitorController, _RunContext
from szu_guardian.network import AuthStatus, ConnectionResult
from szu_guardian.vpn import VpnActionResult
from szu_guardian.wired import WiredLink


CLIENT_IP = "172.30.1.2"


def path_report(status, path="direct"):
    probes = ()
    if status == InternetStatus.ONLINE:
        probes = tuple(
            ProbeResult(name, f"https://{name.lower()}.test", True, "verified")
            for name in ("Apple", "Baidu")
        )
    return PathReport(path=path, status=status, probes=probes, latency_ms=20)


def connection(
    direct=InternetStatus.BLOCKED,
    system="same",
    auth=AuthStatus.NOT_ATTEMPTED,
):
    """与 network._combine_reports 相同的聚合语义；system=None 表示只测了直连。"""
    if system == "same":
        system = direct
    accepted = auth == AuthStatus.ACCEPTED
    if system is None:
        return ConnectionResult(
            direct,
            direct.value,
            path_report(direct),
            None,
            20,
            auth_status=auth,
            auth_client_ip=CLIENT_IP if accepted else "",
        )
    if direct == InternetStatus.ONLINE and system == InternetStatus.ONLINE:
        status = InternetStatus.ONLINE
    elif (
        InternetStatus.ONLINE in (direct, system)
        or InternetStatus.DEGRADED in (direct, system)
    ):
        status = InternetStatus.DEGRADED
    elif direct == InternetStatus.BLOCKED and system == InternetStatus.BLOCKED:
        status = InternetStatus.BLOCKED
    else:
        status = InternetStatus.UNKNOWN
    return ConnectionResult(
        status,
        status.value,
        path_report(direct),
        path_report(system, "system"),
        20,
        auth_status=auth,
        auth_client_ip=CLIENT_IP if accepted else "",
    )


def online():
    """物理直连与系统应用路径都严格通过。"""
    return connection(InternetStatus.ONLINE, InternetStatus.ONLINE)


def config(**kwargs):
    values = dict(username="u", password="p", interval_minutes=60)
    values.update(kwargs)
    return AppConfig(**values)


def disable_recovery_delays(testcase):
    """恢复流程里的稳定等待 / 重试间隔在测试中置零，避免真实睡眠。"""
    for name in ("RECOVERY_SETTLE_SECONDS", "RECOVERY_RETRY_DELAY"):
        patcher = patch(f"szu_guardian.monitor.{name}", 0)
        patcher.start()
        testcase.addCleanup(patcher.stop)


def assume_healthy_system_network(testcase):
    """默认假定 macOS 已有默认网络；专门测「系统卡住」的用例再自行覆盖。"""
    patcher = patch("szu_guardian.system_network.has_default_network", return_value=True)
    patcher.start()
    testcase.addCleanup(patcher.stop)


def network_states(*values):
    """依次返回 values，最后一个值一直保持。"""
    remaining = list(values)

    def next_value():
        return remaining.pop(0) if len(remaining) > 1 else remaining[0]

    return next_value


class RecoveryCycleTests(unittest.TestCase):
    def setUp(self):
        self.context = _RunContext(1)
        self.controller = MonitorController(lambda _event: None, config)
        disable_recovery_delays(self)
        assume_healthy_system_network(self)

    def test_healthy_network_only_checks_and_never_enters_recovery(self):
        client = Mock()
        client.check_connection.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.ONLINE
        )
        self.controller.client_factory = Mock(return_value=client)

        with patch("szu_guardian.wifi.recover_wifi") as recover:
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        self.assertFalse(final.recovered)
        self.assertTrue(client.check_connection.call_args.kwargs["include_system"])
        client.ensure_connected.assert_not_called()
        recover.assert_not_called()

    def test_degraded_path_never_triggers_wifi_or_reauthentication(self):
        client = Mock()
        client.check_connection.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.BLOCKED
        )
        self.controller.client_factory = Mock(return_value=client)

        with patch("szu_guardian.wifi.recover_wifi") as recover:
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertEqual(final.status, InternetStatus.DEGRADED)
        recover.assert_not_called()
        client.ensure_connected.assert_not_called()

    def test_auth_rejection_never_triggers_wifi_recovery(self):
        client = Mock()
        client.check_connection.return_value = connection(
            auth=AuthStatus.REJECTED
        )
        self.controller.client_factory = Mock(return_value=client)

        with patch("szu_guardian.wifi.recover_wifi") as recover:
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertEqual(final.auth_status, AuthStatus.REJECTED)
        recover.assert_not_called()
        client.ensure_connected.assert_not_called()

    def test_outage_authenticates_and_keeps_failure_when_verification_fails(self):
        client = Mock()
        client.check_connection.return_value = connection()
        client.ensure_connected.return_value = connection(auth=AuthStatus.ACCEPTED)
        self.controller.client_factory = Mock(return_value=client)

        final = self.controller._run_cycle(self.context, config())

        self.assertFalse(final.connected)
        self.assertTrue(final.auth_succeeded)
        client.ensure_connected.assert_called_once()
        self.assertTrue(client.ensure_connected.call_args.kwargs["include_system"])

    def test_initial_accepted_auth_survives_recovery_exception(self):
        first = Mock()
        first.check_connection.return_value = connection(auth=AuthStatus.ACCEPTED)
        first.ensure_connected.return_value = connection(auth=AuthStatus.ACCEPTED)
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
        self.assertEqual(final.auth_client_ip, CLIENT_IP)
        self.assertIn("DNS disappeared", final.message)

    def test_initial_network_exception_enters_recovery_instead_of_killing_thread(self):
        first = Mock()
        first.check_connection.side_effect = OSError("route changed")
        second = Mock()
        second.ensure_connected.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.ONLINE
        )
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
        first.check_connection.return_value = connection(auth=AuthStatus.ACCEPTED)
        first.ensure_connected.return_value = connection(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.check_connection.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.ONLINE
        )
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
        first.check_connection.return_value = connection(auth=AuthStatus.ACCEPTED)
        first.ensure_connected.return_value = connection(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.ensure_connected.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.ONLINE
        )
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


class VpnPauseResumeTests(unittest.TestCase):
    """断网 → 先关闭 Shadowrocket → 只凭物理直连恢复 → 成功后再开启并复测。"""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_path = Path(directory.name) / "vpn-restore.pending"
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event),
            config,
            restore_state_path=self.state_path,
        )
        self.context = _RunContext(1)
        self.enabled = config(shadowrocket_recovery=True)
        disable_recovery_delays(self)
        assume_healthy_system_network(self)
        targets = (
            ("stop_shadowrocket", True, "Shadowrocket 已暂时关闭"),
            ("start_shadowrocket", True, "Shadowrocket 已重新开启"),
        )
        for name, ok, message in targets:
            patcher = patch(
                f"szu_guardian.vpn.{name}",
                return_value=VpnActionResult(ok=ok, message=message, changed=True),
            )
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        patcher = patch("szu_guardian.monitor.VPN_RESUME_SETTLE_SECONDS", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def use_client(self, checks, ensure=None):
        client = Mock()
        client.check_connection.side_effect = checks
        client.ensure_connected.return_value = ensure or connection()
        self.controller.client_factory = Mock(return_value=client)
        return client

    def reconnecting_messages(self):
        return [event.message for event in self.events if event.state == "reconnecting"]

    def test_feature_is_opt_in_and_requires_direct_mode(self):
        for current in (config(), config(shadowrocket_recovery=True, direct_mode=False)):
            client = self.use_client([connection()])
            self.controller._run_cycle(self.context, current)
            client.check_connection.assert_called_once()

        self.stop_shadowrocket.assert_not_called()
        self.start_shadowrocket.assert_not_called()

    def test_healthy_network_never_touches_vpn(self):
        self.use_client([connection(InternetStatus.ONLINE, InternetStatus.ONLINE)])

        final = self.controller._run_cycle(self.context, self.enabled)

        self.assertTrue(final.connected)
        self.stop_shadowrocket.assert_not_called()
        self.start_shadowrocket.assert_not_called()

    def test_outage_pauses_vpn_then_recovers_on_direct_path_before_resuming(self):
        client = self.use_client(
            [
                connection(),  # 首次检测：两条路径都不通，VPN 还开着
                connection(system=None),  # VPN 关闭后只凭物理直连重测
                connection(InternetStatus.ONLINE, InternetStatus.ONLINE),  # 重开 VPN 后完整复测
            ],
            ensure=connection(InternetStatus.ONLINE, system=None, auth=AuthStatus.ACCEPTED),
        )

        final = self.controller._run_cycle(self.context, self.enabled)

        self.stop_shadowrocket.assert_called_once()
        self.start_shadowrocket.assert_called_once()
        self.assertFalse(client.check_connection.call_args_list[1].kwargs["include_system"])
        self.assertFalse(client.ensure_connected.call_args.kwargs["include_system"])
        # VPN 重开后的完整复测默认两条路径都测
        self.assertTrue(client.check_connection.call_args_list[2].kwargs.get("include_system", True))
        messages = self.reconnecting_messages()
        self.assertLess(
            next(i for i, m in enumerate(messages) if m.startswith("已暂时关闭")),
            next(i for i, m in enumerate(messages) if m.startswith("校园网已恢复，正在重新开启")),
        )
        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)
        self.assertEqual(final.message, "互联网已恢复，Shadowrocket 已重新开启")
        self.assertFalse(self.controller.vpn_restore_pending)
        self.assertFalse(self.state_path.exists())

    def test_failed_recovery_leaves_vpn_off_and_says_so(self):
        self.use_client(
            [connection(), connection(system=None)],
            ensure=connection(system=None, auth=AuthStatus.ACCEPTED),
        )

        final = self.controller._run_cycle(self.context, self.enabled)
        shown = self.controller._annotate_vpn_state(self.enabled, final)

        self.stop_shadowrocket.assert_called_once()
        self.start_shadowrocket.assert_not_called()
        self.assertFalse(final.connected)
        self.assertTrue(self.controller.vpn_restore_pending)
        self.assertTrue(self.state_path.exists())
        self.assertIn("Shadowrocket 已暂时关闭", shown.message)

    def test_next_cycle_checks_direct_only_and_resumes_vpn_without_reauthenticating(self):
        self.controller._set_restore_pending(True)
        client = self.use_client(
            [
                connection(InternetStatus.ONLINE, system=None),
                connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
            ]
        )

        final = self.controller._run_cycle(self.context, self.enabled)

        self.assertFalse(client.check_connection.call_args_list[0].kwargs["include_system"])
        client.ensure_connected.assert_not_called()
        self.stop_shadowrocket.assert_not_called()
        self.start_shadowrocket.assert_called_once()
        self.assertTrue(final.connected)
        self.assertFalse(final.recovered)  # 本轮一开始就是正常的，不算“恢复”
        self.assertFalse(self.controller.vpn_restore_pending)

    def test_failed_resume_keeps_restore_intent_and_tells_user(self):
        self.controller._set_restore_pending(True)
        self.start_shadowrocket.return_value = VpnActionResult(
            ok=False, message="系统拒绝了启动命令，请手动打开 Shadowrocket 连接"
        )
        self.use_client(
            [
                connection(InternetStatus.ONLINE, system=None),
                connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
            ]
        )

        final = self.controller._run_cycle(self.context, self.enabled)

        self.assertTrue(self.controller.vpn_restore_pending)
        self.assertTrue(self.state_path.exists())
        self.assertTrue(final.connected)  # VPN 关着但直连可用，如实报告
        self.assertIn("无法自动重新开启", final.message)
        self.assertIn("请手动打开", final.message)

    def test_resume_with_failed_recheck_is_not_online_and_starts_cooldown(self):
        self.controller._set_restore_pending(True)
        client = self.use_client(
            [
                connection(InternetStatus.ONLINE, system=None),
                connection(InternetStatus.ONLINE, InternetStatus.BLOCKED),
                connection(InternetStatus.ONLINE, InternetStatus.BLOCKED),  # 冷却中的下一轮
            ]
        )

        final = self.controller._run_cycle(self.context, self.enabled)
        self.controller._run_cycle(self.context, self.enabled)
        shown = self.controller._annotate_vpn_state(self.enabled, final)

        self.start_shadowrocket.assert_called_once()
        self.stop_shadowrocket.assert_not_called()  # 冷却中没有再次关闭
        self.assertEqual(client.check_connection.call_count, 3)
        self.assertFalse(final.connected)
        self.assertFalse(final.recovered)
        self.assertFalse(self.controller.vpn_restore_pending)  # VPN 已开回，不欠恢复
        self.assertIn("30 分钟内不再自动开关", final.message)
        self.assertIn("冷却中", shown.message)

    def test_real_outage_still_pauses_vpn_during_cooldown(self):
        self.controller._last_vpn_resume_failure = time.monotonic()
        self.use_client([connection(), connection(system=None)])

        self.controller._run_cycle(self.context, self.enabled)

        self.stop_shadowrocket.assert_called_once()
        self.assertTrue(self.controller.vpn_restore_pending)

    def test_rejected_stop_reports_reason_and_recovers_with_vpn_untouched(self):
        self.stop_shadowrocket.return_value = VpnActionResult(
            ok=False, message="无法停止 Shadowrocket：denied"
        )
        client = self.use_client(
            [connection()],
            ensure=connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
        )

        final = self.controller._run_cycle(self.context, self.enabled)

        client.check_connection.assert_called_once()  # 没有发生「关闭后仅直连」的二次检测
        self.assertTrue(client.ensure_connected.call_args.kwargs["include_system"])
        self.assertFalse(self.controller.vpn_restore_pending)
        self.start_shadowrocket.assert_not_called()
        self.assertTrue(any("无法暂时关闭 Shadowrocket" in m for m in self.reconnecting_messages()))
        self.assertTrue(final.connected)

    def test_vpn_already_off_is_not_ours_to_restore(self):
        self.stop_shadowrocket.return_value = VpnActionResult(ok=True, message="本来就未连接")
        client = self.use_client(
            [connection()],
            ensure=connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
        )

        final = self.controller._run_cycle(self.context, self.enabled)

        self.assertFalse(self.controller.vpn_restore_pending)
        self.assertTrue(client.ensure_connected.call_args.kwargs["include_system"])
        self.start_shadowrocket.assert_not_called()
        self.assertIn("本来就未连接", " ".join(self.reconnecting_messages()))
        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)

    def test_stop_during_vpn_pause_prevents_further_recovery(self):
        def stop_now(**_kwargs):
            self.context.stop_event.set()
            return VpnActionResult(ok=True, message="已暂时关闭", changed=True)

        self.stop_shadowrocket.side_effect = stop_now
        client = self.use_client([connection()])

        final = self.controller._run_cycle(self.context, self.enabled)

        client.check_connection.assert_called_once()
        client.ensure_connected.assert_not_called()
        self.start_shadowrocket.assert_not_called()
        self.assertFalse(final.connected)

    def test_restore_intent_survives_monitor_restart(self):
        self.controller._set_restore_pending(True)

        fresh = MonitorController(
            lambda _event: None, config, restore_state_path=self.state_path
        )
        self.assertTrue(fresh._read_restore_pending())
        self.controller._set_restore_pending(False)
        self.assertFalse(self.state_path.exists())
        self.assertFalse(fresh._read_restore_pending())
        self.assertFalse(
            MonitorController(lambda _event: None, config)._read_restore_pending()
        )

    def test_interface_reset_recovery_also_resumes_vpn(self):
        self.controller._set_restore_pending(True)
        managed = config(shadowrocket_recovery=True, wifi_ssid="SZU_WLAN")
        verified = Mock()
        verified.ensure_connected.return_value = connection(
            InternetStatus.ONLINE, system=None
        )
        verified.check_connection.return_value = connection(
            InternetStatus.ONLINE, InternetStatus.ONLINE
        )
        self.controller.client_factory = Mock(return_value=verified)

        with patch("szu_guardian.wifi.reset_wifi_interface") as reset:
            reset.return_value.changed = True
            stuck = connection(auth=AuthStatus.ACCEPTED)
            for _ in range(6):  # 连续 6 轮僵局后才重置接口
                after_reset = self.controller._handle_auth_deadlock(
                    self.context, managed, stuck
                )
            final = self.controller._resume_vpn_after_recovery(
                self.context, managed, after_reset, recovered=True
            )

        reset.assert_called_once()
        self.assertFalse(verified.ensure_connected.call_args.kwargs["include_system"])
        self.start_shadowrocket.assert_called_once()
        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)
        self.assertFalse(self.controller.vpn_restore_pending)

    def test_full_loop_emits_one_recovered_online_event(self):
        self.use_client(
            [
                connection(),
                connection(system=None),
                connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
            ],
            ensure=connection(InternetStatus.ONLINE, system=None, auth=AuthStatus.ACCEPTED),
        )
        self.controller.config_provider = Mock(return_value=self.enabled)
        # 第一轮结束后立即停止，只观察这一轮。
        self.controller._wait_between_cycles = Mock(
            side_effect=lambda context, _seconds: context.stop_event.set()
        )

        self.controller._run_loop(self.context)

        online = [event for event in self.events if event.state == "online"]
        self.assertEqual(len(online), 1)
        self.assertTrue(online[0].recovered)
        self.assertEqual(online[0].message, "互联网已恢复，Shadowrocket 已重新开启")
        self.assertEqual(self.events[-1].state, "stopped")


class SystemNetworkNudgeTests(unittest.TestCase):
    """2026-12-01 凌晨：校园网已通，但 macOS 的门户登录窗口卡住，没有默认网络。"""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event),
            config,
            restore_state_path=Path(directory.name) / "vpn-restore.pending",
        )
        self.context = _RunContext(1)
        self.managed = config(shadowrocket_recovery=True, wifi_ssid="SZU_WLAN")
        disable_recovery_delays(self)
        for target, kwargs in (
            ("szu_guardian.monitor.CAPTIVE_SHEET_GRACE_SECONDS", {"new": 0}),
            ("szu_guardian.monitor.VPN_RESUME_SETTLE_SECONDS", {"new": 0}),
            (
                "szu_guardian.vpn.start_shadowrocket",
                {"return_value": VpnActionResult(ok=True, message="已重新开启", changed=True)},
            ),
            (
                # 这里默认当作「VPN 本来就没连」；需要真实暂停路径的用例自行覆盖。
                "szu_guardian.vpn.stop_shadowrocket",
                {"return_value": VpnActionResult(ok=True, message="本来就未连接")},
            ),
            ("szu_guardian.system_network.quit_captive_assistant", {"return_value": False}),
        ):
            patcher = patch(target, **kwargs)
            setattr(self, target.rsplit(".", 1)[1], patcher.start())
            self.addCleanup(patcher.stop)
        patcher = patch("szu_guardian.wifi.reset_wifi_interface")
        self.reset = patcher.start()
        self.reset.return_value.changed = True
        self.reset.return_value.message = "链路已重建"
        self.addCleanup(patcher.stop)
        self.network = self.patch_network(True)

    def patch_network(self, *values):
        patcher = patch(
            "szu_guardian.system_network.has_default_network",
            side_effect=network_states(*values),
        )
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def use_client(self, checks, ensure=None):
        client = Mock()
        client.check_connection.side_effect = checks
        client.ensure_connected.return_value = ensure or connection(system=None)
        self.controller.client_factory = Mock(return_value=client)
        return client

    def messages(self):
        return " ".join(event.message for event in self.events)

    def test_healthy_system_network_is_never_nudged(self):
        client = self.use_client(
            [connection(InternetStatus.ONLINE, system=None), online()]
        )
        self.controller._set_restore_pending(True)

        final = self.controller._run_cycle(self.context, self.managed)

        self.assertTrue(final.connected)
        self.quit_captive_assistant.assert_not_called()
        self.reset.assert_not_called()
        self.start_shadowrocket.assert_called_once()

    def test_closing_stale_captive_window_lets_vpn_start_again(self):
        self.network.side_effect = network_states(False, True)
        self.quit_captive_assistant.return_value = True
        client = self.use_client(
            [connection(InternetStatus.ONLINE, system=None), online()]
        )
        self.controller._set_restore_pending(True)

        final = self.controller._run_cycle(self.context, self.managed)

        self.quit_captive_assistant.assert_called_once()
        self.reset.assert_not_called()  # 关掉窗口就够了，不必重启链路
        self.start_shadowrocket.assert_called_once()
        # 首次仅直连检测 + VPN 重开后的完整复测；中间没有多余的 Wi-Fi 重关联验证
        self.assertEqual(client.check_connection.call_count, 2)
        self.assertTrue(final.connected)
        self.assertFalse(final.recovered)  # 本轮一开始直连就是通的，不算「恢复」
        self.assertIn("已关闭系统弹出的校园网登录窗口", self.messages())

    def test_wifi_reassociation_is_the_fallback_when_no_window_is_open(self):
        self.network.side_effect = network_states(False, True)
        client = self.use_client(
            [
                connection(InternetStatus.ONLINE, system=None),
                online(),
            ],
            ensure=connection(InternetStatus.ONLINE, system=None),
        )
        self.controller._set_restore_pending(True)

        final = self.controller._run_cycle(self.context, self.managed)

        self.quit_captive_assistant.assert_called_once()
        self.reset.assert_called_once()
        self.assertFalse(client.ensure_connected.call_args.kwargs["include_system"])
        self.start_shadowrocket.assert_called_once()
        self.assertTrue(final.connected)

    def test_when_macos_stays_stuck_vpn_start_is_skipped_and_user_is_told(self):
        self.network.side_effect = network_states(False)
        self.quit_captive_assistant.return_value = True
        stuck_both_paths = connection(InternetStatus.ONLINE, InternetStatus.BLOCKED)
        self.use_client(
            # 两轮：每轮一次仅直连检测 + 一次「开不了 VPN」之后的两路径如实复测
            [
                connection(InternetStatus.ONLINE, system=None),
                stuck_both_paths,
                connection(InternetStatus.ONLINE, system=None),
                stuck_both_paths,
            ],
            ensure=connection(InternetStatus.ONLINE, system=None),
        )
        self.controller._set_restore_pending(True)

        final = self.controller._run_cycle(self.context, self.managed)
        self.controller._run_cycle(self.context, self.managed)

        self.start_shadowrocket.assert_not_called()  # 没有默认网络时系统必定拒绝
        self.assertEqual(self.quit_captive_assistant.call_count, 1)  # 冷却期内不反复打扰
        self.assertEqual(self.reset.call_count, 1)
        self.assertTrue(self.controller.vpn_restore_pending)
        self.assertFalse(final.connected)  # 「仅直连通过」不能冒充恢复
        self.assertFalse(final.recovered)
        # 结论来自两路径如实复测（这里是桩给出的 degraded），并明确说明原因
        self.assertTrue(final.message.startswith("degraded；macOS 尚未把校园网认定为可用网络"))
        self.assertIn("请手动关闭", final.message)
        self.assertEqual(final.message.count("macOS 尚未"), 1)

    def test_stuck_system_network_is_repaired_even_when_no_vpn_restore_is_owed(self):
        self.network.side_effect = network_states(False, True)
        self.quit_captive_assistant.return_value = True
        stuck = connection(InternetStatus.ONLINE, InternetStatus.BLOCKED)
        self.use_client([stuck, online()])

        final = self.controller._run_cycle(self.context, self.managed)

        self.quit_captive_assistant.assert_called_once()
        self.reset.assert_not_called()
        self.start_shadowrocket.assert_not_called()
        self.assertTrue(final.connected)
        self.assertTrue(final.recovered)


class DeadlockTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event), config
        )
        self.context = _RunContext(1)

    def test_six_cycles_reset_then_immediately_verify(self):
        verified = Mock()
        verified.ensure_connected.return_value = connection()
        self.controller.client_factory = Mock(return_value=verified)

        with patch("szu_guardian.wifi.reset_wifi_interface") as reset:
            reset.return_value.changed = True
            reset.return_value.message = "链路已重建"
            for _ in range(6):
                final = self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid="SZU_WLAN"),
                    connection(auth=AuthStatus.ACCEPTED),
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
                    connection(auth=AuthStatus.ACCEPTED),
                )
        reset.assert_not_called()

    def test_system_online_does_not_count_as_campus_auth_deadlock(self):
        # 系统路径在线、只有物理直连被拦：不是「整个网络不通」的僵局。
        current = connection(InternetStatus.BLOCKED, InternetStatus.ONLINE)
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
            connection(InternetStatus.ONLINE, InternetStatus.ONLINE),
        )
        self.assertEqual(self.controller.auth_deadlock_count, 0)


class WiredModeTests(unittest.TestCase):
    """2026-12-02：宿舍网线（USB LAN en6）+ 深澜会话过期的自动重连。

    分派规则：网线有校园网 IPv4 → 只重新认证；网线在位无 IP → 重启有线网络
    服务；网线不在 → 回退 Wi-Fi 逻辑。任何有线状态下都不碰 Wi-Fi。
    """

    READY = WiredLink("en6", True, True)
    NEEDS_DHCP = WiredLink("en6", False, True)

    def setUp(self):
        self.context = _RunContext(1)
        self.controller = MonitorController(lambda _event: None, config)
        disable_recovery_delays(self)
        assume_healthy_system_network(self)

    def test_wired_with_ip_skips_all_link_actions_and_reauthenticates(self):
        # 2026-12-02 13:40 事故的回归：用户切到纯网线后，守护试图打开 Wi-Fi
        # 重连 SZU_WLAN，被迫手动暂停。网线在位且已有 IP 时绝不执行 Wi-Fi 命令。
        client = Mock()
        client.check_connection.return_value = connection()
        client.ensure_connected.return_value = online()
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.wifi.recover_wifi") as wifi_recover,
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch("szu_guardian.wired.recover_wired_link") as wired_recover,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
        ):
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wifi_recover.assert_not_called()
        wifi_reset.assert_not_called()
        wired_recover.assert_not_called()  # 已有 IP：连有线链路动作都不需要
        client.ensure_connected.assert_called_once()

    def test_wired_without_ip_bounces_service_then_authenticates(self):
        client = Mock()
        client.check_connection.return_value = connection()
        client.ensure_connected.return_value = online()
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.wifi.recover_wifi") as wifi_recover,
            patch("szu_guardian.wired.recover_wired_link") as wired_recover,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.NEEDS_DHCP),
        ):
            wired_recover.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wired_recover.assert_called_once()
        wifi_recover.assert_not_called()

    def test_unplugged_cable_falls_back_to_wifi_logic(self):
        client = Mock()
        client.check_connection.return_value = connection()
        client.ensure_connected.return_value = online()
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.wifi.recover_wifi") as wifi_recover,
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch("szu_guardian.wired.managed_wired_link", return_value=None),
        ):
            wifi_recover.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wifi_recover.assert_called_once()
        wifi_reset.assert_not_called()

    def test_wired_dispatch_failure_degrades_to_wifi_logic(self):
        client = Mock()
        client.check_connection.return_value = connection()
        client.ensure_connected.return_value = online()
        self.controller.client_factory = Mock(return_value=client)

        with (
            patch("szu_guardian.wifi.recover_wifi") as wifi_recover,
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch(
                "szu_guardian.wired.managed_wired_link",
                side_effect=RuntimeError("networksetup 失败"),
            ),
        ):
            wifi_recover.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wifi_recover.assert_called_once()
        wifi_reset.assert_not_called()

    def test_wired_with_ip_only_reverifies_when_auth_already_accepted(self):
        # 链路未重建时重复登录没有意义：沿用「只重新验证公共互联网」的语义。
        first = Mock()
        first.check_connection.return_value = connection(auth=AuthStatus.ACCEPTED)
        second = Mock()
        second.check_connection.return_value = online()
        self.controller.client_factory = Mock(side_effect=[first, second])

        with (
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
            patch("szu_guardian.monitor.RECOVERY_SETTLE_SECONDS", 0),
            patch("szu_guardian.wifi.recover_wifi") as wifi_recover,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
        ):
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        second.check_connection.assert_called_once()
        second.ensure_connected.assert_not_called()
        wifi_recover.assert_not_called()

    def test_auth_deadlock_resets_wired_service_instead_of_wifi(self):
        verified = Mock()
        verified.ensure_connected.return_value = connection()
        self.controller.client_factory = Mock(return_value=verified)

        with (
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch("szu_guardian.wired.reset_wired_interface") as wired_reset,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
        ):
            wired_reset.return_value.changed = True
            wired_reset.return_value.message = "链路已重建"
            for _ in range(6):
                final = self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid="SZU_WLAN"),
                    connection(auth=AuthStatus.ACCEPTED),
                )

        wired_reset.assert_called_once()
        wifi_reset.assert_not_called()
        verified.ensure_connected.assert_called_once()
        self.assertEqual(self.controller.auth_deadlock_count, 0)
        self.assertFalse(final.connected)  # 重置与重新获得 IP 都不是在线证据

    def test_wired_deadlock_escalates_even_without_managed_ssid(self):
        # 只插网线、没配置 Wi-Fi SSID 也会升级重置有线服务。
        verified = Mock()
        verified.ensure_connected.return_value = connection()
        self.controller.client_factory = Mock(return_value=verified)

        with (
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch("szu_guardian.wired.reset_wired_interface") as wired_reset,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
        ):
            wired_reset.return_value.changed = True
            wired_reset.return_value.message = "链路已重建"
            for _ in range(6):
                self.controller._handle_auth_deadlock(
                    self.context,
                    config(wifi_ssid=""),
                    connection(auth=AuthStatus.ACCEPTED),
                )

        wired_reset.assert_called_once()
        wifi_reset.assert_not_called()

    def test_system_stuck_nudge_restarts_wired_service(self):
        # 直连已通但 macOS 无默认网络：关窗无效时重启有线网络服务（而非 Wi-Fi）。
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        events = []
        controller = MonitorController(
            lambda event: events.append(event),
            config,
            restore_state_path=Path(directory.name) / "vpn-restore.pending",
        )
        context = _RunContext(1)
        managed_cfg = config(shadowrocket_recovery=True, wifi_ssid="SZU_WLAN")
        client = Mock()
        client.check_connection.side_effect = [
            connection(InternetStatus.ONLINE, system=None),
            online(),
        ]
        client.ensure_connected.return_value = connection(
            InternetStatus.ONLINE, system=None
        )
        controller.client_factory = Mock(return_value=client)
        controller._set_restore_pending(True)

        with (
            patch("szu_guardian.monitor.CAPTIVE_SHEET_GRACE_SECONDS", 0),
            patch("szu_guardian.monitor.VPN_RESUME_SETTLE_SECONDS", 0),
            patch(
                "szu_guardian.vpn.start_shadowrocket",
                return_value=VpnActionResult(ok=True, message="已重新开启", changed=True),
            ),
            patch(
                "szu_guardian.vpn.stop_shadowrocket",
                return_value=VpnActionResult(ok=True, message="本来就未连接"),
            ),
            patch("szu_guardian.system_network.quit_captive_assistant", return_value=False),
            patch(
                "szu_guardian.system_network.has_default_network",
                side_effect=network_states(False, True),
            ),
            patch("szu_guardian.wifi.reset_wifi_interface") as wifi_reset,
            patch("szu_guardian.wired.reset_wired_interface") as wired_reset,
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
        ):
            wired_reset.return_value.changed = True
            wired_reset.return_value.message = "链路已重建"
            final = controller._run_cycle(context, managed_cfg)

        wifi_reset.assert_not_called()
        wired_reset.assert_called_once()
        client.ensure_connected.assert_called_once()  # 有线服务重启后的重新验证
        self.assertTrue(final.connected)
        self.assertIn("重启有线网络服务", " ".join(event.message for event in events))


class RecoveryLadderTests(unittest.TestCase):
    """修复阶梯：有线有 IP → 直接认证；缺 IP → 重启服务；修不好 → 切 Wi-Fi。

    这些用例验证「一次只管理一条链路」的状态机与阶梯顺序。
    """

    READY = WiredLink("en6", True, True)
    NEEDS_DHCP = WiredLink("en6", False, True)

    def setUp(self):
        self.context = _RunContext(1)
        self.events = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state_path = Path(directory.name) / "link-state.json"
        self.controller = MonitorController(
            lambda event: self.events.append(event),
            config,
            restore_state_path=Path(directory.name) / "vpn-restore.pending",
            link_state_path=self.state_path,
        )
        disable_recovery_delays(self)
        assume_healthy_system_network(self)

    def use_client(self, checks=None, ensure=None):
        client = Mock()
        if checks is not None:
            client.check_connection.side_effect = checks
        if ensure is not None:
            client.ensure_connected.side_effect = ensure
        self.controller.client_factory = Mock(return_value=client)
        # 钉定 Wi-Fi 后 _build_client 会构造真实客户端；测试里一并替换，
        # 保证任何分支都用假客户端、不触碰真实网络。
        self.controller._build_client = Mock(return_value=client)
        return client

    def messages(self):
        return " ".join(event.message for event in self.events)

    def test_wired_with_ip_authenticates_without_touching_any_link(self):
        client = self.use_client(
            checks=[connection()], ensure=[online()]
        )
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wired.recover_wired_link") as recover,
            patch("szu_guardian.wired.reset_wired_interface") as reset,
            patch("szu_guardian.wifi.recover_wifi") as wifi,
        ):
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        recover.assert_not_called()
        reset.assert_not_called()
        wifi.assert_not_called()
        client.ensure_connected.assert_called_once()

    def test_missing_ip_bounces_service_before_authenticating(self):
        self.use_client(checks=[connection()], ensure=[online()])
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.NEEDS_DHCP),
            patch("szu_guardian.wired.recover_wired_link") as recover,
            patch("szu_guardian.wifi.recover_wifi") as wifi,
        ):
            recover.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        recover.assert_called_once()
        wifi.assert_not_called()

    def test_wired_that_still_fails_is_reset_then_escalates_to_wifi(self):
        # ①+③ 都失败 → ④ 切 Wi-Fi 并钉定 Wi-Fi 接口，后续不再碰有线。
        self.use_client(
            checks=[connection()],
            ensure=[connection(), connection(), online(), online()],
        )
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wired.reset_wired_interface") as reset,
            patch("szu_guardian.wifi.recover_wifi") as wifi,
            patch("szu_guardian.wifi.find_wifi_interface", return_value="en0"),
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
        ):
            reset.return_value.changed = True
            wifi.return_value.changed = True
            wifi.return_value.ready = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        reset.assert_called_once()
        wifi.assert_called_once()
        self.assertEqual(self.controller.pinned_interface, "en0")
        self.assertIn("已切换到 Wi-Fi", self.messages())

    def test_no_ssid_never_fabricates_a_wifi_fallback(self):
        self.use_client(checks=[connection()], ensure=[connection()])
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wired.reset_wired_interface") as reset,
            patch("szu_guardian.wifi.recover_wifi") as wifi,
            patch("szu_guardian.wifi.find_wifi_interface", return_value="en0"),
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
        ):
            reset.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid=""))

        self.assertFalse(final.connected)
        wifi.assert_not_called()
        self.assertEqual(self.controller.pinned_interface, "")

    def test_pinned_wifi_skips_wired_steps_inside_fallback_window(self):
        self.controller._pinned_interface = "en0"
        self.controller._wifi_fallback_until = time.monotonic() + 600
        self.controller._wired_signature_at_pin = ("en6", "")
        self.use_client(checks=[connection()], ensure=[online()])
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wired.reset_wired_interface") as reset,
            patch("szu_guardian.wifi.recover_wifi") as wifi,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
        ):
            wifi.return_value.changed = True
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        reset.assert_not_called()  # 窗口内不反复重置有线服务
        wifi.assert_called_once()

    def test_pinned_wifi_releases_when_wired_link_is_replaced(self):
        self.controller._pinned_interface = "en0"
        self.controller._wifi_fallback_until = time.monotonic() + 600
        # 切走时记录的是旧地址；现在有线拿到了新 IP → 应该回去试有线。
        self.controller._wired_signature_at_pin = ("en6", "172.31.72.9")
        self.use_client(checks=[connection()], ensure=[online()])
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wifi.recover_wifi") as wifi,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
        ):
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wifi.assert_not_called()  # 有线换过地址 → 直接回有线认证
        self.assertEqual(self.controller.pinned_interface, "")
        self.assertIn("已结束 Wi-Fi 兜底", self.messages())

    def test_fallback_window_expiry_returns_to_wired(self):
        self.controller._pinned_interface = "en0"
        self.controller._wifi_fallback_until = time.monotonic() - 1
        self.use_client(checks=[connection()], ensure=[online()])
        with (
            patch("szu_guardian.wired.managed_wired_link", return_value=self.READY),
            patch("szu_guardian.wifi.recover_wifi") as wifi,
            patch("szu_guardian.monitor.RECOVERY_ATTEMPTS", 1),
        ):
            final = self.controller._run_cycle(self.context, config(wifi_ssid="SZU_WLAN"))

        self.assertTrue(final.connected)
        wifi.assert_not_called()
        self.assertEqual(self.controller.pinned_interface, "")

    def test_pin_survives_guardian_restart(self):
        self.controller._pinned_interface = "en0"
        self.controller._wifi_fallback_until = time.monotonic() + 600
        self.controller._save_link_state()

        fresh = MonitorController(
            lambda _event: None,
            config,
            link_state_path=self.state_path,
        )
        fresh._load_link_state()
        self.assertEqual(fresh.pinned_interface, "en0")
        self.assertTrue(fresh.wifi_fallback_active)

    def test_expired_pin_is_dropped_on_restart(self):
        import json

        self.state_path.write_text(
            json.dumps({"pinned_interface": "en0", "wifi_fallback_until": time.time() - 5}),
            encoding="utf-8",
        )
        fresh = MonitorController(
            lambda _event: None,
            config,
            link_state_path=self.state_path,
        )
        fresh._load_link_state()
        self.assertEqual(fresh.pinned_interface, "")
        self.assertFalse(fresh.wifi_fallback_active)

    def test_pinned_client_pins_direct_route_to_wifi(self):
        self.controller._pinned_interface = "en0"
        self.controller._wifi_fallback_until = time.monotonic() + 600
        client = self.controller._build_client()
        with patch(
            "szu_guardian.direct_network.DirectRoute.discover"
        ) as discover:
            client.route_factory()

        discover.assert_called_once_with(interface="en0")


class VpnSemanticsFixTests(unittest.TestCase):
    """v2.5.0 修复：账号被拒时不该牺牲 VPN；僵局重置不绕过暂停窗口。"""

    def setUp(self):
        self.context = _RunContext(1)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.events = []
        self.controller = MonitorController(
            lambda event: self.events.append(event),
            config,
            restore_state_path=Path(directory.name) / "vpn-restore.pending",
            link_state_path=Path(directory.name) / "link-state.json",
        )
        disable_recovery_delays(self)
        assume_healthy_system_network(self)

    def messages(self):
        return " ".join(event.message for event in self.events)

    def start_vpn_patches(self):
        for target, kwargs in (
            (
                "szu_guardian.vpn.stop_shadowrocket",
                {"return_value": VpnActionResult(ok=True, message="已关闭", changed=True)},
            ),
            (
                "szu_guardian.vpn.start_shadowrocket",
                {"return_value": VpnActionResult(ok=True, message="已开启", changed=True)},
            ),
        ):
            patcher = patch(target, **kwargs)
            mock = patcher.start()
            self.addCleanup(patcher.stop)
            yield mock

    def test_rejected_credentials_never_pause_vpn(self):
        stop = patch(
            "szu_guardian.vpn.stop_shadowrocket",
            return_value=VpnActionResult(ok=True, message="已关闭", changed=True),
        ).start()
        self.addCleanup(patch.stopall)
        client = Mock()
        client.check_connection.return_value = connection(auth=AuthStatus.REJECTED)
        self.controller.client_factory = Mock(return_value=client)
        managed = config(shadowrocket_recovery=True, direct_mode=True)

        final = self.controller._run_cycle(self.context, managed)

        self.assertEqual(final.auth_status, AuthStatus.REJECTED)
        self.assertFalse(self.controller.vpn_restore_pending)
        stop.assert_not_called()

    def test_pending_vpn_is_restored_after_rejection(self):
        stop = patch(
            "szu_guardian.vpn.stop_shadowrocket",
            return_value=VpnActionResult(ok=True, message="已关闭", changed=True),
        ).start()
        self.addCleanup(patch.stopall)
        start = patch(
            "szu_guardian.vpn.start_shadowrocket",
            return_value=VpnActionResult(ok=True, message="已开启", changed=True),
        ).start()
        self.controller._set_restore_pending(True)
        client = Mock()
        client.check_connection.return_value = connection(auth=AuthStatus.REJECTED)
        self.controller.client_factory = Mock(return_value=client)

        final = self.controller._run_cycle(
            self.context, config(shadowrocket_recovery=True, direct_mode=True)
        )

        start.assert_called_once()
        stop.assert_not_called()
        self.assertFalse(self.controller.vpn_restore_pending)
        self.assertIn("已重新开启 Shadowrocket", final.message)

    def test_deadlock_reset_pauses_vpn_first(self):
        stop = patch(
            "szu_guardian.vpn.stop_shadowrocket",
            return_value=VpnActionResult(ok=True, message="已关闭", changed=True),
        ).start()
        self.addCleanup(patch.stopall)
        patch(
            "szu_guardian.vpn.start_shadowrocket",
            return_value=VpnActionResult(ok=True, message="已开启", changed=True),
        ).start()
        patch("szu_guardian.wired.managed_wired_link", return_value=WiredLink("en6", True, True)).start()
        reset = patch("szu_guardian.wired.reset_wired_interface").start()
        reset.return_value.changed = True
        reset.return_value.message = "链路已重建"
        client = Mock()
        client.ensure_connected.return_value = connection()
        # 暂停 VPN 后会做一次直连复查；它必须仍未通过，才能走到重置那一步。
        client.check_connection.return_value = connection()
        self.controller.client_factory = Mock(return_value=client)
        managed = config(shadowrocket_recovery=True, direct_mode=True, wifi_ssid="SZU_WLAN")

        for _ in range(6):
            self.controller._handle_auth_deadlock(
                self.context, managed, connection(auth=AuthStatus.ACCEPTED)
            )

        stop.assert_called_once()  # 重置之前先关 VPN
        reset.assert_called_once()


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

    def test_restart_does_not_forget_vpn_that_guardian_turned_off(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        controller = MonitorController(
            lambda _event: None,
            config,
            restore_state_path=Path(directory.name) / "vpn-restore.pending",
        )
        controller._run_loop = lambda context: context.stop_event.wait(2)
        controller._set_restore_pending(True)

        controller.start()
        controller.restart()

        self.assertTrue(controller.vpn_restore_pending)
        controller.stop()

    def test_stop_suppresses_success_from_inflight_network_request(self):
        events = []
        controller = MonitorController(lambda event: events.append(event), config)

        def stop_and_return(_config, include_system=True):
            controller.stop()
            return connection(InternetStatus.ONLINE, InternetStatus.ONLINE)

        client = Mock()
        client.check_connection.side_effect = stop_and_return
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
