"""两张网卡使用不同的客户端和会话。只模拟外部边界，不替换选择器内部方法。"""

from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from szu_guardian import recovery
from szu_guardian.connectivity import InternetStatus as S, PathReport
from szu_guardian.links import Link, Links
from szu_guardian.models import AppConfig
from szu_guardian.network import AuthEvidence, AuthStatus as A, ConnectionResult, _combine_reports
from szu_guardian.recovery import LinkSelector, RestoreIntent
from szu_guardian.vpn import VpnActionResult
from szu_guardian.wifi import WifiResult
from szu_guardian.wired import WiredResult


LAN = Link("en6", "172.31.72.26", True)
WLAN = Link("en0", "172.28.156.252", True)
OFF = Link("en0")
CABLE = Link("en6", active=True)
PROFILE = "test-profile"


def path(link, state):
    return PathReport("direct", state, (), 20, link.interface, link.ip)


class InterfaceClient:
    def __init__(self, world, link):
        self.world = world
        self.link = link

    def check_connection(self, config, *, include_system=True):
        w, link = self.world, self.link
        w.calls.append(("both" if include_system else "probe", link.interface))
        report = path(link, w.health[link.interface])
        system = PathReport("system", w.system, (), 30) if include_system else None
        return _combine_reports(report, system, direct_enabled=True)

    def ensure_connected(self, config, *, include_system, cancel_check, progress_callback):
        w, link = self.world, self.link
        assert not include_system
        assert not cancel_check()
        assert not w.vpn_on or not config.shadowrocket_recovery
        w.calls.append(("login", link.interface))
        auth, state = w.outcomes[link.interface].pop(0)
        w.health[link.interface] = state
        return ConnectionResult(state, f"{link.interface} {auth.value}", path(link, state),
                                auth_status=auth, auth_client_ip=link.ip if auth == A.ACCEPTED else "")


class World:
    def __init__(self, tmp_path, monkeypatch):
        self.cfg = AppConfig(username="student", password="example", wifi_ssid="SZU_WLAN",
                             shadowrocket_recovery=True, interval_minutes=30)
        self.now = 100.0
        self.links = Links(LAN, WLAN)
        self.health = {"en6": S.BLOCKED, "en0": S.BLOCKED}
        self.system = S.ONLINE
        self.outcomes = {"en6": [], "en0": []}
        self.primary = "en6"
        self.route_warning = ""
        self.vpn_on = True
        self.cancelled = False
        self.calls = []
        self.log = []
        self.path = tmp_path / "vpn-restore.pending"
        self.routes = Mock()
        self.routes.primary.side_effect = lambda: self.primary
        self.routes.needs_change.return_value = False
        self.routes.select.side_effect = self.select
        self.selector = LinkSelector(snapshot=lambda: self.links, routes=self.routes,
                                     client_factory=lambda link: InterfaceClient(self, link),
                                     clock=lambda: self.now, restore_path=self.path)
        self.stop = Mock(side_effect=self.pause)
        self.start = Mock(side_effect=self.resume)
        monkeypatch.setattr(recovery.vpn, "stop_shadowrocket", self.stop)
        monkeypatch.setattr(recovery.vpn, "start_shadowrocket", self.start)
        monkeypatch.setattr(recovery.wifi, "current_ssid", lambda _: self.cfg.wifi_ssid)
        monkeypatch.setattr(recovery.wifi, "recover_wifi", self.join)
        monkeypatch.setattr(recovery.wired, "recover_wired_link", self.dhcp)
        monkeypatch.setattr(recovery.wired, "reset_wired_interface", self.reset)

    def pause(self, **kwargs):
        self.calls.append(("pause", ""))
        changed, self.vpn_on = self.vpn_on, False
        return VpnActionResult(True, "", PROFILE, changed=changed)

    def resume(self, *, service_id, sleeper):
        self.calls.append(("resume", service_id))
        assert service_id == PROFILE and self.path.exists()
        self.vpn_on = True
        return VpnActionResult(True, "", PROFILE, changed=True)

    def select(self, target, other, **kwargs):
        assert not self.vpn_on or not self.cfg.shadowrocket_recovery
        self.calls.append(("route", target))
        if not self.route_warning:
            self.primary = target
        return self.route_warning

    def join(self, ssid, *, interface, **kwargs):
        assert not self.vpn_on and interface == "en0" and ssid == "SZU_WLAN"
        self.calls.append(("join", interface))
        self.links = replace(self.links, wifi=WLAN)
        return WifiResult(True, True, interface)

    def dhcp(self, *, interface, **kwargs):
        assert not self.vpn_on and interface == "en6"
        self.calls.append(("dhcp", interface))
        self.links = replace(self.links, wired=LAN)
        return WiredResult(True, True, interface)

    def reset(self, *, interface, **kwargs):
        assert not self.vpn_on and interface == "en6"
        self.calls.append(("reset", interface))
        return WiredResult(True, True, interface)

    def run(self, *, readonly=False):
        return self.selector.run(self.cfg, sleeper=lambda _s: None, progress=self.log.append,
                                 cancelled=lambda: self.cancelled, readonly=readonly)

    def actions(self):
        return [call for call in self.calls if call[0] not in ("probe", "both")]


@pytest.fixture
def world(tmp_path, monkeypatch):
    return World(tmp_path, monkeypatch)


def test_wired_already_online_never_touches_wifi_or_vpn(world):
    world.health = {"en6": S.ONLINE, "en0": S.ONLINE}
    final = world.run()
    assert final.result.connected and not final.result.recovered
    assert final.interface == "en6"
    assert not world.actions()
    assert all(name == "en6" for _, name in world.calls)


def test_wired_session_expiry_one_pause_one_login_one_resume(world):
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    final = world.run()
    assert world.actions() == [("pause", ""), ("login", "en6"), ("resume", PROFILE)]
    assert world.calls[-1] == ("both", "en6")
    assert final.result.recovered and final.result.connected
    assert not world.path.exists()


def test_auth_evidence_does_not_follow_wired_to_already_addressed_wifi(world):
    world.outcomes["en6"] = [(A.ACCEPTED, S.BLOCKED), (A.ACCEPTED, S.UNKNOWN)]
    world.outcomes["en0"] = [(A.ACCEPTED, S.ONLINE)]
    final = world.run()
    assert world.actions() == [("pause", ""), ("login", "en6"), ("reset", "en6"),
                               ("login", "en6"), ("login", "en0"), ("route", "en0"),
                               ("resume", PROFILE)]
    assert final.result.auth_client_ip == WLAN.ip
    assert final.interface == "en0" and world.primary == "en0"
    assert world.calls[-1] == ("both", "en0")


def test_unplugged_wire_enables_wifi_and_authenticates(world):
    world.links = Links(None, OFF)
    world.primary = "en0"
    world.outcomes["en0"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().result.connected
    assert world.actions() == [("pause", ""), ("join", "en0"), ("login", "en0"), ("resume", PROFILE)]


def test_wire_returns_while_wifi_join_is_running_never_steals_wifi_login(world, monkeypatch):
    # 12 月 14 日 21:52：该次 Wi-Fi 登录前出现了 en6。不能用自动发现偷换接口。
    world.links = Links(None, OFF)
    world.primary = "en0"
    world.outcomes["en0"] = [(A.ACCEPTED, S.ONLINE)]

    def mid_join(*args, **kwargs):
        world.links = Links(LAN, OFF)
        return world.join(*args, **kwargs)

    monkeypatch.setattr(recovery.wifi, "recover_wifi", mid_join)
    final = world.run()
    assert final.interface == "en0" and ("login", "en6") not in world.calls
    assert world.selector.last_links != world.links  # 唤醒下一轮重新比较优先级
    world.health["en6"] = S.ONLINE
    assert world.run().interface == "en6"


def test_failed_dhcp_on_live_cable_does_not_suppress_wifi(world, monkeypatch):
    world.links = Links(CABLE, OFF)
    world.primary = "en0"
    failed = Mock(return_value=WiredResult(False, False, "en6", "无租约"))
    monkeypatch.setattr(recovery.wired, "recover_wired_link", failed)
    world.outcomes["en0"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().interface == "en0"
    failed.assert_called_once()
    assert ("login", "en6") not in world.calls


def test_dhcp_converges_on_its_own_without_any_service_or_tunnel_change(world):
    world.links = Links(CABLE, WLAN)
    world.health["en6"] = S.ONLINE

    def acquire(_seconds):
        world.links = Links(LAN, WLAN)

    chosen = world.selector.run(world.cfg, sleeper=acquire)
    assert chosen.interface == LAN.interface and chosen.result.connected
    assert not world.actions()


def test_cable_without_ip_recovers_even_when_wifi_is_healthy(world):
    world.links = Links(CABLE, WLAN)
    world.health["en0"] = S.ONLINE
    world.primary = "en0"
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    final = world.run()
    assert world.actions() == [("pause", ""), ("dhcp", "en6"), ("login", "en6"),
                               ("route", "en6"), ("resume", PROFILE)]
    assert final.interface == world.primary == "en6"


def test_failed_wire_with_ip_unknown_login_falls_back_same_round(world):
    world.links = Links(LAN, OFF)
    world.outcomes["en6"] = [(A.UNKNOWN, S.UNKNOWN)]
    world.outcomes["en0"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().interface == "en0"
    assert world.actions() == [("pause", ""), ("login", "en6"), ("join", "en0"),
                               ("login", "en0"), ("route", "en0"), ("resume", PROFILE)]
    world.calls.clear()
    world.now += 30
    assert world.run().interface == "en0"
    assert ("probe", "en6") in world.calls and not world.actions()
    # 有线 IP 未变，但互联网恢复。不能等 Wi-Fi 也失败，不能等 30 分钟。
    world.health["en6"] = S.ONLINE
    world.now += 30
    assert world.run().interface == "en6"
    assert world.actions() == [("pause", ""), ("route", "en6"), ("resume", PROFILE)]


def test_replug_same_lease_after_wifi_is_online_retries_auth(world):
    world.health["en0"] = S.ONLINE
    world.outcomes["en6"] = [(A.UNKNOWN, S.UNKNOWN), (A.ACCEPTED, S.ONLINE)]
    assert world.run().interface == "en0"
    world.links = Links(None, WLAN)
    assert world.run().interface == "en0"
    world.links = Links(LAN, WLAN)
    assert world.run().interface == "en6"
    assert world.calls.count(("login", "en6")) == 2


def test_healthy_wifi_does_not_block_new_wired_lease_login(world):
    world.links = Links(None, WLAN)
    world.health["en0"] = S.ONLINE
    world.primary = "en0"
    assert world.run().interface == "en0" and not world.actions()
    world.links = Links(replace(LAN, ip="172.31.72.57"), WLAN)
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    final = world.run()
    assert final.interface == "en6" and final.result.auth_client_ip == "172.31.72.57"
    assert ("join", "en0") not in world.calls


def test_offline_to_wired_no_wifi_pin_no_cross_cycle_auth(world, monkeypatch):
    world.links = Links(None, OFF)
    monkeypatch.setattr(recovery.wifi, "recover_wifi", Mock(return_value=WifiResult(False, False)))
    final = world.run()
    assert not final.result.connected and final.interface == ""
    assert world.actions() == [("pause", "")]
    assert world.path.exists()
    world.links = Links(LAN, OFF)
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    final = world.run()
    assert final.interface == "en6" and final.result.connected and not world.path.exists()
    assert world.start.call_count == 1


def test_no_interfaces_does_not_block_on_dns_or_power_cycle(world):
    world.links = Links()
    assert not world.run().result.connected
    assert world.calls == []


def test_no_ssid_no_managed_link_and_no_blind_login(world):
    world.cfg.wifi_ssid = ""
    world.links = Links(None, OFF)
    assert not world.run().result.connected
    assert not world.actions()


def test_foreign_ip_not_reset_replaced_or_used_for_portal(world):
    world.links = Links(Link("en6", "172.20.10.6", True), Link("en0", "192.168.43.10", True))
    world.run()
    assert not world.actions()


def test_other_ssid_never_receives_login(world, monkeypatch):
    world.links = Links(None, WLAN)
    monkeypatch.setattr(recovery.wifi, "current_ssid", lambda _: "AnotherNetwork")
    assert not world.run().result.connected
    assert not world.actions()


def test_partial_direct_does_not_hide_working_wifi(world):
    world.health = {"en6": S.DEGRADED, "en0": S.ONLINE}
    world.primary = "en0"
    assert world.run().interface == "en0"
    assert not world.actions()


def test_username_rejection_on_real_login_prevents_second_password_and_restores(world):
    world.outcomes["en6"] = [(A.REJECTED, S.BLOCKED)]
    final = world.run()
    assert final.result.auth_status == A.REJECTED
    assert not final.result.connected and not world.path.exists()
    assert world.actions() == [("pause", ""), ("login", "en6"), ("resume", PROFILE)]
    world.calls.clear()
    world.now += 60
    assert not world.run().result.connected
    assert not world.actions()
    world.health["en6"] = S.ONLINE
    assert world.run().interface == "en6"  # 账号退避不妨碍只读检测


def test_wire_accepted_then_real_rejection_is_never_masked(world):
    world.outcomes["en6"] = [(A.ACCEPTED, S.BLOCKED), (A.REJECTED, S.BLOCKED)]
    final = world.run()
    assert final.result.auth_status == A.REJECTED and not final.result.auth_client_ip
    assert world.actions()[-1] == ("resume", PROFILE)
    assert ("login", "en0") not in world.calls


def test_physical_proof_not_enough_if_default_route_remains_bad(world):
    world.health["en0"] = S.ONLINE
    world.outcomes["en6"] = [(A.UNKNOWN, S.BLOCKED)]
    world.route_warning = "无权限修改服务顺序"
    final = world.run()
    assert not final.result.connected and final.result.status == S.DEGRADED
    assert not final.interface and not final.result.recovered
    assert world.primary == "en6" and "无权限" in final.result.message
    world.start.assert_not_called()


def test_no_unverified_full_recovery_if_route_claims_success_without_switch(world):
    world.health["en6"] = S.ONLINE
    world.primary = "en0"
    world.routes.select.side_effect = lambda *args, **kwargs: ""
    world.outcomes["en0"] = [(A.UNKNOWN, S.BLOCKED)]
    final = world.run()
    assert not final.interface and not final.result.connected
    assert ("login", "en0") in world.calls
    world.start.assert_not_called()


def test_denied_failback_keeps_verified_wifi_and_does_not_flap_vpn(world):
    world.health = {"en6": S.ONLINE, "en0": S.ONLINE}
    world.primary = "en0"
    world.route_warning = "无权限修改服务顺序"
    final = world.run()
    assert final.result.connected and final.interface == "en0"
    assert "无权限" in final.result.message
    assert world.actions() == [("pause", ""), ("route", "en6"), ("resume", PROFILE)]
    world.calls.clear()
    world.now += 30
    assert world.run().interface == "en0"
    assert not world.actions()
    # 系统自行切换成功时，即使仍在限频期也应立即认领新的真实出口。
    world.primary = "en6"
    assert world.run().interface == "en6"
    assert not world.actions()


def test_no_action_when_vpn_exit_is_unconfirmed_even_if_guardian_owes_restore(world):
    world.stop.side_effect = lambda **_: VpnActionResult(False, "未确认", PROFILE, True)
    world.links = Links(LAN, OFF)
    final = world.run()
    assert not final.result.connected and "未确认" in final.result.message
    assert world.selector.restore.pending and not world.actions()
    world.stop.assert_called_once()
    world.start.assert_not_called()


def test_cancel_after_stop_does_not_change_interfaces_or_start_vpn(world):
    def pause_and_cancel(**kwargs):
        world.cancelled = True
        return world.pause(**kwargs)

    world.stop.side_effect = pause_and_cancel
    world.run()
    assert world.actions() == [("pause", "")] and world.path.exists()


def test_manually_stopped_vpn_has_no_restore_debt(world):
    world.vpn_on = False
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().result.connected
    world.start.assert_not_called()
    assert not world.path.exists()


def test_no_vpn_opt_in_never_controls_tunnel(world):
    world.cfg.shadowrocket_recovery = False
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().result.connected
    assert world.actions() == [("login", "en6")]


def test_failed_vpn_resume_attempted_only_once_per_round_and_persists(world):
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    world.start.side_effect = lambda **_: VpnActionResult(False, "启动失败")
    final = world.run()
    assert "启动失败" in final.result.message
    world.start.assert_called_once()
    assert RestoreIntent(world.path).service == PROFILE
    world.start.side_effect = world.resume
    world.selector.restore = RestoreIntent(world.path)
    assert world.run().result.connected
    assert not world.path.exists()


def test_legacy_restore_file_stays_compatible_but_wifi_lock_is_ignored(world):
    world.path.write_text("restore\n")
    assert RestoreIntent(world.path).service == ""
    legacy = world.path.with_name("link-state.json")
    legacy.write_text('{"pinned_interface":"en0","wifi_fallback_until":9999999999}')
    world.health["en6"] = S.ONLINE
    assert world.run().interface == "en6"


def test_vpn_resume_failure_of_system_path_cools_down_without_bad_link_reset(world):
    world.health["en6"] = S.ONLINE
    world.system = S.BLOCKED
    assert world.run().result.status == S.DEGRADED
    assert world.run().result.status == S.DEGRADED
    assert world.actions() == [("pause", ""), ("resume", PROFILE)]
    world.system = S.ONLINE
    world.health["en6"] = S.BLOCKED
    world.outcomes["en6"] = [(A.ACCEPTED, S.ONLINE)]
    assert world.run().result.connected and world.stop.call_count == 2


def test_captive_sheet_nudge_occurs_only_after_pause(world, monkeypatch):
    world.health["en6"] = S.ONLINE
    world.primary = ""

    def close_sheet():
        assert not world.vpn_on
        world.calls.append(("close", ""))
        return True

    monkeypatch.setattr(recovery.system_network, "quit_captive_assistant", close_sheet)
    assert world.run().result.connected
    assert world.actions() == [("pause", ""), ("close", ""), ("route", "en6"), ("resume", PROFILE)]


def test_readonly_cannot_modify_network_or_restore_debt(world):
    world.selector.restore.set(PROFILE)
    world.health["en0"] = S.ONLINE
    final = world.run(readonly=True)
    assert ("probe", "en0") in world.calls
    assert not final.result.connected and not world.actions()
    assert world.selector.restore.pending
    world.routes.select.assert_not_called()


def test_per_interface_gateway_dns_and_auth_use_real_client_with_fake_transport(world):
    # 不替换 _build_client 或 ensure_connected；检查真实路由工厂和门户的绑定参数。
    world.selector.client_factory = recovery.client_for
    routes, logged, authenticated = [], [], set()

    def discover(*, interface, source_ip):
        routes.append((interface, source_ip))
        return recovery.DirectRoute(source_ip, interface=interface)

    def check(_session, name, *, route=None):
        if name == "system":
            return PathReport(name, S.ONLINE, (), 30)
        link = LAN if route.interface == "en6" else WLAN
        return path(link, S.ONLINE if link in authenticated else S.BLOCKED)

    def login(client, *args, **kwargs):
        route = client.direct_route
        logged.append((route.interface, route.source_ip))
        if route.interface == "en6":
            raise recovery_error("无明确原因")
        authenticated.add(WLAN)
        return AuthEvidence(A.ACCEPTED, "已登录", WLAN.ip)

    from szu_guardian.network import PortalUnavailable as recovery_error
    with (
        patch("szu_guardian.direct_network.DirectRoute.discover", side_effect=discover),
        patch("szu_guardian.direct_network.socket.if_nametoindex", return_value=9),
        patch("szu_guardian.network.check_path", side_effect=check),
        patch("szu_guardian.network.NetworkClient.send_login", new=login),
        patch("szu_guardian.network.NetworkClient.__init__", autospec=True,
              side_effect=_no_wait_client()),
    ):
        final = world.run()
    assert final.result.connected and final.interface == "en0"
    assert logged == [("en6", LAN.ip), ("en0", WLAN.ip)]
    assert all(pair in logged for pair in routes) and routes[-1] == ("en0", WLAN.ip)


def _no_wait_client():
    original = recovery.NetworkClient.__init__

    def new(self, *args, **kwargs):
        original(self, *args, sleeper=lambda _: None, **kwargs)

    return new
