"""所有恢复、重置和状态查询都使用注入的假执行器。"""

import subprocess
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import szu_guardian.links as links
import szu_guardian.wifi as wifi
from szu_guardian.direct_network import AdapterDnsConfig
from szu_guardian.wifi import current_ssid, find_wifi_interface, interface_has_ipv4, recover_wifi, reset_wifi_interface


SSID = "SZU_WLAN"
CAMPUS = "172.30.8.9"
PORTS = """Hardware Port: Ethernet Adapter (en3)
Device: en3
Hardware Port: Wi-Fi
Device: en7
"""


class WifiSystem:
    def __init__(self, ip="", *, active=False, ssid=None, powered=True):
        self.ip = ip
        self.active = active or bool(ip)
        self.ssid = ssid
        self.powered = powered
        self.power_known = True
        self.calls = []
        self.mutations = []
        self.join_failures = 0
        self.joined_ip = CAMPUS
        self.joined_ssid = SSID
        self.on_failed_join = lambda: None
        self.after_power_on = lambda: None
        self.keep_ip = False
        self.off_read_error = None
        self.power_failures = {"on": [], "off": []}

    def __call__(self, args):
        self.calls.append(args)

        def result(out="", code=0):
            return subprocess.CompletedProcess(args, code, out, "")

        if args == ["networksetup", "-listallhardwareports"]:
            return result(PORTS)
        if args[0] == "ifconfig":
            assert args[1] in ("en7", "-a")
            if not self.powered and self.off_read_error:
                raise self.off_read_error
            inet = f"\tinet {self.ip} netmask 0xffffff00\n" if self.ip else ""
            return result(f"en7: flags=8863<UP,RUNNING> mtu 1500\n{inet}\tstatus: {'active' if self.active else 'inactive'}\n")
        assert args[0] == "networksetup" and args[2] == "en7"
        if args[1] == "-getairportnetwork":
            if not self.ssid:
                return result("You are not associated with an AirPort network.\n")
            return result(f"Current Wi-Fi Network: {self.ssid}\n")
        if args[1] == "-getairportpower":
            if not self.power_known:
                return result("unknown", 1)
            return result(f"Wi-Fi Power (en7): {'On' if self.powered else 'Off'}\n")
        if args[1] == "-setairportpower":
            state = args[3]
            self.mutations.append(state)
            if state == "off":
                self.powered = False
                if not self.keep_ip:
                    self.ip, self.active, self.ssid = "", False, None
            if self.power_failures[state]:
                failure = self.power_failures[state].pop(0)
                if isinstance(failure, Exception):
                    raise failure
                return result(code=failure)
            if state == "on":
                self.powered = True
                self.after_power_on()
            return result()
        assert args == ["networksetup", "-setairportnetwork", "en7", SSID]
        assert self.powered
        self.mutations.append("join")
        if self.join_failures:
            self.join_failures -= 1
            self.on_failed_join()
            return result(code=1)
        self.active, self.ssid, self.ip = True, self.joined_ssid, self.joined_ip
        return result()


@pytest.fixture(autouse=True)
def mac(monkeypatch):
    for module in (links, wifi):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="darwin"))


def act(system, action=recover_wifi, interface="en7", **kwargs):
    return action(SSID, runner=system, sleeper=kwargs.pop("sleeper", lambda _: None), interface=interface, **kwargs)


def test_queries_hardware_and_ip_without_ssid_lookup():
    system = WifiSystem(CAMPUS)
    assert find_wifi_interface(system) == "en7"
    assert interface_has_ipv4("en7", system)
    system.active = False
    assert not interface_has_ipv4("en7", system)
    assert all("-getairportnetwork" not in args for args in system.calls)


@pytest.mark.parametrize("ssid", [SSID, "我的 Wi-Fi: test", None, "<redacted>"])
def test_read_ssid_when_available(ssid):
    assert current_ssid("en7", WifiSystem(ssid=ssid)) == (None if ssid == "<redacted>" else ssid)


@pytest.mark.parametrize("action", [recover_wifi, reset_wifi_interface])
def test_empty_ssid_and_cancelled_actions_do_nothing(action):
    system = WifiSystem(CAMPUS)
    assert not action("", runner=system).ready
    assert not act(system, action, cancel_check=lambda: True).ready
    assert not system.calls


@pytest.mark.parametrize("interface", ["en3", "en9", "", "bridge0"])
def test_unknown_or_non_wifi_device_does_not_fall_back(interface):
    system = WifiSystem()
    assert not act(system, interface=interface).ready
    assert not system.mutations


def test_existing_campus_address_needs_no_action_even_if_ssid_is_unreadable():
    system = WifiSystem(CAMPUS)
    result = act(system, interface=None)
    assert result.ready and not result.changed and result.interface == "en7"
    assert not system.mutations


@pytest.mark.parametrize("action", [recover_wifi, reset_wifi_interface])
@pytest.mark.parametrize("ip, ssid", [
    ("172.20.10.2", None), ("8.8.8.8", None), ("192.168.1.2", SSID),
    (CAMPUS, "Guest"), ("", "Guest"), ("169.254.2.1", "Guest"),
])
def test_do_not_steal_another_network_even_before_dhcp(action, ip, ssid):
    system = WifiSystem(ip, active=True, ssid=ssid)
    result = act(system, action)
    assert not result.ready and not result.changed and not system.mutations


def test_active_hidden_ssid_waits_briefly_then_explicitly_joins_without_ip():
    system = WifiSystem(active=True)
    sleeps = []
    result = act(system, sleeper=sleeps.append)
    assert result.ready and result.changed
    assert system.mutations == ["join"]
    assert 0 < sum(sleeps) <= 3


@pytest.mark.parametrize("ip, ssid, ready", [("8.8.8.8", None, False), (CAMPUS, None, True), ("", "Guest", False)])
def test_auto_association_during_grace_period_is_not_overridden(ip, ssid, ready):
    system = WifiSystem(active=True)

    def auto_associate(_):
        system.ip, system.ssid = ip, ssid

    result = act(system, sleeper=auto_associate)
    assert result.ready is ready and not result.changed and not system.mutations


def test_power_off_is_enabled_before_join_and_ready_is_only_link_evidence():
    system = WifiSystem(powered=False)
    messages = []
    result = act(system, progress_callback=messages.append)
    assert result.ready and result.changed
    assert system.mutations == ["on", "join"]
    assert "不代表互联网已恢复" in messages[-1]


def test_reset_refuses_powered_off_and_unknown_power():
    system = WifiSystem(CAMPUS, powered=False)
    assert not act(system, reset_wifi_interface).changed
    system.power_known = False
    assert not act(system, reset_wifi_interface).changed
    assert not system.mutations


def test_recheck_after_power_on_before_join():
    system = WifiSystem(powered=False)
    system.after_power_on = lambda: setattr(system, "ssid", "Guest")
    result = act(system)
    assert not result.ready and not result.changed and system.powered
    assert system.mutations == ["on"]


def test_failed_join_rechecks_before_a_single_power_cycle():
    system = WifiSystem()
    system.join_failures = 1
    assert act(system).changed
    assert system.mutations == ["join", "off", "on", "join"]
    system = WifiSystem()
    system.join_failures = 1
    system.on_failed_join = lambda: setattr(system, "ssid", "Guest")
    assert not act(system).changed
    assert system.mutations == ["join"]


@pytest.mark.parametrize("joined_ip, joined_ssid", [("", SSID), ("169.254.3.4", SSID), ("8.8.8.8", SSID), (CAMPUS, "Guest")])
def test_join_command_alone_is_not_success_and_wait_is_bounded(joined_ip, joined_ssid):
    system = WifiSystem()
    system.joined_ip, system.joined_ssid = joined_ip, joined_ssid
    sleeps = []
    result = act(system, sleeper=sleeps.append)
    assert not result.ready and not result.changed and system.mutations == ["join"]
    assert len(sleeps) <= 20


def test_reset_requires_loss_and_reacquisition_but_accepts_same_address():
    system = WifiSystem(CAMPUS, ssid=SSID)
    result = act(system, reset_wifi_interface)
    assert result.ready and result.changed and system.ip == CAMPUS
    assert system.mutations == ["off", "on", "join"]
    system.keep_ip = True
    result = act(system, reset_wifi_interface)
    assert not result.changed and system.powered
    assert system.mutations[-2:] == ["off", "on"]


def test_do_not_take_over_wifi_that_reconnects_to_a_different_ssid_after_reset():
    system = WifiSystem(CAMPUS, ssid=SSID)
    system.after_power_on = lambda: setattr(system, "ssid", "Guest")
    result = act(system, reset_wifi_interface)
    assert not result.ready and not result.changed and system.powered
    assert system.mutations == ["off", "on"]


@pytest.mark.parametrize("failure", [1, subprocess.TimeoutExpired("fake power off", 1)])
def test_power_off_failure_or_timeout_still_restores_power(failure):
    system = WifiSystem(CAMPUS)
    system.power_failures["off"] = [failure]
    result = act(system, reset_wifi_interface)
    assert not result.ready and not result.changed and system.powered
    assert system.mutations == ["off", "on"]


def test_raise_while_powered_off_during_join_retry_restores_even_if_first_on_fails():
    system = WifiSystem()
    system.join_failures = 1
    system.power_failures["on"] = [subprocess.TimeoutExpired("fake power on", 1)]

    def interrupted(_):
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError, match="interrupted"):
        act(system, sleeper=interrupted)
    assert system.powered and system.mutations == ["join", "off", "on", "on"]


def test_cancellation_after_power_off_cannot_skip_restore():
    system = WifiSystem(CAMPUS)
    result = act(system, reset_wifi_interface, cancel_check=lambda: "off" in system.mutations)
    assert not result.ready and not result.changed and system.powered
    assert system.mutations == ["off", "on"]


def test_read_exception_during_reset_does_not_leave_power_off_or_claim_reset():
    system = WifiSystem(CAMPUS)
    system.off_read_error = OSError("fake ifconfig")
    result = act(system, reset_wifi_interface)
    assert not result.ready and not result.changed and system.powered
    assert system.mutations == ["off", "on"]


def test_restore_attempts_are_bounded_and_failure_is_reported():
    system = WifiSystem(CAMPUS)
    system.power_failures["on"] = [1, 1]
    result = act(system, reset_wifi_interface)
    assert not result.ready and not result.changed and "未能恢复" in result.message
    assert system.mutations == ["off", "on", "on"]


def test_windows_only_reconnects_target_and_ignores_another_adapters_ssid(monkeypatch):
    links.sys.platform = wifi.sys.platform = "win32"
    mutations = []

    def api():
        if mutations and mutations[-1] == "disconnect":
            return []
        return [AdapterDnsConfig("WLAN 2", CAMPUS, (), is_wlan=True)]

    def runner(args):
        assert args[:2] == ["netsh", "wlan"]
        if args[2] == "show":
            output = "Name : WLAN 1\n SSID : Other\n名称 : WLAN 2\n BSSID : irrelevant\n SSID : SZU_WLAN\n"
            return subprocess.CompletedProcess(args, 0, output, "")
        assert args[-1] == "interface=WLAN 2"
        mutations.append(args[2])
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(links, "discover_adapter_configs", api)
    assert current_ssid("WLAN 2", runner) == SSID
    result = act(runner, reset_wifi_interface, interface="WLAN 2")
    assert result.ready and result.changed
    assert mutations == ["disconnect", "connect"]


def test_unsupported_platform_never_runs_system_commands(monkeypatch):
    links.sys.platform = wifi.sys.platform = "linux"
    runner = Mock(side_effect=AssertionError("no commands"))
    assert not act(runner).ready
    assert not act(runner, reset_wifi_interface).ready
    runner.assert_not_called()


@pytest.mark.parametrize("args", [
    ["networksetup", "-setairportpower", "en7", "off"],
    ["networksetup", "-setairportnetwork", "en7", SSID],
    ["netsh", "wlan", "connect", f"name={SSID}"],
    ["netsh", "wlan", "disconnect", "interface=WLAN"],
])
def test_default_runner_guard(args):
    with patch("subprocess.run") as run, pytest.raises(RuntimeError):
        wifi._default_runner(args)
    run.assert_not_called()
