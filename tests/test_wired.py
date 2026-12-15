"""仅使用注入的假网卡、服务和时钟。"""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import szu_guardian.links as links
import szu_guardian.wired as wired
from szu_guardian.direct_network import AdapterDnsConfig
from szu_guardian.wired import recover_wired_link, reset_wired_interface


PORTS = """Hardware Port: Ethernet Adapter (en3)
Device: en3
Hardware Port: Wi-Fi
Device: en0
Hardware Port: USB 10/100 LAN
Device: en6
Hardware Port: iPhone USB
Device: en9
"""
SERVICES = """An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)
(2) First LAN
(Hardware Port: Ethernet Adapter (en3), Device: en3)
(3) Dorm LAN
(Hardware Port: USB 10/100 LAN, Device: en6)
"""
CAMPUS = "172.31.72.26"


def block(name, address, active=True):
    inet = f"\tinet {address} netmask 0xffffff00\n" if address else ""
    return f"{name}: flags=8863<UP,RUNNING> mtu 1500\n{inet}\tstatus: {'active' if active else 'inactive'}\n"


class WiredSystem:
    def __init__(self, ip=""):
        self.ip = ip
        self.renewed = CAMPUS
        self.active = True
        self.other = ""
        self.enabled = "Enabled"
        self.services = SERVICES
        self.mutations = []
        self.queries = []
        self.off = False
        self.keep_ip = False
        self.failures = {"on": [], "off": []}
        self.on_service_query = lambda: None
        self.off_read_error = None

    def __call__(self, args):
        def result(output="", code=0):
            return subprocess.CompletedProcess(args, code, output, "")

        if args == ["networksetup", "-listallhardwareports"]:
            return result(PORTS)
        if args[0] == "ifconfig":
            self.queries.append(args[1])
            if self.off and self.off_read_error:
                raise self.off_read_error
            target = block("en6", self.ip, self.active)
            other = block("en3", self.other, bool(self.other))
            if args[1] == "-a":
                return result(other + block("en0", "172.28.1.2") + target)
            return result({"en6": target, "en3": other}[args[1]])
        if args == ["networksetup", "-listnetworkserviceorder"]:
            return result(self.services)
        if args == ["networksetup", "-getnetworkserviceenabled", "Dorm LAN"]:
            self.on_service_query()
            return result(self.enabled + "\n")
        assert args[:3] == ["networksetup", "-setnetworkserviceenabled", "Dorm LAN"]
        state = args[3]
        self.mutations.append(state)
        if state == "off":
            self.off = True
            if not self.keep_ip:
                self.ip = ""
        if self.failures[state]:
            failure = self.failures[state].pop(0)
            if isinstance(failure, Exception):
                raise failure
            return result(code=failure)
        if state == "on":
            self.off = False
            self.ip = self.renewed
        return result()


@pytest.fixture(autouse=True)
def mac(monkeypatch):
    for module in (links, wired):
        monkeypatch.setattr(module, "sys", SimpleNamespace(platform="darwin"))


def act(system, action=recover_wired_link, interface="en6", **kwargs):
    return action(runner=system, interface=interface, sleeper=kwargs.pop("sleeper", lambda _: None), **kwargs)


def test_default_selection_does_not_yield_to_working_wifi():
    system = WiredSystem()
    result = act(system, interface=None)
    assert result.ready and result.changed and result.interface == "en6"
    assert system.mutations == ["off", "on"]


def test_targeted_dhcp_never_falls_back_to_other_ready_device():
    system = WiredSystem("169.254.3.4")
    system.other = "172.31.8.1"
    result = act(system)
    assert result.ready and result.changed and result.interface == "en6"
    assert set(system.queries) == {"en6"}
    assert system.mutations == ["off", "on"]


def test_ready_device_is_not_bounced_during_recovery():
    system = WiredSystem(CAMPUS)
    result = act(system)
    assert result.ready and not result.changed
    assert not system.mutations


@pytest.mark.parametrize("action", [recover_wired_link, reset_wired_interface])
@pytest.mark.parametrize("ip", ["172.20.10.5", "192.168.1.7", "8.8.8.8", "100.64.2.2"])
def test_foreign_network_cannot_be_bounced(action, ip):
    system = WiredSystem(ip)
    system.other = CAMPUS
    result = act(system, action)
    assert not result.ready and not result.changed and not system.mutations


@pytest.mark.parametrize("interface", ["en0", "en9", "en55", "", "bridge0"])
@pytest.mark.parametrize("action", [recover_wired_link, reset_wired_interface])
def test_wrong_kind_or_absent_target_is_never_substituted(interface, action):
    system = WiredSystem(CAMPUS)
    result = act(system, action, interface=interface)
    assert not result.ready and not result.changed and not system.mutations


def test_inactive_and_missing_ip_cannot_be_force_reset():
    system = WiredSystem(CAMPUS)
    system.active = False
    assert not act(system, reset_wired_interface).ready
    assert not act(system).ready
    system.active = True
    system.ip = ""
    assert not act(system, reset_wired_interface).changed
    assert not system.mutations


@pytest.mark.parametrize("enabled", ["Disabled", "", "unknown"])
def test_disabled_or_unknown_service_status_blocks_changes(enabled):
    system = WiredSystem()
    system.enabled = enabled
    assert not act(system).changed
    assert not system.mutations


@pytest.mark.parametrize("services", ["", SERVICES.replace("(3)", "(*)"), SERVICES + SERVICES])
def test_do_not_guess_service_name_or_pair_disabled_service_with_previous_entry(services):
    system = WiredSystem()
    system.services = services
    assert not act(system).ready
    assert not system.mutations


@pytest.mark.parametrize("initial, new, ready", [("", CAMPUS, True), ("", "8.8.8.8", False), (CAMPUS, "172.20.10.7", False)])
def test_recheck_target_after_service_lookup(initial, new, ready):
    system = WiredSystem(initial)
    system.on_service_query = lambda: setattr(system, "ip", new)
    action = reset_wired_interface if initial else recover_wired_link
    result = act(system, action)
    assert result.ready is ready and not result.changed
    assert not system.mutations


def test_same_ip_after_confirmed_loss_is_a_real_reset():
    system = WiredSystem(CAMPUS)
    system.other = "172.31.8.1"
    result = act(system, reset_wired_interface)
    assert result.ready and result.changed and system.ip == CAMPUS
    assert system.mutations == ["off", "on"]
    assert set(system.queries) == {"en6"}


def test_never_lost_old_ip_does_not_count_as_reset():
    system = WiredSystem(CAMPUS)
    system.keep_ip = True
    sleeps = []
    result = act(system, reset_wired_interface, sleeper=sleeps.append)
    assert not result.changed
    assert system.mutations == ["off", "on"] and not system.off
    assert 0 < len(sleeps) <= 8


@pytest.mark.parametrize("renewed", ["", "169.254.5.1", "8.8.8.8"])
def test_no_campus_ip_after_bounce_is_not_success(renewed):
    system = WiredSystem()
    system.renewed = renewed
    sleeps = []
    result = act(system, sleeper=sleeps.append)
    assert not result.ready and not result.changed and not system.off
    assert len(sleeps) <= (1 if renewed == "8.8.8.8" else 31)


@pytest.mark.parametrize("failure", [1, subprocess.TimeoutExpired("fake disable", 1)])
def test_restore_even_if_disable_reports_failure_or_times_out(failure):
    system = WiredSystem()
    system.failures["off"] = [failure]
    result = act(system)
    assert not result.ready and not result.changed
    assert system.mutations == ["off", "on"] and not system.off


def test_exception_between_off_and_on_still_restores_service():
    system = WiredSystem()

    def interrupted(_seconds):
        raise RuntimeError("interrupted")

    with pytest.raises(RuntimeError, match="interrupted"):
        act(system, sleeper=interrupted)
    assert system.mutations == ["off", "on"] and not system.off


def test_read_error_during_reset_is_not_ip_loss_and_service_is_restored():
    system = WiredSystem(CAMPUS)
    system.off_read_error = OSError("ifconfig failed")
    result = act(system, reset_wired_interface)
    assert not result.ready and not result.changed
    assert system.mutations == ["off", "on"] and not system.off


@pytest.mark.parametrize("action, initial", [(recover_wired_link, ""), (reset_wired_interface, CAMPUS)])
def test_cancel_after_disable_restores_service_even_if_first_restore_times_out(action, initial):
    system = WiredSystem(initial)
    system.failures["on"] = [subprocess.TimeoutExpired("fake restore", 1)]
    result = act(system, action, cancel_check=lambda: bool(system.mutations))
    assert not result.ready and not result.changed and not system.off
    assert system.mutations == ["off", "on", "on"]


def test_restore_retries_are_bounded_and_failure_is_reported():
    system = WiredSystem()
    system.failures["on"] = [1, 1]
    result = act(system)
    assert not result.ready and not result.changed and "未能重新开启" in result.message
    assert system.mutations == ["off", "on", "on"]


def test_windows_reset_only_operates_on_confirmed_adapter(monkeypatch):
    links.sys.platform = wired.sys.platform = "win32"
    calls = []

    def fake_api():
        if calls and calls[-1][-1] == "disabled":
            return []
        return [AdapterDnsConfig("Local LAN", CAMPUS, ())]

    def runner(args):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(links, "discover_adapter_configs", fake_api)
    assert not act(runner, reset_wired_interface, interface="missing").changed
    assert act(runner, reset_wired_interface, interface="Local LAN").changed
    assert calls == [["netsh", "interface", "set", "interface", "Local LAN", status]
                     for status in ("disabled", "enabled")]


@pytest.mark.parametrize("args", [
    ["networksetup", "-setnetworkserviceenabled", "Dorm LAN", "off"],
    ["netsh", "interface", "set", "interface", "Local LAN", "disabled"],
])
def test_default_runner_guard(args):
    with patch("subprocess.run") as run, pytest.raises(RuntimeError):
        wired._default_runner(args)
    run.assert_not_called()
