import subprocess
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import szu_guardian.links as links
from szu_guardian.direct_network import AdapterDnsConfig
from szu_guardian.links import Link, Links, discover_links


PORTS = """Hardware Port: Ethernet Adapter (en3)
Device: en3

Hardware Port: Wi-Fi
Device: en8

Hardware Port: USB 10/100 LAN
Device: en6
"""


def block(name, *ips, status="active"):
    addresses = "".join(f"\tinet {ip} netmask 0xffffff00\n" for ip in ips)
    return f"{name}: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n{addresses}\tstatus: {status}\n"


class Snapshot:
    def __init__(self, output, ports=PORTS):
        self.ports = ports
        self.output = output
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if args == ["networksetup", "-listallhardwareports"]:
            return subprocess.CompletedProcess(args, 0, self.ports, "")
        assert args == ["ifconfig", "-a"]
        return subprocess.CompletedProcess(args, 0, self.output, "")


@pytest.fixture(autouse=True)
def mac(monkeypatch):
    monkeypatch.setattr(links, "sys", SimpleNamespace(platform="darwin"))


def test_one_snapshot_sees_live_cable_before_dhcp_despite_working_wifi():
    runner = Snapshot(block("en3", status="inactive") + block("en8", "172.28.1.2") + block("en6"))
    snapshot = discover_links(runner=runner)
    assert snapshot == Links(Link("en6", active=True), Link("en8", "172.28.1.2", True))
    assert runner.calls == [["networksetup", "-listallhardwareports"], ["ifconfig", "-a"]]
    with pytest.raises(FrozenInstanceError):
        snapshot.wired.ip = "172.31.1.2"
    with pytest.raises(FrozenInstanceError):
        snapshot.wifi = None


def test_same_ip_replug_and_wifi_power_off_are_visible_even_with_stale_ip():
    ports = "Hardware Port: Thunderbolt Ethernet\nDevice: en6\nHardware Port: Wi-Fi\nDevice: en8\n"
    wifi = block("en8", "172.28.1.2", status="inactive")
    runner = Snapshot(block("en6", "172.31.1.2") + wifi, ports)
    before = discover_links(runner)
    runner.output = block("en6", "172.31.1.2", status="inactive") + wifi
    unplugged = discover_links(runner)
    runner.output = block("en6", "172.31.1.2") + wifi
    assert before == discover_links(runner) == Links(Link("en6", "172.31.1.2", True), Link("en8"))
    assert unplugged == Links(Link("en6"), Link("en8"))
    assert before != unplugged


def test_hardware_known_but_off_wifi_is_retained_without_an_ifconfig_block():
    runner = Snapshot(block("lo0", "127.0.0.1"), "Hardware Port: Wi-Fi\nDevice: en8\n")
    assert discover_links(runner) == Links(wifi=Link("en8"))


def test_excludes_non_ethernet_hardware_even_if_address_looks_like_campus():
    ports = """Hardware Port: Thunderbolt Bridge
Device: bridge0
Hardware Port: Thunderbolt 2
Device: en1
Hardware Port: iPhone USB
Device: en2
Hardware Port: Bluetooth PAN
Device: en4
Hardware Port: TUN Ethernet
Device: en5
Hardware Port: Ethernet Adapter
Device: utun8
"""
    output = "".join(block(name, "172.31.1.2") for name in ("en1", "en2", "en4", "en5", "utun8", "en9", "bridge0"))
    assert discover_links(Snapshot(output, ports)) == Links()


@pytest.mark.parametrize("address", ["172.20.10.5", "192.168.43.7", "10.1.1.9", "100.64.8.8", "8.8.4.4"])
def test_any_real_foreign_address_is_preserved(address):
    runner = Snapshot(block("en3", status="inactive") + block("en6", address) + block("en8", address))
    assert discover_links(runner) == Links(Link("en6", address, True), Link("en8", address, True))


@pytest.mark.parametrize("address", ["169.254.5.7", "198.18.1.4", "198.19.255.4", "0.0.0.0", "127.0.0.1", "224.0.0.1"])
def test_unusable_address_keeps_live_link_without_an_ip(address):
    assert discover_links(Snapshot(block("en6", address))).wired == Link("en6", active=True)


def test_campus_address_wins_over_other_addresses_and_no_ip_wins_over_foreign():
    runner = Snapshot(block("en3") + block("en6", "192.168.3.1", "172.30.32.4", "8.8.8.8"))
    assert discover_links(runner).wired == Link("en6", "172.30.32.4", True)
    runner.output = block("en3", "172.20.10.9") + block("en6")
    assert discover_links(runner).wired == Link("en6", active=True)


@pytest.mark.parametrize("bad_command", ["networksetup", "ifconfig"])
@pytest.mark.parametrize("failure", ["exit", "empty", "malformed", "timeout"])
def test_failed_discovery_is_not_an_unplug_event(bad_command, failure):
    normal = Snapshot(block("en6"))

    def runner(args):
        if args[0] != bad_command:
            return normal(args)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args, 1)
        return subprocess.CompletedProcess(args, int(failure == "exit"), "" if failure == "empty" else "error", "")

    with pytest.raises(OSError):
        discover_links(runner)


def test_windows_only_reads_adapter_api_and_keeps_foreign_addresses(monkeypatch):
    monkeypatch.setattr(links.sys, "platform", "win32")
    api = Mock(return_value=[
        AdapterDnsConfig("vEthernet (Default Switch)", "172.31.9.9", ()),
        AdapterDnsConfig("Ethernet 2", "8.8.8.8", ()),
        AdapterDnsConfig("Ethernet", "192.168.3.1", ()),
        AdapterDnsConfig("Ethernet", "172.31.1.3", ()),
        AdapterDnsConfig("WLAN", "172.20.10.5", (), is_wlan=True),
    ])
    monkeypatch.setattr(links, "discover_adapter_configs", api)
    runner = Mock(side_effect=AssertionError("no commands"))
    assert discover_links(runner) == Links(Link("Ethernet", "172.31.1.3", True), Link("WLAN", "172.20.10.5", True))
    api.assert_called_once_with()
    api.side_effect = OSError("GetAdaptersAddresses")
    with pytest.raises(OSError):
        discover_links(runner)
    runner.assert_not_called()


def test_unsupported_platform_never_calls_platform_commands(monkeypatch):
    monkeypatch.setattr(links.sys, "platform", "linux")
    runner = Mock(side_effect=AssertionError("no commands"))
    with pytest.raises(OSError):
        discover_links(runner)
    runner.assert_not_called()
