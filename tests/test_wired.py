import subprocess
import unittest
from unittest.mock import patch

# 这些单元测试全程注入假的命令执行器，直接引用真函数验证其逻辑；
# conftest 的全局护栏只拦截「通过模块属性调用、且没有注入假实现」的路径。
from szu_guardian.wired import managed_wired_link, recover_wired_link, reset_wired_interface
import szu_guardian.wired as wired
from szu_guardian.wired import WiredLink, WiredResult


HARDWARE_PORTS = (
    "Hardware Port: Ethernet Adapter (en3)\n"
    "Device: en3\n"
    "Ethernet Address: 3e:07:c5:fa:90:f3\n"
    "\n"
    "Hardware Port: Wi-Fi\n"
    "Device: en0\n"
    "Ethernet Address: c0:95:6d:34:f8:63\n"
    "\n"
    "Hardware Port: USB 10/100 LAN\n"
    "Device: en6\n"
    "Ethernet Address: 20:7b:d5:1a:1e:28\n"
)

SERVICE_ORDER = (
    "(1) Wi-Fi\n"
    "(Hardware Port: Wi-Fi, Device: en0)\n"
    "\n"
    "(2) USB 10/100 LAN\n"
    "(Hardware Port: USB 10/100 LAN, Device: en6)\n"
)


def completed(returncode=0, stdout=""):
    return subprocess.CompletedProcess([], returncode, stdout, "")


def ifconfig_output(ip=None, status="active"):
    lines = [
        "en6: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500",
        "\tether 20:7b:d5:1a:1e:28",
    ]
    if ip:
        lines.append(f"\tinet {ip} netmask 0xffffff00 broadcast 172.31.72.255")
    lines.append(f"\tstatus: {status}")
    return "\n".join(lines) + "\n"


class FakeRunner:
    """按命令分发的假执行器；ifconfig 结果可依赖已执行的命令动态变化。"""

    def __init__(self, ifconfig_by_device=None, hardware=HARDWARE_PORTS, services=SERVICE_ORDER):
        self.commands: list[list[str]] = []
        self.ifconfig_by_device = ifconfig_by_device or {}
        self.hardware = hardware
        self.services = services
        self.enabled_results: dict[tuple[str, str], int] = {}

    def __call__(self, args):
        self.commands.append(list(args))
        if args[:1] == ["ifconfig"]:
            output = self.ifconfig_by_device.get(args[1], "")
            if callable(output):
                output = output(self)
            return completed(stdout=output)
        if args[:2] == ["networksetup", "-listallhardwareports"]:
            return completed(stdout=self.hardware)
        if args[:2] == ["networksetup", "-listnetworkserviceorder"]:
            return completed(stdout=self.services)
        if args[:2] == ["networksetup", "-setnetworkserviceenabled"]:
            return completed(returncode=self.enabled_results.get((args[2], args[3]), 0))
        return completed()

    def enabled_commands(self):
        return [c for c in self.commands if c[1:2] == ["-setnetworkserviceenabled"]]


def ip_after_service_bounce(initial_ip, renewed_ip):
    """服务 off 后丢 IP，on 之后拿到新 IP；用于驱动 _wait_* 轮询立刻收敛。"""

    def state(runner):
        enabled = runner.enabled_commands()
        if not enabled:
            return ifconfig_output(ip=initial_ip)
        return ifconfig_output(ip=renewed_ip if enabled[-1][-1] == "on" else None)

    return state


class FindTests(unittest.TestCase):
    def test_wired_interfaces_exclude_wifi_port(self):
        runner = FakeRunner()
        self.assertEqual(wired.find_wired_interfaces(runner), ["en3", "en6"])

    def test_hardware_listing_failure_means_no_wired_devices(self):
        runner = FakeRunner(ifconfig_by_device={"en6": ifconfig_output(ip="172.31.72.26")})
        runner.hardware = ""
        # FakeRunner 永远 returncode=0，这里直接用返回码 1 的最小 runner
        def failing(args):
            if args[:2] == ["networksetup", "-listallhardwareports"]:
                return completed(returncode=1)
            return completed(stdout=ifconfig_output(ip="172.31.72.26"))

        self.assertEqual(wired.find_wired_interfaces(failing), [])

    def test_service_name_maps_from_device(self):
        self.assertEqual(wired.find_wired_service("en6", FakeRunner()), "USB 10/100 LAN")
        self.assertIsNone(wired.find_wired_service("en3", FakeRunner()))


class ManagedLinkTests(unittest.TestCase):
    def test_campus_ipv4_on_wired_is_managed_ready(self):
        runner = FakeRunner(ifconfig_by_device={
            "en3": ifconfig_output(status="inactive"),
            "en6": ifconfig_output(ip="172.31.72.26"),
        })
        self.assertEqual(
            managed_wired_link(runner),
            WiredLink("en6", True, True, "172.31.72.26"),
        )

    def test_active_link_without_ip_needs_dhcp_when_wifi_has_no_campus_ip(self):
        runner = FakeRunner(ifconfig_by_device={
            "en6": ifconfig_output(ip=None),
            "en0": ifconfig_output(ip="192.168.43.7"),  # 手机热点，非校园
        })
        self.assertEqual(
            managed_wired_link(runner),
            WiredLink("en6", False, True),
        )

    def test_active_link_without_ip_yields_to_wifi_with_campus_ip(self):
        runner = FakeRunner(ifconfig_by_device={
            "en6": ifconfig_output(ip=None),
            "en0": ifconfig_output(ip="172.28.161.248"),
        })
        self.assertIsNone(managed_wired_link(runner))

    def test_foreign_ipv4_on_wired_is_not_ours_to_fix(self):
        # iPhone USB 共享网络的 172.20.10.x：链路是通的，只是不是校园网。
        runner = FakeRunner(ifconfig_by_device={
            "en6": ifconfig_output(ip="172.20.10.5"),
        })
        self.assertIsNone(managed_wired_link(runner))

    def test_inactive_link_is_not_managed(self):
        runner = FakeRunner(ifconfig_by_device={"en6": ifconfig_output(status="inactive")})
        self.assertIsNone(managed_wired_link(runner))

    def test_no_wired_devices_at_all(self):
        runner = FakeRunner()
        runner.hardware = "Hardware Port: Wi-Fi\nDevice: en0\n"
        self.assertIsNone(managed_wired_link(runner))


class RecoverWiredLinkTests(unittest.TestCase):
    def test_ready_link_is_a_no_op(self):
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", True, True)):
            result = recover_wired_link()
        self.assertEqual(result, WiredResult(True, False, "en6", "有线接口已有校园网 IPv4，无需重建链路"))

    def test_no_managed_link_reports_honestly(self):
        with patch.object(wired, "managed_wired_link", return_value=None):
            result = recover_wired_link()
        self.assertEqual(result, WiredResult(False, False, "", "没有可管理的有线链路（网线未插或链路不在位）"))

    def test_missing_service_name_stops_before_any_mutation(self):
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", False, True)):
            result = recover_wired_link(runner=FakeRunner(services=""))
        self.assertFalse(result.ready)
        self.assertIn("未找到", result.message)

    def test_dhcp_recovery_bounces_service_and_waits_for_campus_ip(self):
        runner = FakeRunner()
        runner.ifconfig_by_device["en6"] = ip_after_service_bounce(None, "172.31.72.40")
        messages: list[str] = []

        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", False, True)):
            result = recover_wired_link(
                progress_callback=messages.append,
                runner=runner,
                sleeper=lambda _s: None,
            )
        self.assertTrue(result.ready and result.changed)
        self.assertEqual(
            runner.enabled_commands(),
            [
                ["networksetup", "-setnetworkserviceenabled", "USB 10/100 LAN", "off"],
                ["networksetup", "-setnetworkserviceenabled", "USB 10/100 LAN", "on"],
            ],
        )
        self.assertTrue(any("重启网络服务" in m for m in messages))

    def test_service_is_restored_even_when_disable_fails(self):
        runner = FakeRunner()
        runner.enabled_results[("USB 10/100 LAN", "off")] = 1
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", False, True)):
            result = recover_wired_link(runner=runner, sleeper=lambda _s: None)
        self.assertFalse(result.ready)
        self.assertEqual(result.message, "关闭服务失败")

    def test_no_ip_after_bounce_is_not_ready(self):
        runner = FakeRunner()
        runner.ifconfig_by_device["en6"] = lambda: ifconfig_output(ip=None)
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", False, True)), \
                patch.object(wired, "_wait_for_campus_ipv4", return_value=None) as wait:
            result = recover_wired_link(runner=runner, sleeper=lambda _s: None)
            wait.assert_called_once()
        self.assertFalse(result.ready)
        enabled = runner.enabled_commands()
        self.assertEqual(len(enabled), 2)  # off 之后无论如何都 on
        self.assertIn("未获得 IPv4", result.message)


class ResetWiredInterfaceTests(unittest.TestCase):
    def test_reset_requires_old_ip_gone_and_new_campus_ip(self):
        runner = FakeRunner()
        runner.ifconfig_by_device["en6"] = ip_after_service_bounce(
            "172.31.72.26", "172.31.72.41"
        )

        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", True, True)):
            result = reset_wired_interface(runner=runner, sleeper=lambda _s: None)
        self.assertTrue(result.ready and result.changed)
        self.assertEqual(
            runner.enabled_commands(),
            [
                ["networksetup", "-setnetworkserviceenabled", "USB 10/100 LAN", "off"],
                ["networksetup", "-setnetworkserviceenabled", "USB 10/100 LAN", "on"],
            ],
        )

    def test_disable_failure_leaves_everything_untouched(self):
        runner = FakeRunner()
        runner.enabled_results[("USB 10/100 LAN", "off")] = 1
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", True, True)):
            result = reset_wired_interface(runner=runner, sleeper=lambda _s: None)
        self.assertFalse(result.changed)
        self.assertEqual(result.message, "关闭服务失败")

    def test_service_is_restored_even_when_old_ip_never_leaves(self):
        runner = FakeRunner()
        runner.ifconfig_by_device["en6"] = lambda: ifconfig_output(ip="172.31.72.26")
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", True, True)), \
                patch.object(wired, "_wait_for_ipv4_absence", return_value=False):
            result = reset_wired_interface(runner=runner, sleeper=lambda _s: None)
        self.assertFalse(result.changed)
        self.assertEqual(result.message, "旧链路未离开")
        enabled = runner.enabled_commands()
        self.assertEqual(len(enabled), 2)  # 没观察到旧 IP 离开，但服务必须恢复 on
        self.assertEqual(enabled[-1][-1], "on")

    def test_link_without_campus_ip_cannot_be_reset(self):
        with patch.object(wired, "managed_wired_link", return_value=WiredLink("en6", False, True)):
            result = reset_wired_interface(sleeper=lambda _s: None)
        self.assertFalse(result.changed)
        self.assertIn("没有可重置的校园网 IPv4", result.message)


class TestRunnerGuard(unittest.TestCase):
    def test_mutating_commands_are_refused_inside_pytest(self):
        with patch.object(wired.subprocess, "run") as run:
            with self.assertRaises(RuntimeError):
                wired._default_runner(
                    ["networksetup", "-setnetworkserviceenabled", "USB 10/100 LAN", "off"]
                )
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
