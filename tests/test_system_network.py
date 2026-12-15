import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import szu_guardian.system_network as system_network
# 这些单元测试全程注入假的命令执行器 / 信号函数，直接引用真函数来验证其逻辑；
# conftest 的全局护栏只拦截「通过模块属性调用、且没有注入假实现」的路径。
from szu_guardian.system_network import quit_captive_assistant


CAPTIVE = system_network.CAPTIVE_ASSISTANT
ROUTER_OUTPUT = (
    "<dictionary> {\n"
    "  PrimaryInterface : en0\n"
    "  PrimaryService : EE34F4F7-3111-4632-B6F6-5918F97BDDDA\n"
    "  Router : 172.28.160.1\n"
    "}\n"
)
NO_DEFAULT_OUTPUT = "<dictionary> {\n}\n"
PS_OUTPUT = (
    " 501 /usr/libexec/logd\n"
    f" 81851 {CAPTIVE}\n"
    " 81852 /Applications/Captive Network Assistant Helper.app/Contents/MacOS/Captive Network\n"
    f" 81853 {CAPTIVE}2\n"
)


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def scutil_reply(stdout):
    def runner(args, **kwargs):
        assert args == ["scutil"], args
        assert "State:/Network/Global/IPv4" in kwargs["input"]
        return completed(stdout=stdout)

    return runner


class FakeSocket:
    def __init__(self, reachable=True):
        self.reachable = reachable
        self.closed = False

    def connect(self, address):
        if not self.reachable:
            raise OSError(51, "Network is unreachable")

    def getsockname(self):
        return ("172.28.161.248", 0)

    def close(self):
        self.closed = True


def kernel_route(reachable=True):
    socket = FakeSocket(reachable)
    return patch.object(system_network.socket, "socket", return_value=socket), socket


class DefaultNetworkTests(unittest.TestCase):
    def test_configured_router_and_kernel_route_mean_default_network_exists(self):
        patcher, socket = kernel_route(reachable=True)
        with patcher:
            self.assertTrue(system_network.has_default_network(scutil_reply(ROUTER_OUTPUT)))
        self.assertTrue(socket.closed)

    def test_no_default_gateway_is_the_stuck_captive_state(self):
        # macOS 的门户登录窗口卡住时：物理网卡被降级，configd 选不出默认网络。
        with kernel_route(reachable=False)[0]:
            self.assertFalse(
                system_network.has_default_network(scutil_reply(NO_DEFAULT_OUTPUT))
            )

    def test_gateway_without_kernel_route_is_not_usable(self):
        with kernel_route(reachable=False)[0]:
            self.assertFalse(system_network.has_default_network(scutil_reply(ROUTER_OUTPUT)))

    def test_kernel_route_without_gateway_is_not_usable(self):
        with kernel_route(reachable=True)[0]:
            self.assertFalse(
                system_network.has_default_network(scutil_reply(NO_DEFAULT_OUTPUT))
            )

    def test_failed_query_is_unknown_not_stuck(self):
        # 查询失败不能被当成「系统卡住」而触发关闭窗口 / 重启链路。
        with kernel_route(reachable=True)[0]:
            self.assertTrue(
                system_network.has_default_network(lambda args, **_kw: completed(returncode=1))
            )
            self.assertTrue(system_network.has_default_network(scutil_reply("garbage")))

    def test_unexpected_error_is_unknown_not_stuck(self):
        def explode(args, **_kwargs):
            raise RuntimeError("scutil exploded")

        with kernel_route(reachable=True)[0]:
            self.assertTrue(system_network.has_default_network(explode))

    def test_scutil_itself_failing_is_unknown_not_stuck(self):
        with kernel_route(reachable=True)[0]:
            self.assertTrue(
                system_network.has_default_network(
                    lambda args, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("scutil", 8))
                )
            )


class CaptiveAssistantTests(unittest.TestCase):
    def test_only_the_exact_system_assistant_is_matched(self):
        def runner(args):
            assert args == ["ps", "-axo", "pid=,comm="], args
            return completed(stdout=PS_OUTPUT)

        self.assertEqual(system_network.captive_assistant_pids(runner), [81851])

    def test_listing_failure_means_nothing_to_close(self):
        self.assertEqual(
            system_network.captive_assistant_pids(lambda args: completed(returncode=1)), []
        )

    def test_quit_terminates_the_assistant_and_reports_it_was_running(self):
        kill = Mock()
        result = quit_captive_assistant(
            lambda args: completed(stdout=PS_OUTPUT), kill=kill
        )

        self.assertTrue(result)
        kill.assert_called_once_with(81851, system_network.signal.SIGTERM)

    def test_nothing_running_needs_no_signal(self):
        kill = Mock()
        result = quit_captive_assistant(
            lambda args: completed(stdout=" 501 /usr/libexec/logd\n"), kill=kill
        )

        self.assertFalse(result)
        kill.assert_not_called()

    def test_one_unkillable_process_does_not_stop_the_others(self):
        kill = Mock(side_effect=[OSError("gone"), None])
        stdout = PS_OUTPUT + f" 81854 {CAPTIVE}\n"
        result = quit_captive_assistant(
            lambda args: completed(stdout=stdout), kill=kill
        )

        self.assertTrue(result)
        self.assertEqual(kill.call_count, 2)


class FakeMac:
    """仅按传入的服务名重排。出口变化独立于命令返回码，可模拟 configd 延迟。"""

    def __init__(self):
        self.primary = "en6"
        self.interfaces = "Network interfaces: utun8 en6 en0\n"
        self.services = {
            "宿舍 (USB)": ("USB 10/100 LAN", "en6"),
            "Thunderbolt Bridge": ("Thunderbolt Bridge", "bridge0"),
            "校园 Wi-Fi": ("Wi-Fi", "en0"),
            "iPhone USB": ("iPhone USB", "en5"),
            "Shadowrocket": ("com.liguangming.Shadowrocket", ""),
        }
        self.order = list(self.services)
        self.disabled = {}
        self.commands = []
        self.writes = []
        self.on_write = None
        self.listing = None

    def service_order(self):
        lines = ["An asterisk (*) denotes that a network service is disabled."]
        for i, name in enumerate(self.order, 1):
            port, device = self.services[name]
            lines += [self.disabled.get(name, f"({i}) {name}"),
                      f"(Hardware Port: {port}, Device: {device})", ""]
        return "\n".join(lines)

    def __call__(self, args, **kwargs):
        self.commands.append(args)
        if args == ["scutil"]:
            assert kwargs == {"input": "show State:/Network/Global/IPv4\n"}
            if self.primary is None:
                return completed(returncode=1)
            text = ROUTER_OUTPUT.replace("en0", self.primary) if self.primary else NO_DEFAULT_OUTPUT
            return completed(stdout=text)
        if args == ["scutil", "--nwi"]:
            return completed(stdout=self.interfaces)
        if args == ["networksetup", "-listnetworkserviceorder"]:
            return completed(stdout=self.service_order() if self.listing is None else self.listing)
        if args[:2] == ["networksetup", "-ordernetworkservices"]:
            assert sorted(args[2:]) == sorted(self.order)
            self.writes.append(args[2:])
            if self.on_write:
                return self.on_write(args[2:])
            self.order = args[2:]
            self.primary = self.services[self.order[0]][1]
            return completed()
        raise AssertionError(args)


class SystemRoutesTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "state" / "route-order.json"
        self.mac = FakeMac()
        self.original = list(self.mac.order)
        self.swapped = list(self.original)
        self.swapped[0], self.swapped[2] = self.swapped[2], self.swapped[0]
        self.sleep = Mock()
        self.routes = self.restart()

    def restart(self):
        return system_network.SystemRoutes(self.path, runner=self.mac, platform="darwin")

    def select(self, target="en0", other="en6"):
        return self.routes.select(target, other, sleeper=self.sleep)

    def test_primary_distinguishes_physical_tunnel_missing_and_unknown(self):
        for device, expected in (("en6", "en6"), ("en5", "en5"), ("utun8", "en6"),
                                 ("", ""), (None, None), ("bridge0", None), ("en6x", None)):
            with self.subTest(device=device):
                self.mac.primary = device
                self.assertEqual(self.routes.primary(), expected)
        self.mac.primary = "utun8"
        self.mac.interfaces = "en0 : flags\nNetwork interfaces: utun8 awdl0\n"
        self.assertIsNone(self.routes.primary())
        self.mac.interfaces = "en0 : flags\n  Network interfaces: utun8 en5 en6 en0\n"
        self.assertEqual(self.routes.primary(), "en5")
        self.assertFalse(self.routes.needs_change("en0", "en6"))
        self.assertFalse(self.mac.writes)

    def test_malformed_or_failed_query_is_not_no_default(self):
        for text in ("", "garbage", "<dictionary> {\n Router : 1\n}",
                     "<dictionary> {\n PrimaryInterface : en0\n", "<dictionary> {\n??\n}"):
            routes = system_network.SystemRoutes(None, runner=scutil_reply(text), platform="darwin")
            self.assertIsNone(routes.primary())
            self.assertTrue(routes.select("en0", "en6", sleeper=self.sleep))
        runner = Mock(side_effect=subprocess.TimeoutExpired("fake", 8))
        routes = system_network.SystemRoutes(None, runner=runner, platform="darwin")
        self.assertFalse(routes.needs_change("en0", "en6"))
        self.assertTrue(routes.select("en0", "en6", sleeper=self.sleep))

    def test_other_platforms_are_inert(self):
        routes = system_network.SystemRoutes(self.path, runner=self.mac, platform="win32")
        self.assertIsNone(routes.primary())
        self.assertFalse(routes.needs_change("en0", "en6"))
        self.assertEqual(routes.select("en0", "en6", sleeper=self.sleep), "")
        self.assertEqual(self.mac.commands, [])

    def test_vpn_hint_is_read_only_and_not_accepted_as_proof(self):
        self.mac.primary = "utun8"
        self.assertTrue(self.routes.needs_change("en0", "en6"))
        self.assertFalse(self.path.parent.exists())
        self.assertTrue(self.select())
        self.assertTrue(self.select("en6", "en0"))
        self.assertFalse(self.mac.writes)
        self.mac.primary = "en0"  # VPN 暂停后系统已经选对了出口。
        self.assertEqual(self.select(), "")
        self.assertFalse(self.mac.writes)

    def test_only_pair_swapped_with_disabled_unrelated_services_and_renamed_ports(self):
        self.mac.disabled = {"Thunderbolt Bridge": "(*) Thunderbolt Bridge",
                             "iPhone USB": "(4) *iPhone USB"}
        self.assertTrue(self.routes.needs_change("en0", "en6"))
        self.assertFalse(self.mac.writes)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.select(), "")
        self.assertEqual(self.mac.writes, [self.swapped])
        saved = self.path.read_bytes()
        self.assertFalse(self.routes.needs_change("en0", "en6"))
        self.assertEqual(self.select(), "")
        self.assertEqual(self.mac.writes, [self.swapped])
        self.assertEqual(saved, self.path.read_bytes())

    def test_failback_after_restart_even_if_wired_is_already_primary_and_alone(self):
        self.assertEqual(self.select(), "")
        self.routes = self.restart()
        self.mac.primary = "en6"
        self.mac.interfaces = "Network interfaces: en6\n"
        self.assertTrue(self.routes.needs_change("en6", ""))
        self.assertEqual(self.select("en6", ""), "")
        self.assertEqual(self.mac.writes, [self.swapped, self.original])
        self.assertFalse(self.path.exists())
        self.assertFalse(self.routes.needs_change("en6", "en0"))

    def test_empty_peer_does_not_authorize_reordering_an_active_unmanaged_interface(self):
        self.assertEqual(self.select(), "")
        self.mac.primary = "en6"
        for text in ("Network interfaces: en6 en0", "", "Network interfaces: en6 ???"):
            self.mac.interfaces = text
            self.assertFalse(self.routes.needs_change("en6", ""))
            self.assertEqual(self.select("en6", ""), "")
            self.assertEqual(self.mac.writes, [self.swapped])
        self.assertTrue(self.path.exists())

    def test_original_wifi_preference_restored_once_wifi_no_longer_competes(self):
        self.mac.order = self.swapped
        self.mac.primary = "en0"
        self.assertEqual(self.select("en6", "en0"), "")
        self.assertFalse(self.routes.needs_change("en6", "en0"))
        self.mac.interfaces = "Network interfaces: en6\n"
        self.assertTrue(self.routes.needs_change("en6", "en0"))

        def inactive_wifi(order):
            self.mac.order = order
            return completed()

        self.mac.on_write = inactive_wifi
        self.assertEqual(self.select("en6", "en0"), "")
        self.assertEqual(self.mac.writes, [self.original, self.swapped])
        self.assertFalse(self.path.exists())

    def test_already_primary_or_spontaneous_convergence_needs_no_reorder(self):
        self.mac.primary = "en0"
        self.assertFalse(self.routes.needs_change("en0", "en6"))
        self.assertEqual(self.select(), "")
        self.mac.primary = "en6"
        self.sleep.side_effect = lambda _: setattr(self.mac, "primary", "en0")
        self.assertEqual(self.select(), "")
        self.assertFalse(self.mac.writes)
        self.assertFalse(self.path.exists())

    def test_no_adjustment_for_unmanaged_unknown_disabled_or_ambiguous_services(self):
        for device, target, other in (("en5", "en0", "en6"), ("en5", "en0", "en5"),
                                      ("en0", "en5", "en0"), ("en6", "en0", ""),
                                      ("en6", "en9", "en6"), ("en0", "en6", "en0"),
                                      ("", "en0", "en6"), (None, "en0", "en6")):
            with self.subTest(device=device, target=target, other=other):
                self.mac.primary = device
                self.assertFalse(self.routes.needs_change(target, other))
                self.assertTrue(self.select(target, other))
        self.mac.primary = "en6"
        listing = self.mac.service_order()
        for bad in ("", "broken", listing + "(6) missing detail\n",
                    listing.replace("(3)", "(*)"), listing.replace("(1)", "(1) *"),
                    listing.replace("bridge0", "en0"), listing.replace("(3) 校园 Wi-Fi", "(3) 宿舍 (USB)")):
            self.mac.listing = bad
            self.assertFalse(self.routes.needs_change("en0", "en6"))
            self.assertTrue(self.select())
        self.assertFalse(self.mac.writes)
        self.assertFalse(self.path.exists())

    def test_external_edit_between_decision_and_apply_cancels_swap(self):
        self.assertTrue(self.routes.needs_change("en0", "en6"))
        self.mac.order[3:] = reversed(self.mac.order[3:])
        self.assertTrue(self.select())
        self.assertFalse(self.mac.writes)
        self.assertFalse(self.path.exists())

    def test_late_manual_swap_is_not_claimed_as_our_own(self):
        def race(args, **kwargs):
            if self.path.exists() and args == ["networksetup", "-listnetworkserviceorder"]:
                self.mac.order = self.swapped
            return self.mac(args, **kwargs)

        self.routes = system_network.SystemRoutes(self.path, runner=race, platform="darwin")
        self.assertTrue(self.select())
        self.assertFalse(self.mac.writes)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.restart().needs_change("en6", "en0"))

    def test_external_reorder_or_port_change_is_respected_across_restarts(self):
        self.assertEqual(self.select(), "")
        saved = self.path.read_bytes()
        for change in ("unrelated", "original", "hardware"):
            with self.subTest(change=change):
                self.mac.order = list(self.swapped)
                if change == "unrelated":
                    self.mac.order[3:] = reversed(self.mac.order[3:])
                elif change == "original":
                    self.mac.order = list(self.original)
                else:
                    self.mac.services["iPhone USB"] = ("iPhone USB", "en9")
                self.mac.primary = "en0"
                self.routes = self.restart()
                self.assertFalse(self.routes.needs_change("en6", "en0"))
                self.assertTrue(self.select("en6", "en0"))
                self.assertEqual(self.mac.writes, [self.swapped])
                self.assertEqual(saved, self.path.read_bytes())

    def test_cannot_journal_or_corrupt_state_never_changes_order(self):
        self.path.parent.write_text("not a directory", encoding="utf-8")
        self.assertTrue(self.select())
        self.path.parent.unlink()
        self.path.parent.mkdir()
        for invalid in ("{", "null", "[]", '{"promoted":"en0"}'):
            self.path.write_text(invalid, encoding="utf-8")
            self.assertFalse(self.routes.needs_change("en0", "en6"))
            self.assertTrue(self.select())
            self.assertEqual(self.path.read_text(encoding="utf-8"), invalid)
        self.assertFalse(self.mac.writes)

    def test_permission_denied_or_silent_failure_does_not_leave_ownership_or_churn(self):
        for result in (completed(returncode=1, stderr="permission denied"), completed()):
            self.routes = self.restart()
            self.mac.writes.clear()
            self.mac.on_write = lambda order: result
            self.assertTrue(self.select())
            self.assertFalse(self.routes.needs_change("en0", "en6"))
            self.assertTrue(self.select())
            self.assertEqual(self.mac.writes, [self.swapped])
            self.assertFalse(self.path.exists())

    def test_zero_exit_error_text_is_failure_even_if_order_changed(self):
        for error in (completed(stdout="** Error: permission denied"),
                      completed(stderr="not authorized")):
            self.routes = self.restart()
            self.mac.writes.clear()

            def partial(order):
                self.mac.order = order
                self.mac.primary = self.mac.services[order[0]][1]
                return error if len(self.mac.writes) == 1 else completed()

            self.mac.on_write = partial
            self.assertIn("权限", self.select())
            self.assertEqual(self.mac.writes, [self.swapped, self.original])
            self.assertFalse(self.path.exists())

    def test_configd_convergence_is_verified_and_bounded(self):
        def lag(order):
            self.mac.order = order
            self.mac.primary = ""
            return completed()

        def settle(_):
            if self.mac.writes:
                self.mac.primary = "en0"

        self.mac.on_write = lag
        self.sleep.side_effect = settle
        self.assertEqual(self.select(), "")
        self.assertTrue(self.path.exists())
        self.assertEqual(self.mac.writes, [self.swapped])
        self.assertLessEqual(self.sleep.call_count, 6)

    def test_failed_verification_or_timeout_after_write_rolls_back_exact_snapshot(self):
        for timeout in (False, True):
            self.routes = self.restart()
            self.mac.writes.clear()
            self.sleep.reset_mock()

            def stuck(order):
                self.mac.order = order
                if timeout and len(self.mac.writes) == 1:
                    raise subprocess.TimeoutExpired("fake", 8)
                return completed()

            self.mac.on_write = stuck
            self.assertTrue(self.select())
            self.assertEqual(self.mac.writes, [self.swapped, self.original])
            self.assertFalse(self.path.exists())
            self.assertLessEqual(self.sleep.call_count, 6)

    def test_failed_restore_retains_record_for_next_attempt(self):
        self.assertEqual(self.select(), "")
        saved = self.path.read_bytes()

        def stuck(order):
            self.mac.order = order
            return completed()

        self.mac.on_write = stuck
        self.assertTrue(self.select("en6", "en0"))
        self.assertEqual(self.mac.writes, [self.swapped, self.original, self.swapped])
        self.assertEqual(self.path.read_bytes(), saved)
        self.routes = self.restart()
        self.mac.on_write = None
        self.assertEqual(self.select("en6", "en0"), "")
        self.assertEqual(self.mac.order, self.original)
        self.assertFalse(self.path.exists())

    def test_stop_wait_cancels_before_write_or_rolls_back_unverified_change(self):
        self.sleep.return_value = True
        self.assertIn("取消", self.select())
        self.assertFalse(self.mac.writes)

        def stuck(order):
            self.mac.order = order
            return completed()

        self.mac.on_write = stuck
        self.sleep.side_effect = [False, True]
        self.assertTrue(self.select())
        self.assertEqual(self.mac.writes, [self.swapped, self.original])
        self.assertFalse(self.path.exists())

    def test_manual_edit_during_verification_prevents_rollback(self):
        def external_edit(order):
            self.mac.order = order.copy()
            self.mac.order[3:] = reversed(self.mac.order[3:])
            return completed()

        self.mac.on_write = external_edit
        self.assertTrue(self.select())
        self.assertEqual(self.mac.writes, [self.swapped])
        self.assertNotEqual(self.mac.order, self.swapped)
        self.assertTrue(self.path.exists())
        self.assertFalse(self.restart().needs_change("en0", "en6"))


if __name__ == "__main__":
    unittest.main()
