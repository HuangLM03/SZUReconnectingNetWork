"""以本轮的物理出口为单位选择网络，不把上一轮的结果当作选路指令。"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from . import system_network, vpn, wifi, wired
from .connectivity import InternetStatus as Status
from .direct_network import DirectRoute, is_campus_ipv4
from .links import Link, Links, discover_links
from .models import AppConfig
from .network import AuthStatus, ConnectionResult, NetworkClient
from .system_network import SystemRoutes


RESTORE_STATE_FILENAME = "vpn-restore.pending"
ORDER_STATE_FILENAME = "route-order.json"
AUTH_REJECTED_SECONDS = 30 * 60
LOGIN_RETRY_SECONDS = 90
LINK_REBUILD_SECONDS = 5 * 60
VPN_COOLDOWN_SECONDS = 30 * 60
SYSTEM_NUDGE_SECONDS = 30 * 60


def client_for(link: Link) -> NetworkClient:
    # 连同源地址一起固定；同名网卡换租约后，旧客户端不再有权代表新链路认证。
    return NetworkClient(route_factory=lambda: DirectRoute.discover(
        interface=link.interface, source_ip=link.ip,
    ))


def _ready(link: Link | None) -> bool:
    return bool(link and link.active and link.ip and is_campus_ipv4(link.ip))


@dataclass(frozen=True, slots=True)
class Selection:
    result: ConnectionResult
    label: str = ""
    interface: str = ""


class RestoreIntent:
    """只恢复守护关过的那条隧道。兼容老版本的单行 restore 标志。"""

    def __init__(self, path: Path | None):
        self.path = path
        self.service: str | None = None
        if path is not None:
            try:
                saved = path.read_text(encoding="utf-8").strip()
                self.service = "" if saved == "restore" else saved
            except (OSError, UnicodeError):
                pass

    @property
    def pending(self) -> bool:
        return self.service is not None

    def set(self, service: str | None) -> None:
        self.service = service
        if self.path is None:
            return
        try:
            if service is None:
                self.path.unlink(missing_ok=True)
            else:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                temp = self.path.with_suffix(".tmp")
                temp.write_text(service or "restore", encoding="utf-8")
                temp.replace(self.path)
        except OSError:
            pass  # 仍在内存中保留恢复责任。


class LinkSelector:
    """跨轮只保留动作限频和 VPN 恢复责任，不保存强制出口。"""

    def __init__(
        self,
        *,
        snapshot: Callable[[], Links] = discover_links,
        client_factory: Callable[[Link], NetworkClient] = client_for,
        routes: SystemRoutes | None = None,
        restore_path: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.snapshot = snapshot
        self.client_factory = client_factory
        self.routes = routes if routes is not None else SystemRoutes(None)
        self.restore = RestoreIntent(restore_path)
        self.clock = clock
        self.login_after: dict[Link, float] = {}
        self.rebuild_after: dict[str, float] = {}
        self.handoff_after: dict[Link, float] = {}
        self.rejected_account = ""
        self.rejected_until = 0.0
        self.vpn_after = 0.0
        self.nudge_after = 0.0
        self.last_links: Links | None = None

    def run(
        self,
        config: AppConfig,
        *,
        progress: Callable[[str], None] = lambda _: None,
        sleeper: Callable[[float], None] = time.sleep,
        cancelled: Callable[[], bool] = lambda: False,
        readonly: bool = False,
    ) -> Selection:
        if not config.direct_mode:
            # 用户显式关闭了接口绑定，不能宣称某一物理出口已切换。
            client = NetworkClient(sleeper=sleeper)
            if readonly:
                return Selection(client.check_connection(config))
            return Selection(client.ensure_connected(
                config, progress_callback=progress, cancel_check=cancelled,
            ))
        links = self.snapshot()
        if self.last_links != links:
            # 只清除发生变化的链路计时，不因 Wi-Fi 抖动反复提交有线账号。
            previous = self.last_links or Links()
            for old, new in ((previous.wired, links.wired), (previous.wifi, links.wifi)):
                if old != new and old:
                    self.login_after.pop(old, None)
                    self.handoff_after.pop(old, None)
                    if not new or not new.active:
                        self.rebuild_after.pop(old.interface, None)
            self.last_links = links
        return _Round(self, config, progress, sleeper, cancelled, readonly).choose(links)


class _Round:
    """一次串行选路：候选只看直连，选中后才交接默认路由和复测应用路径。"""

    def __init__(self, owner, config, progress, sleeper, cancelled, readonly):
        self.owner = owner
        self.config = config
        self.log = progress
        self.sleep = sleeper
        self.cancelled = cancelled
        self.readonly = readonly
        self.manages_vpn = config.shadowrocket_recovery or owner.restore.pending
        self.pause_checked = False
        self.pause_error = ""
        self.rejection: ConnectionResult | None = None
        self.repaired = False
        self.failures: list[ConnectionResult] = []
        self.handoff_warning = ""

    @property
    def blocked(self) -> bool:
        return (self.owner.rejected_account == self.config.username
                and self.owner.clock() < self.owner.rejected_until)

    def _before_action(self) -> bool:
        """本轮所有会改变连接的操作都经此入口。接受 stop 命令不等于已断开。"""
        if self.readonly or self.cancelled():
            return False
        if self.manages_vpn and not self.pause_checked:
            self.pause_checked = True
            stopped = vpn.stop_shadowrocket(sleeper=self.sleep)
            if stopped.changed:
                self.owner.restore.set(stopped.service_id)
            if not stopped.ok:
                self.pause_error = f"未确认 Shadowrocket 已停止，暂不改动链路：{stopped.message}"
                self.log(self.pause_error)
            elif stopped.changed:
                self.log("已暂时关闭 Shadowrocket，开始恢复校园网")
        return not self.pause_error and not self.cancelled()

    def _resume(self) -> str:
        intent = self.owner.restore
        if self.readonly or not intent.pending or self.cancelled() or self.pause_error:
            return ""
        self.log("正在恢复守护此前关闭的 Shadowrocket…")
        answer = vpn.start_shadowrocket(service_id=intent.service or "", sleeper=self.sleep)
        if not answer.ok:
            return f"无法自动重新开启 Shadowrocket：{answer.message}"
        intent.set(None)
        self.sleep(5)
        return "Shadowrocket 已重新开启"

    def _allow_login(self, link: Link) -> bool:
        return (not self.blocked and bool(self.config.username and self.config.password)
                and self.owner.clock() >= self.owner.login_after.get(link, 0))

    def _wifi_matches(self, link: Link) -> bool:
        if not self.config.wifi_ssid:
            return True
        # macOS 可隐藏 SSID；此时仍要求校园地址、可信门户和严格公网验证。
        name = wifi.current_ssid(link.interface)
        return not name or name == self.config.wifi_ssid

    def _rebuild(self, kind: str, link: Link, *, reset: bool) -> Link | None:
        """每次操作绑定目标设备，并在返回后重新读取地址；不以命令退出码作为在线证据。"""
        if self.blocked or self.cancelled():
            return None
        if link.ip and not _ready(link):
            return None
        if kind == "wifi" and (not self.config.wifi_ssid or not self._wifi_matches(link)):
            return None
        if kind == "wired" and not link.active:
            return None
        now = self.owner.clock()
        if now < self.owner.rebuild_after.get(link.interface, 0):
            return None
        if kind == "wired" and not reset:
            # 插线后通常由系统自行取得租约。给 DHCP 一次机会，不能仅为等待地址
            # 就先打断正在使用的 Wi-Fi 上的 VPN。
            self.sleep(3)
            if self.cancelled():
                return None
            current = self.owner.snapshot().wired
            if current != link:
                return current if _ready(current) else None
        if not self._before_action():
            return None
        current = getattr(self.owner.snapshot(), kind)
        if current != link:
            return current if _ready(current) else None
        kwargs = dict(interface=link.interface, progress_callback=self.log,
                      sleeper=self.sleep, cancel_check=self.cancelled)
        self.owner.rebuild_after[link.interface] = now + (LINK_REBUILD_SECONDS if reset else 30)
        if kind == "wired":
            action = wired.reset_wired_interface if reset else wired.recover_wired_link
            result = action(**kwargs)
        else:
            action = wifi.reset_wifi_interface if reset else wifi.recover_wifi
            result = action(self.config.wifi_ssid, **kwargs)
        if not result.ready or (reset and not result.changed) or self.cancelled():
            self.log(f"{link.interface} 链路未就绪：{result.message}")
            return None
        current = getattr(self.owner.snapshot(), kind)
        if not _ready(current) or current.interface != link.interface:
            self.log(f"{link.interface} 仍无可供校园认证的 IPv4")
            return None
        self.repaired |= result.changed
        return current

    def _test(self, kind: str, link: Link, *, full=False, login=False) -> ConnectionResult:
        client = self.owner.client_factory(link)
        if login:
            self.log(f"正在通过 {link.interface}/{link.ip} 检查并按需认证…")
            result = client.ensure_connected(
                self.config, progress_callback=self.log, include_system=False,
                cancel_check=lambda: self.cancelled() or getattr(self.owner.snapshot(), kind) != link,
            )
            if result.auth_status == AuthStatus.REJECTED:
                self.owner.rejected_account = self.config.username
                self.owner.rejected_until = self.owner.clock() + AUTH_REJECTED_SECONDS
                self.rejection = result
            self.repaired |= result.auth_succeeded
        else:
            result = client.check_connection(self.config, include_system=full)
        report = result.direct_report
        if result.connected and (not report or report.status != Status.ONLINE
                                 or (report.interface, report.source_ip) != (link.interface, link.ip)
                                 or (full and (not result.system_report
                                               or result.system_report.status != Status.ONLINE))):
            return ConnectionResult(Status.UNKNOWN, f"{link.interface} 验证与当前出口不符")
        return result

    def _try_link(self, kind: str, link: Link) -> tuple[Link, ConnectionResult] | None:
        if not _ready(link):
            if self.readonly or link.ip or (kind == "wired" and not link.active):
                return None
            link = self._rebuild(kind, link, reset=False)
            if link is None:
                return None
        name = "有线" if kind == "wired" else "Wi-Fi"
        self.log(f"检测{name} {link.interface}/{link.ip} 的直连公网…")
        result = self._test(kind, link)
        if self.cancelled():
            return None
        if result.connected:
            return link, result
        if (not self.readonly and self._allow_login(link) and result.status != Status.DEGRADED
                and (kind != "wifi" or self._wifi_matches(link)) and self._before_action()):
            if getattr(self.owner.snapshot(), kind) != link:
                return None
            # ensure_connected 先在暂停后的物理路径重测，已在线时不会提交认证。
            result = self._test(kind, link, login=True)
            if result.connected:
                return link, result
            # 只有已放行却不通或直连无法建链时才重建一次。泛化失败不连打密码。
            setup_failed = result.direct_report and result.direct_report.setup_error
            if (kind == "wired" and not self.blocked and result.status != Status.DEGRADED
                    and (result.auth_succeeded or setup_failed) and not self.cancelled()):
                rebuilt = self._rebuild(kind, link, reset=True)
                if rebuilt:
                    link = rebuilt
                    result = self._test(kind, link, login=True)
                    if result.connected:
                        return link, result
            self.owner.login_after[link] = self.owner.clock() + LOGIN_RETRY_SECONDS
        self.log(f"{name} {link.interface} 未通过：{result.message}")
        self.failures.append(result)
        return None

    def _handoff(self, kind: str, link: Link, links: Links) -> str:
        """脚本的 socket 绑定不代表整机选路；仅在物理路径已验证后交接。"""
        routes = self.owner.routes
        primary = routes.primary()
        alternate = links.wifi if kind == "wired" else links.wired
        other = alternate.interface if alternate else ""
        if alternate and alternate.ip and not _ready(alternate):
            other = ""  # 不调整热点、非校园服务的顺序。
        if primary is None:
            return "无法确认 macOS 的默认物理出口" if sys.platform == "darwin" else ""
        if primary == link.interface and not routes.needs_change(link.interface, other):
            return ""
        if self.readonly:
            return "" if primary == link.interface else "系统默认出口不是已验证的网卡"
        if primary and primary != link.interface and primary != other:
            return f"系统正在使用其他出口 {primary}，未更改服务顺序"
        if primary and self.owner.clock() < self.owner.handoff_after.get(link, 0):
            return "上次切换默认出口未成功，暂不重复调整"
        if not self._before_action():
            return self.pause_error or "选路已取消"
        if not primary and self.owner.clock() >= self.owner.nudge_after:
            self.owner.nudge_after = self.owner.clock() + SYSTEM_NUDGE_SECONDS
            if system_network.quit_captive_assistant():
                self.log("已请求关闭卡住的系统门户窗口，等待默认网络…")
                self.sleep(5)
        if self.cancelled() or getattr(self.owner.snapshot(), kind) != link:
            return "选路已取消或目标网卡已变化"
        issue = routes.select(link.interface, other, sleeper=self.sleep)
        if not issue and routes.primary() != link.interface:
            issue = f"未确认系统出口为 {link.interface}"
        if issue and primary:
            self.owner.handoff_after[link] = self.owner.clock() + LINK_REBUILD_SECONDS
        return issue

    def _finish(self, kind: str, link: Link, direct: ConnectionResult, route_issue: str) -> Selection:
        label = "有线" if kind == "wired" else "Wi-Fi"
        note = ""
        if (not route_issue or self.rejection) and not self.cancelled():
            note = self._resume()
        if self.cancelled():
            return Selection(ConnectionResult(Status.UNKNOWN, "检测已取消"))
        final = self._test(kind, link, full=True)
        # 两条直连都可能健康，应用路径失败不表示校园会话过期。仅重试隧道，不重登。
        if (not route_issue and not note and not self.pause_checked and self.manages_vpn
                and final.direct_report and final.direct_report.status == Status.ONLINE
                and not final.connected and self.owner.clock() >= self.owner.vpn_after
                and self._before_action() and self.owner.restore.pending):
            note = self._resume()
            if not self.cancelled():
                final = self._test(kind, link, full=True)
        if note and not final.connected:
            self.owner.vpn_after = self.owner.clock() + VPN_COOLDOWN_SECONDS
        current = self.owner.routes.primary()
        if current is None and sys.platform == "darwin":
            route_issue = route_issue or "无法确认 macOS 的默认物理出口"
        elif current is not None and current != link.interface:
            route_issue = route_issue or f"默认物理出口为 {current or '无'}，未切至 {link.interface}"
        if getattr(self.owner.snapshot(), kind) != link:
            route_issue = "复测过程中接口或地址已变化"
        if route_issue and final.connected:
            final = replace(final, status=Status.DEGRADED, message="直连可用，未确认系统选路")
        message = f"{label} {link.interface}：{final.message}"
        for detail in (route_issue, self.handoff_warning, self.pause_error, note):
            if detail and detail not in message:
                message += "；" + detail
        if self.rejection:
            message += "；另一接口认证被拒，已暂停重复登录"
        final = replace(final, message=message, recovered=final.connected and self.repaired,
                        auth_status=direct.auth_status, auth_client_ip=direct.auth_client_ip)
        return Selection(final, label if not route_issue else "", link.interface if not route_issue else "")

    def choose(self, links: Links) -> Selection:
        unconfirmed = None
        for kind in ("wired", "wifi"):
            if self.cancelled():
                break
            if kind == "wifi":
                links = self.owner.snapshot()
            link = getattr(links, kind)
            if not link:
                continue
            try:
                candidate = self._try_link(kind, link)
            except OSError as exc:
                # 单一设备失败不应让另一张网卡失去尝试机会。
                self.log(f"{link.interface} 检测或恢复异常：{type(exc).__name__}")
                continue
            if not candidate or self.cancelled():
                continue
            link, direct = candidate
            current = self.owner.snapshot()
            if getattr(current, kind) != link:
                self.log(f"{link.interface} 检测期间地址已变，丢弃本次结果")
                continue
            issue = self._handoff(kind, link, current)
            if issue and kind == "wired" and _ready(current.wifi):
                # macOS 可能禁止改顺序。先验证现有 Wi-Fi，再决定是否能恢复 VPN；
                # 不能拿有线直连的结果和实际经 Wi-Fi 发出的系统请求拼成一次成功。
                self.handoff_warning = f"有线 {link.interface} 未能接管：{issue}"
                self.log(self.handoff_warning)
                unconfirmed = (kind, link, direct, issue)
                continue
            return self._finish(kind, link, direct, issue)
        if unconfirmed and not self.cancelled():
            self.handoff_warning = ""
            return self._finish(*unconfirmed)
        if self.rejection:
            result = self.rejection
            note = self._resume()
            if note:
                result = replace(result, message=result.message + "；" + note)
        elif self.failures:
            result = next((r for r in self.failures if r.status == Status.DEGRADED), self.failures[-1])
        else:
            result = ConnectionResult(Status.UNKNOWN, "暂无已验证的校园有线或 Wi-Fi 出口")
        message = result.message
        if self.pause_error:
            message += "；" + self.pause_error
        elif self.owner.restore.pending:
            message += "；等待可用出口后恢复 Shadowrocket"
        if self.blocked:
            message += "；账号明确拒绝，30 分钟内不重复登录，仍检测两条链路"
        return Selection(replace(result, message=message, recovered=False))
