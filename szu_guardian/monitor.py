from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

from .connectivity import InternetStatus, unavailable_path
from .models import AppConfig
from .network import AuthStatus, ConnectionResult, NetworkClient


FAILED_CYCLE_RETRY_MINUTES = 5
AUTH_REJECTED_RETRY_MINUTES = 30
NETWORK_ENVIRONMENT_POLL_SECONDS = 2.0
RECOVERY_SETTLE_SECONDS = 5
RECOVERY_ATTEMPTS = 2
RECOVERY_RETRY_DELAY = 15
AUTH_DEADLOCK_ESCALATE_AFTER = 6
# 重新开启 Shadowrocket 后，先等它的路由 / DNS / 代理就绪，再复测系统路径。
VPN_RESUME_SETTLE_SECONDS = 5
# 「重新开启后复测仍不通过」时进入冷却，期间不再关闭 / 开启，避免 VPN 反复断线。
VPN_RESUME_COOLDOWN_SECONDS = 30 * 60
# 关掉卡住的门户登录窗口后，等 macOS 重新认定网络的时间。
CAPTIVE_SHEET_GRACE_SECONDS = 5
# 让 macOS 重新认定网络的做法（关弹窗、Wi-Fi 重新关联）失败后的冷却。
SYSTEM_NUDGE_COOLDOWN_SECONDS = 30 * 60
SYSTEM_STUCK = "macOS 尚未把校园网认定为可用网络"
SYSTEM_STUCK_HINT = SYSTEM_STUCK + "；若屏幕上有系统弹出的校园网登录窗口，请手动关闭"
# 记录「守护关过 Shadowrocket、还没开回去」，守护重启后仍能补上这一次恢复。
RESTORE_STATE_FILENAME = "vpn-restore.pending"
# 记录当前选定的链路（wired / wifi / auto）与 Wi-Fi 兜底窗口，跨守护重启保留。
LINK_STATE_FILENAME = "link-state.json"
# 有线彻底修不好而切到 Wi-Fi 后，先在这段时间内直接用 Wi-Fi，
# 不再每轮都去重置有线服务（否则每 5 分钟断一次网）。
WIFI_FALLBACK_MINUTES = 30


def network_environment_fingerprint() -> tuple[tuple[str, str], ...]:
    """轻量读取物理接口/IP，不做 DNS 或公网请求。"""
    from .direct_network import discover_adapter_configs

    try:
        configs = discover_adapter_configs()
    except Exception:
        return ()
    return tuple(sorted((config.interface, config.source_ip) for config in configs))


@dataclass(frozen=True, slots=True)
class MonitorEvent:
    state: str
    message: str
    level: str = "info"
    latency_ms: int | None = None
    observed_at: float = field(default_factory=time.time)
    details: tuple[str, ...] = ()
    generation: int = 0
    recovered: bool = False


@dataclass(slots=True)
class _RunContext:
    generation: int
    stop_event: threading.Event = field(default_factory=threading.Event)
    wake_event: threading.Event = field(default_factory=threading.Event)


class MonitorController:
    """每个监控代次都有独立停止/唤醒事件，重启不会复活旧线程。"""

    def __init__(
        self,
        event_callback: Callable[[MonitorEvent], None],
        config_provider: Callable[[], AppConfig],
        client_factory: Callable[[], NetworkClient] = NetworkClient,
        environment_provider: Callable[[], tuple[tuple[str, str], ...]] = network_environment_fingerprint,
        restore_state_path: Path | None = None,
        link_state_path: Path | None = None,
    ):
        self.event_callback = event_callback
        self.config_provider = config_provider
        self.client_factory = client_factory
        self.environment_provider = environment_provider
        self._restore_state_path = restore_state_path
        self._link_state_path = link_state_path
        self._thread: threading.Thread | None = None
        self._context: _RunContext | None = None
        self._lock = threading.Lock()
        self._desired_running = False
        self._generation = 0
        self._auth_deadlock = 0
        self._deadlock_context: tuple[object, ...] | None = None
        # 守护是否关过 Shadowrocket 且还没把它开回去。
        self._vpn_restore_pending = False
        self._last_vpn_resume_failure: float | None = None
        self._last_system_nudge: float | None = None
        # 链路状态机："" 表示自动（按校园有线 > 校园无线排序），
        # 非空表示本轮强制钉定在该接口（有线修复失败后切到 Wi-Fi）。
        self._pinned_interface = ""
        # 切到 Wi-Fi 的兜底窗口截止时刻（monotonic）；0 表示没有窗口。
        self._wifi_fallback_until = 0.0
        # 切走时的有线签名 (接口名, 校园网 IP)，用于判断有线是否真的换了地址。
        self._wired_signature_at_pin: tuple[str, str] = ("", "")

    @property
    def running(self) -> bool:
        return bool(
            self._desired_running
            and self._thread
            and self._thread.is_alive()
        )

    @property
    def auth_deadlock_count(self) -> int:
        return self._auth_deadlock

    @property
    def vpn_restore_pending(self) -> bool:
        return self._vpn_restore_pending

    def start(self) -> bool:
        with self._lock:
            if self.running:
                assert self._context is not None
                self._context.wake_event.set()
                return True
            self._desired_running = True
            self._generation += 1
            context = _RunContext(self._generation)
            self._context = context
            self._auth_deadlock = 0
            self._deadlock_context = None
            self._last_vpn_resume_failure = None
            self._last_system_nudge = None
            # 改设置 / 暂停后继续都会重启监控，不能丢掉还没补上的 VPN 恢复。
            self._vpn_restore_pending = self._read_restore_pending()
            self._load_link_state()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(context,),
                name=f"szu-network-monitor-{context.generation}",
                daemon=True,
            )
            self._thread.start()
            return True

    def check_now(self) -> None:
        context = self._context
        if self.running and context:
            context.wake_event.set()

    def restart(self) -> None:
        self.stop()
        self.start()

    def stop(self) -> None:
        with self._lock:
            self._desired_running = False
            context = self._context
            thread = self._thread
        if context:
            context.stop_event.set()
            context.wake_event.set()
        if thread and thread.is_alive():
            if thread is threading.current_thread():
                return
            thread.join(timeout=2)
        elif not thread:
            self.event_callback(MonitorEvent("stopped", "监控已停止"))

    def _run_loop(self, context: _RunContext) -> None:
        try:
            self._emit(context, MonitorEvent("started", "监控线程已启动"))
            while not context.stop_event.is_set():
                context.wake_event.clear()
                self._emit(context, MonitorEvent("checking", "正在检测公共互联网…"))
                config = self.config_provider()
                result = self._run_cycle(context, config)
                if context.stop_event.is_set():
                    break

                result = self._handle_auth_deadlock(context, config, result)
                result = self._resume_vpn_after_recovery(
                    context, config, result, recovered=True
                )
                if context.stop_event.is_set():
                    break
                result = self._annotate_vpn_state(config, result)
                self._emit(context, self._result_event(result))

                wait_seconds = self._next_wait_seconds(config, result)
                retry_text = (
                    f"{wait_seconds:g} 秒"
                    if wait_seconds < 60
                    else f"{round(wait_seconds / 60)} 分钟"
                )
                self._emit(
                    context,
                    MonitorEvent(
                        "waiting",
                        f"上次结论：{result.message}；下次检测将在 {retry_text}内进行，"
                        "物理网卡或 IP 变化会立即唤醒",
                    ),
                )
                self._wait_between_cycles(context, wait_seconds)
        except Exception as exc:
            self._emit(
                context,
                MonitorEvent(
                    "offline",
                    f"监控线程异常退出：{self._brief_error(exc)}",
                    "error",
                ),
            )
        finally:
            if self._context is context:
                self._desired_running = False
            self._emit(context, MonitorEvent("stopped", "监控已停止"), force=True)

    @staticmethod
    def _next_wait_seconds(config: AppConfig, result: ConnectionResult) -> float:
        if result.connected:
            return config.interval_minutes * 60
        if result.auth_status == AuthStatus.REJECTED:
            return max(config.interval_minutes, AUTH_REJECTED_RETRY_MINUTES) * 60
        return min(config.interval_minutes, FAILED_CYCLE_RETRY_MINUTES) * 60

    def _wait_between_cycles(self, context: _RunContext, seconds: float) -> None:
        """周期等待中监听物理网卡/IP 变化，不等完整间隔才处理断链。"""
        try:
            baseline = self.environment_provider()
        except Exception:
            context.wake_event.wait(seconds)
            return
        deadline = time.monotonic() + seconds
        while not context.stop_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            if context.wake_event.wait(min(NETWORK_ENVIRONMENT_POLL_SECONDS, remaining)):
                return
            if context.stop_event.is_set():
                return
            try:
                current = self.environment_provider()
            except Exception:
                continue
            if current != baseline:
                self._emit(
                    context,
                    MonitorEvent(
                        "checking",
                        f"检测到物理网卡/IP 变化：{baseline or '无接口'} → "
                        f"{current or '无接口'}，立即重新检测…",
                    ),
                )
                return

    def _run_cycle(self, context: _RunContext, config: AppConfig) -> ConnectionResult:
        progress = lambda message: self._emit(  # noqa: E731
            context,
            MonitorEvent("reconnecting", message, "warning"),
        )
        client = None
        try:
            client = self._build_client()
            initial = client.check_connection(
                config, include_system=self._include_system_path()
            )
        except Exception as exc:
            # 网络/解析异常是本轮失败，不是监控线程退出的理由。
            initial = self._exception_result(config, exc)

        if not initial.connected and self._should_pause_vpn(config, initial):
            was_paused = self._vpn_restore_pending
            self._pause_vpn(context, progress)
            if (
                self._vpn_restore_pending
                and not was_paused
                and client is not None
                and not context.stop_event.is_set()
            ):
                # VPN 刚关闭：只凭物理网卡重新判断，不受代理 / TUN 残留状态影响。
                try:
                    initial = client.check_connection(config, include_system=False)
                except Exception as exc:
                    initial = self._exception_result(config, exc)

        first_check_connected = initial.connected
        # 账号被明确拒绝（密码错、套餐到期）时任何链路修复都无意义，
        # 但已经为它关掉的 VPN 必须开回去——否则一次密码错误会让代理永久停摆。
        if initial.auth_status == AuthStatus.REJECTED:
            return self._restore_vpn_after_rejection(context, config, initial, progress)

        if not (
            initial.connected
            or initial.status == InternetStatus.DEGRADED
        ):
            initial = self._recover_and_retry(context, config, initial, progress)
        if not self._vpn_restore_pending:
            # Shadowrocket 不欠恢复时也要处理：系统没有默认网络，应用同样上不了网。
            initial = self._ensure_system_network(context, config, initial, progress)
        return self._resume_vpn_after_recovery(
            context,
            config,
            initial,
            recovered=not first_check_connected,
        )

    def _include_system_path(self) -> bool:
        """守护关闭 Shadowrocket 期间只看物理直连；系统路径等 VPN 重开后再测。"""
        return not self._vpn_restore_pending

    def _in_vpn_cooldown(self) -> bool:
        return bool(
            self._last_vpn_resume_failure is not None
            and time.monotonic() - self._last_vpn_resume_failure
            < VPN_RESUME_COOLDOWN_SECONDS
        )

    def _should_pause_vpn(self, config: AppConfig, result: ConnectionResult) -> bool:
        if self._vpn_restore_pending:
            return False
        if not (config.shadowrocket_recovery and config.direct_mode):
            return False
        # 账号被明确拒绝：重连不会有结果，不该为此牺牲用户的代理。
        if result.auth_status == AuthStatus.REJECTED:
            return False
        direct = result.direct_report
        # 物理直连正常、只是经 VPN 不通：刚重新开启过却仍不通时进入冷却，
        # 不反复开关；真正的断网（直连也不通）不受冷却限制。
        if direct and direct.status == InternetStatus.ONLINE and self._in_vpn_cooldown():
            return False
        return True

    def _restore_vpn_after_rejection(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        """密码错误这类永久拒绝：不修链路，但把守关过的 VPN 补开。"""
        if not self._vpn_restore_pending:
            return result
        from .vpn import start_shadowrocket

        started = start_shadowrocket(sleeper=lambda seconds: self._pause(context, seconds))
        if started.ok:
            self._set_restore_pending(False)
            progress("校园网账号被拒绝，重连无意义；已重新开启 Shadowrocket")
        return replace(
            result,
            message=result.message
            + (
                "；已重新开启 Shadowrocket"
                if started.ok
                else f"；无法重新开启 Shadowrocket：{started.message}"
            ),
        )

    def _pause_vpn(self, context: _RunContext, progress) -> None:
        from .vpn import stop_shadowrocket

        self._emit(
            context,
            MonitorEvent("reconnecting", "网络未通过验证，开始恢复校园网…", "warning"),
        )
        stopped = stop_shadowrocket(sleeper=lambda seconds: self._pause(context, seconds))
        if stopped.changed:
            self._set_restore_pending(True)
            progress("已暂时关闭 Shadowrocket；校园网恢复后将自动重新开启")
        elif stopped.ok:
            progress("Shadowrocket 本来就未连接，无需关闭")
        else:
            progress(f"无法暂时关闭 Shadowrocket：{stopped.message}；按当前状态继续恢复")

    def _resume_vpn_after_recovery(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
        *,
        recovered: bool,
    ) -> ConnectionResult:
        """校园网已恢复：重新开启此前由守护关闭的 Shadowrocket，并复测两条路径。"""
        if not (result.connected and self._vpn_restore_pending):
            return result
        from .system_network import has_default_network
        from .vpn import start_shadowrocket

        progress = lambda message: self._emit(  # noqa: E731
            context,
            MonitorEvent("reconnecting", message, "warning"),
        )
        result = self._ensure_system_network(context, config, result, progress)
        if context.stop_event.is_set():
            return result
        if not has_default_network():
            # macOS 没有默认网络时会拒绝开启 VPN（No network available），不必尝试。
            # 「仅直连通过」只是中间状态，不能当作恢复：按两条路径如实复测。
            final = self._full_recheck(context, config, result)
            return replace(
                self._merge_results(result, final),
                message=final.message + "；" + SYSTEM_STUCK_HINT,
            )

        self._emit(
            context,
            MonitorEvent(
                "reconnecting",
                "校园网已恢复，正在重新开启 Shadowrocket…",
                "warning",
            ),
        )
        started = start_shadowrocket(sleeper=lambda seconds: self._pause(context, seconds))
        if context.stop_event.is_set():
            return result
        if started.ok:
            self._set_restore_pending(False)
            self._emit(
                context,
                MonitorEvent(
                    "reconnecting",
                    "Shadowrocket 已重新开启，正在复测系统应用路径…",
                    "warning",
                ),
            )
            self._pause(context, VPN_RESUME_SETTLE_SECONDS)
            if context.stop_event.is_set():
                return result

        final = self._full_recheck(context, config, result)

        was_failing = recovered or result.recovered
        if not started.ok:
            # VPN 仍是关闭状态：保留「欠一次恢复」，下一轮网络正常时继续尝试开启。
            note = f"；无法自动重新开启 Shadowrocket：{started.message}"
        elif final.connected:
            note = "" if was_failing else "；Shadowrocket 已重新开启"
        else:
            self._last_vpn_resume_failure = time.monotonic()
            note = "；Shadowrocket 已重新开启，但复测未全部通过，30 分钟内不再自动开关 VPN"

        if final.connected and started.ok and was_failing:
            message = "互联网已恢复，Shadowrocket 已重新开启"
        else:
            message = final.message + note
        return self._merge_results(
            result,
            replace(final, message=message, recovered=final.connected and was_failing),
        )

    def _full_recheck(
        self,
        context: _RunContext,
        config: AppConfig,
        fallback: ConnectionResult,
    ) -> ConnectionResult:
        """两条路径都重新检测；复测没完成就不能声称系统路径已验证。"""
        try:
            return self._build_client().check_connection(config)
        except Exception as exc:
            return replace(
                fallback,
                status=InternetStatus.UNKNOWN,
                message=f"两条路径复查异常：{self._brief_error(exc)}",
                system_report=unavailable_path("system", exc),
                recovered=False,
            )

    def _in_system_nudge_cooldown(self) -> bool:
        return bool(
            self._last_system_nudge is not None
            and time.monotonic() - self._last_system_nudge
            < SYSTEM_NUDGE_COOLDOWN_SECONDS
        )

    def _await_default_network(self, context: _RunContext, seconds: float) -> bool:
        from .system_network import has_default_network

        deadline = time.monotonic() + seconds
        while not context.stop_event.is_set():
            if has_default_network():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._pause(context, min(0.5, remaining))
        return False

    def _ensure_system_network(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        """物理直连已通、macOS 却没有默认网络时，让系统重新认定。

        脚本登录校园门户不会通知 macOS 自带的门户登录窗口（Captive Network
        Assistant）。它在等人于弹窗里登录，期间把网卡降级为「不作默认网络」：
        应用没有默认路由和解析器，VPN 也无法开启（系统回复 No network available）。
        关掉这个窗口，或让链路重新关联一次（Wi-Fi 重连 / 有线服务重启），
        系统都会重新检测门户状态。
        """
        from .system_network import has_default_network, quit_captive_assistant

        direct = result.direct_report
        if not (direct and direct.status == InternetStatus.ONLINE) or has_default_network():
            return result
        if context.stop_event.is_set() or self._in_system_nudge_cooldown():
            return replace(result, message=result.message + "；" + SYSTEM_STUCK)
        self._last_system_nudge = time.monotonic()
        progress(
            "物理网卡已能上网，但 macOS 没有把它当作默认网络；"
            "正在让系统重新检测校园网登录状态…"
        )

        fixed = False
        if quit_captive_assistant():
            progress("已关闭系统弹出的校园网登录窗口，等待 macOS 重新检测…")
            fixed = self._await_default_network(context, CAPTIVE_SHEET_GRACE_SECONDS)
        if not fixed and not context.stop_event.is_set():
            if self._managed_wired_link() is not None:
                result = self._reassociate_wired(context, config, result, progress)
                fixed = has_default_network()
            elif config.wifi_ssid:
                result = self._reassociate_wifi(context, config, result, progress)
                fixed = has_default_network()
        if not fixed or context.stop_event.is_set():
            return replace(result, message=result.message + "；" + SYSTEM_STUCK_HINT)
        if self._vpn_restore_pending or result.connected:
            return result  # VPN 重新开启后会完整复测
        return self._merge_results(result, self._full_recheck(context, config, result))

    def _reassociate_wired(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        """重启有线网络服务让 macOS 重新探测门户；已登录则立即恢复为默认网络。"""
        from .wired import reset_wired_interface

        progress("正在重启有线网络服务，以触发系统重新检测…")
        try:
            reset = reset_wired_interface(
                progress_callback=progress,
                sleeper=lambda seconds: self._pause(context, seconds),
                cancel_check=context.stop_event.is_set,
            )
        except Exception as exc:
            progress(f"重启有线网络服务时出错：{self._brief_error(exc)}")
            return result
        if not reset.changed or context.stop_event.is_set():
            return result
        try:
            rechecked = self._build_client().ensure_connected(
                config,
                progress_callback=progress,
                include_system=self._include_system_path(),
            )
        except Exception as exc:
            return replace(
                result,
                message=f"有线服务重启后的验证失败：{self._brief_error(exc)}",
            )
        return self._merge_results(result, rechecked)

    def _reassociate_wifi(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        """链路重新关联时 macOS 会重新探测门户；校园网已登录则立即恢复为默认网络。"""
        from .wifi import reset_wifi_interface

        progress("正在让 Wi-Fi 重新关联一次，以触发系统重新检测…")
        try:
            reset = reset_wifi_interface(
                ssid=config.wifi_ssid,
                progress_callback=progress,
                sleeper=lambda seconds: self._pause(context, seconds),
                cancel_check=context.stop_event.is_set,
            )
        except Exception as exc:
            progress(f"让 Wi-Fi 重新关联时出错：{self._brief_error(exc)}")
            return result
        if not reset.changed or context.stop_event.is_set():
            return result
        try:
            rechecked = self._build_client().ensure_connected(
                config,
                progress_callback=progress,
                include_system=self._include_system_path(),
            )
        except Exception as exc:
            return replace(
                result,
                message=f"Wi-Fi 重新关联后的验证失败：{self._brief_error(exc)}",
            )
        return self._merge_results(result, rechecked)

    def _annotate_vpn_state(
        self,
        config: AppConfig,
        result: ConnectionResult,
    ) -> ConnectionResult:
        """未恢复时说明 Shadowrocket 现在的状态，避免用户以为它还在正常工作。"""
        if result.connected:
            return result
        notes: list[str] = []
        if self._vpn_restore_pending:
            notes.append("Shadowrocket 已暂时关闭，校园网恢复后将自动重新开启")
        elif (
            config.shadowrocket_recovery
            and config.direct_mode
            and result.direct_report
            and result.direct_report.status == InternetStatus.ONLINE
            and self._in_vpn_cooldown()
        ):
            elapsed = time.monotonic() - (self._last_vpn_resume_failure or 0)
            remaining = max(1, round((VPN_RESUME_COOLDOWN_SECONDS - elapsed) / 60))
            notes.append(f"Shadowrocket 自动开关冷却中，约 {remaining} 分钟后再试")
        if not notes:
            return result
        return replace(result, message=result.message + "；" + "；".join(notes))

    def _read_restore_pending(self) -> bool:
        path = self._restore_state_path
        if path is None:
            return False
        try:
            return path.exists()
        except OSError:
            return False

    def _set_restore_pending(self, pending: bool) -> None:
        self._vpn_restore_pending = pending
        path = self._restore_state_path
        if path is None:
            return
        try:
            if pending:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("restore\n", encoding="utf-8")
            else:
                path.unlink(missing_ok=True)
        except OSError:
            # 状态文件写不进去不影响本次恢复，只是守护重启后需手动开启 VPN。
            pass

    def _managed_wired_link(self):
        """本周期应按有线方式管理的链路；出错时按没有处理（回退 Wi-Fi 逻辑）。"""
        from .wired import managed_wired_link

        try:
            return managed_wired_link()
        except Exception:
            return None

    # ------------------------------------------------------------------
    # 链路状态机：一次只管理一条链路（校园有线优先，修不好才切 Wi-Fi）

    def _wifi_fallback_active(self) -> bool:
        return bool(
            self._pinned_interface
            and self._wifi_fallback_until
            and time.monotonic() < self._wifi_fallback_until
        )

    def _wifi_interface(self) -> str:
        from .wifi import find_wifi_interface

        try:
            return find_wifi_interface() or ""
        except Exception:
            return ""

    def _pin_to_wifi(self, context: _RunContext, progress) -> bool:
        """有线彻底修不好：切到 Wi-Fi，并把后续检测/认证钉定在 Wi-Fi 接口。"""
        interface = self._wifi_interface()
        if not interface:
            progress("未找到 Wi-Fi 网卡，无法回退到 Wi-Fi")
            return False
        from .wired import managed_wired_link

        try:
            link = managed_wired_link()
        except Exception:
            link = None
        self._wired_signature_at_pin = (
            (link.interface, link.campus_ip) if link is not None else ("", "")
        )
        self._pinned_interface = interface
        self._wifi_fallback_until = time.monotonic() + WIFI_FALLBACK_MINUTES * 60
        self._save_link_state()
        progress(
            f"有线网络未能恢复，已切换到 Wi-Fi（{interface}）；"
            f"{WIFI_FALLBACK_MINUTES} 分钟内优先使用 Wi-Fi"
        )
        return True

    def _release_link_pin(self, progress) -> None:
        if not self._pinned_interface:
            return
        self._pinned_interface = ""
        self._wifi_fallback_until = 0.0
        self._wired_signature_at_pin = ("", "")
        self._save_link_state()
        progress("已结束 Wi-Fi 兜底，重新按校园有线优先选路")

    def _expire_wifi_fallback_if_due(self, progress) -> None:
        if (
            self._pinned_interface
            and self._wifi_fallback_until
            and time.monotonic() >= self._wifi_fallback_until
        ):
            self._release_link_pin(progress)

    def _wired_link_really_changed(self) -> bool:
        """兜底窗口内有线接口换过地址（重插 / 新租约）就该回去试有线。

        判据是「接口名或校园网 IP 与切走时记录的不同」，而不是「有线还在」——
        否则每轮都会误判成变化，兜底窗口形同虚设。
        """
        from .wired import managed_wired_link

        try:
            link = managed_wired_link()
        except Exception:
            return False
        if link is None or not link.has_campus_ipv4:
            return False
        return (link.interface, link.campus_ip) != self._wired_signature_at_pin

    def _build_client(self) -> NetworkClient:
        """按当前链路状态构造客户端；全局唯一入口，测试可整体替换。"""
        if not self._pinned_interface:
            return self.client_factory()
        from .direct_network import DirectRoute

        pinned = self._pinned_interface
        return NetworkClient(route_factory=lambda: DirectRoute.discover(interface=pinned))

    def _load_link_state(self) -> None:
        path = self._link_state_path
        self._pinned_interface = ""
        self._wifi_fallback_until = 0.0
        self._wired_signature_at_pin = ("", "")
        if path is None:
            return
        try:
            import json

            payload = json.loads(path.read_text(encoding="utf-8"))
            pinned = str(payload.get("pinned_interface") or "")
            until = float(payload.get("wifi_fallback_until") or 0)
            signature = payload.get("wired_signature") or ["", ""]
        except (OSError, ValueError, TypeError):
            return
        if not pinned:
            return
        remaining = until - time.time()
        if remaining <= 0:
            # 窗口在守护停止期间已经过期，下次按自动选路。
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            return
        self._pinned_interface = pinned
        self._wifi_fallback_until = time.monotonic() + remaining
        self._wired_signature_at_pin = (
            str(signature[0]) if len(signature) > 0 else "",
            str(signature[1]) if len(signature) > 1 else "",
        )

    def _save_link_state(self) -> None:
        path = self._link_state_path
        if path is None:
            return
        try:
            if not self._pinned_interface:
                path.unlink(missing_ok=True)
                return
            import json

            remaining = max(0.0, self._wifi_fallback_until - time.monotonic())
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "pinned_interface": self._pinned_interface,
                        "wifi_fallback_until": time.time() + remaining,
                        "wired_signature": list(self._wired_signature_at_pin),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError:
            # 状态文件写不进去只影响守护重启后的记忆，不影响本轮恢复。
            pass

    @property
    def pinned_interface(self) -> str:
        return self._pinned_interface

    @property
    def wifi_fallback_active(self) -> bool:
        return self._wifi_fallback_active()

    def _recover_and_retry(
        self,
        context: _RunContext,
        config: AppConfig,
        initial: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        """单条链路的修复阶梯；一次只管理一条链路。

        ① 有线在位且有校园网 IPv4 → 直接重新认证（最常见的会话过期）
        ② 有线在位但缺 IPv4     → 重启有线网络服务拿回 DHCP，再认证
        ③ 有线认证后公网仍不通   → 强制重置有线服务（要求 IP 更换），再认证
        ④ 有线彻底修不好且有 SSID → 切 Wi-Fi，钉定 Wi-Fi 重新认证
        ⑤ 全失败                → 保持离线，VPN 保持关闭

        已在 Wi-Fi 兜底窗口内时跳过 ①–③，直接做 ④，避免每轮重置有线服务。
        """
        latest = initial
        for attempt in range(1, RECOVERY_ATTEMPTS + 1):
            if context.stop_event.is_set():
                return latest

            if self._pinned_interface:
                latest, done = self._recover_on_wifi(context, config, latest, progress)
            else:
                latest, done = self._recover_on_wired(context, config, latest, progress)
            if done:
                return latest

            if attempt < RECOVERY_ATTEMPTS:
                progress(f"公共互联网尚未恢复，{RECOVERY_RETRY_DELAY:g} 秒后再重试…")
                self._pause(context, RECOVERY_RETRY_DELAY)
        return latest

    def _recover_on_wired(
        self,
        context: _RunContext,
        config: AppConfig,
        latest: ConnectionResult,
        progress,
    ) -> tuple[ConnectionResult, bool]:
        """有线优先的三级修复；全部失败且配置了 SSID 时切到 Wi-Fi。"""
        wired = self._managed_wired_link()
        if wired is not None and wired.has_campus_ipv4:
            # ① 有 IP：直接重新认证。会话过期就是这种形态，不碰链路。
            latest, verdict = self._authenticate_and_verify(
                context, config, latest, progress, link_changed=False
            )
            if verdict != "retry":
                return latest, True
        elif wired is not None:
            # ② 缺 IP：重启有线网络服务拿回 DHCP，再认证。
            latest, changed = self._bounce_wired(
                context, config, latest, progress, force_reset=False
            )
            latest, verdict = self._authenticate_and_verify(
                context, config, latest, progress, link_changed=changed
            )
            if verdict != "retry":
                return latest, True
        else:
            # 网线不在：配置了 SSID 就先重连 Wi-Fi；没配置则没有可管理的
            # 链路，直接尝试一次认证（链路可能已由用户手动恢复）。
            if config.wifi_ssid:
                latest, verdict = self._recover_wifi_link(
                    context, config, latest, progress
                )
            else:
                latest, verdict = self._authenticate_and_verify(
                    context, config, latest, progress, link_changed=False
                )
            return latest, verdict != "retry"

        # ③ 有线有 IP 但认证后公网仍不通：强制重置有线服务，要求 IP 更换后再认证。
        wired = self._managed_wired_link()
        if wired is not None:
            # 没有校园网 IPv4 时无法证明「旧链路离开」，只能按缺 IP 的方式重启服务。
            latest, changed = self._bounce_wired(
                context,
                config,
                latest,
                progress,
                force_reset=wired.has_campus_ipv4,
            )
            latest, verdict = self._authenticate_and_verify(
                context, config, latest, progress, link_changed=changed
            )
            if verdict != "retry":
                return latest, True

        # ④ 有线彻底修不好：切 Wi-Fi。没有配置 SSID 时无从切换，只能如实离线。
        if not config.wifi_ssid:
            return latest, True
        if not self._pin_to_wifi(context, progress):
            return latest, True
        latest, verdict = self._recover_wifi_link(context, config, latest, progress)
        return latest, verdict != "retry"

    def _recover_on_wifi(
        self,
        context: _RunContext,
        config: AppConfig,
        latest: ConnectionResult,
        progress,
    ) -> tuple[ConnectionResult, bool]:
        """已在 Wi-Fi 兜底窗口内；有线地址换了就提前结束兜底回有线。"""
        if self._expire_wifi_fallback_if_due(progress) or self._wired_link_really_changed():
            self._release_link_pin(progress)
            return self._recover_on_wired(context, config, latest, progress)
        latest, verdict = self._recover_wifi_link(context, config, latest, progress)
        return latest, verdict != "retry"

    def _recover_wifi_link(
        self,
        context: _RunContext,
        config: AppConfig,
        latest: ConnectionResult,
        progress,
    ) -> tuple[ConnectionResult, str]:
        from .wifi import recover_wifi

        try:
            wifi = recover_wifi(
                config.wifi_ssid,
                progress_callback=progress,
                sleeper=lambda seconds: self._pause(context, seconds),
                cancel_check=context.stop_event.is_set,
            )
            link_changed = wifi.changed
        except Exception as exc:
            progress(f"Wi-Fi 恢复过程出错：{self._brief_error(exc)}")
            link_changed = False
        return self._authenticate_and_verify(
            context, config, latest, progress, link_changed=link_changed
        )

    def _bounce_wired(
        self,
        context: _RunContext,
        config: AppConfig,
        latest: ConnectionResult,
        progress,
        *,
        force_reset: bool,
    ) -> tuple[ConnectionResult, bool]:
        if force_reset:
            from .wired import reset_wired_interface

            progress("有线网络仍未通过验证，正在重置有线网络服务以重建 DHCP/网关绑定…")
            action = reset_wired_interface
        else:
            from .wired import recover_wired_link

            action = recover_wired_link
        try:
            result = action(
                progress_callback=progress,
                sleeper=lambda seconds: self._pause(context, seconds),
                cancel_check=context.stop_event.is_set,
            )
        except Exception as exc:
            progress(f"有线链路恢复出错：{self._brief_error(exc)}")
            return latest, False
        return latest, bool(result.changed)

    def _authenticate_and_verify(
        self,
        context: _RunContext,
        config: AppConfig,
        latest: ConnectionResult,
        progress,
        *,
        link_changed: bool,
    ) -> tuple[ConnectionResult, str]:
        """认证 + 严格复测；返回 ("online" | "degraded" | "rejected" | "retry")。

        链路确实重建过就直接重新认证；否则沿用「认证已接受只重验」的语义。
        """
        self._pause(context, RECOVERY_SETTLE_SECONDS)
        if context.stop_event.is_set():
            return latest, "retry"
        try:
            client = self._build_client()
            if latest.auth_succeeded and not link_changed:
                verified = client.check_connection(
                    config, include_system=self._include_system_path()
                )
                current = replace(
                    verified,
                    auth_status=AuthStatus.ACCEPTED,
                    auth_client_ip=latest.auth_client_ip,
                )
            else:
                current = client.ensure_connected(
                    config,
                    progress_callback=progress,
                    include_system=self._include_system_path(),
                )
        except Exception as exc:
            return (
                replace(latest, message=f"恢复重试仍失败：{self._brief_error(exc)}"),
                "retry",
            )
        merged = self._merge_results(latest, current)
        if merged.connected:
            return merged, "online"
        if merged.status == InternetStatus.DEGRADED:
            return merged, "degraded"
        if merged.auth_status == AuthStatus.REJECTED:
            return merged, "rejected"
        return merged, "retry"


    def _exception_result(
        self,
        config: AppConfig,
        exc: BaseException,
    ) -> ConnectionResult:
        message = f"检测或恢复异常：{self._brief_error(exc)}"
        return ConnectionResult(
            InternetStatus.UNKNOWN,
            message,
            direct_report=(
                unavailable_path("direct", exc) if config.direct_mode else None
            ),
            system_report=unavailable_path("system", exc),
        )

    @staticmethod
    def _merge_results(
        previous: ConnectionResult,
        current: ConnectionResult,
    ) -> ConnectionResult:
        auth_status = current.auth_status
        if previous.auth_succeeded or current.auth_succeeded:
            auth_status = AuthStatus.ACCEPTED
        recovered = current.connected and not previous.connected
        message = current.message
        if recovered:
            message = "互联网已恢复（新一轮严格公网验证通过）"
        return replace(
            current,
            message=message,
            auth_status=auth_status,
            auth_client_ip=current.auth_client_ip or previous.auth_client_ip,
            recovered=recovered or current.recovered,
        )

    def _handle_auth_deadlock(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
    ) -> ConnectionResult:
        fingerprint = (
            config.username,
            config.password,
            config.zone,
            config.direct_mode,
            config.wifi_ssid,
        )
        if fingerprint != self._deadlock_context:
            self._deadlock_context = fingerprint
            self._auth_deadlock = 0

        system_online = bool(
            result.system_report
            and result.system_report.status == InternetStatus.ONLINE
        )
        if (
            result.auth_succeeded
            and not result.connected
            and result.status in (InternetStatus.BLOCKED, InternetStatus.UNKNOWN)
            and not system_online
        ):
            self._auth_deadlock += 1
        else:
            self._auth_deadlock = 0

        if (
            self._auth_deadlock < AUTH_DEADLOCK_ESCALATE_AFTER
            or context.stop_event.is_set()
        ):
            return result

        # 你的规则：任何重连动作之前都先关 VPN。僵局重置同样是重连动作，
        # 所以此时 VPN 还开着（例如冷却期内没被暂停）就必须先补一次暂停。
        if not self._vpn_restore_pending and self._should_pause_vpn(config, result):
            self._pause_vpn(
                context,
                lambda message: self._emit(
                    context, MonitorEvent("reconnecting", message, "warning")
                ),
            )
            if self._vpn_restore_pending and not context.stop_event.is_set():
                # 只凭物理直连重新判断，避免 TUN 残留影响结论。
                try:
                    result = self._build_client().check_connection(
                        config, include_system=False
                    )
                except Exception:
                    pass
                if result.connected:
                    self._auth_deadlock = 0
                    return result

        wired = self._managed_wired_link()
        if wired is None and not config.wifi_ssid:
            return result

        link_label = "有线网络服务" if wired is not None else "Wi-Fi 接口"
        self._emit(
            context,
            MonitorEvent(
                "reconnecting",
                f"已连续 {AUTH_DEADLOCK_ESCALATE_AFTER} 轮认证已接受但公共互联网不放行，"
                f"正在重置{link_label}；重置后仍需重新验证…",
                "warning",
            ),
        )

        def emit_progress(message: str) -> None:
            self._emit(context, MonitorEvent("reconnecting", message, "warning"))

        try:
            if wired is not None:
                from .wired import reset_wired_interface

                reset = reset_wired_interface(
                    progress_callback=emit_progress,
                    sleeper=lambda seconds: self._pause(context, seconds),
                    cancel_check=context.stop_event.is_set,
                )
            else:
                from .wifi import reset_wifi_interface

                reset = reset_wifi_interface(
                    ssid=config.wifi_ssid,
                    progress_callback=emit_progress,
                    sleeper=lambda seconds: self._pause(context, seconds),
                    cancel_check=context.stop_event.is_set,
                )
        except Exception as exc:
            self._auth_deadlock = 0
            return replace(result, message=f"接口重置失败：{self._brief_error(exc)}")
        self._auth_deadlock = 0
        if not reset.changed or context.stop_event.is_set():
            return replace(
                result,
                message=result.message + f"；接口重置未完成：{reset.message}",
            )

        # 接口重置不是结果。立即创建新客户端并重新执行完整认证/验证。
        try:
            client = self._build_client()
            verified = client.ensure_connected(
                config,
                progress_callback=lambda message: self._emit(
                    context,
                    MonitorEvent("reconnecting", message, "warning"),
                ),
                include_system=self._include_system_path(),
            )
        except Exception as exc:
            return self._merge_results(
                result,
                replace(
                    result,
                    message=f"接口重置后的互联网验证失败：{self._brief_error(exc)}",
                ),
            )
        return self._merge_results(result, verified)

    @staticmethod
    def _result_event(result: ConnectionResult) -> MonitorEvent:
        if result.connected:
            state, level = "online", "success"
        elif result.status == InternetStatus.DEGRADED:
            state, level = "degraded", "warning"
        else:
            state, level = "offline", "warning"
        details = result.diagnostics
        if result.auth_client_ip:
            details += (f"校园认证客户端 IP：{result.auth_client_ip}",)
        return MonitorEvent(
            state,
            result.message,
            level,
            result.latency_ms,
            details=details,
            recovered=result.recovered,
        )

    @staticmethod
    def _pause(context: _RunContext, seconds: float) -> None:
        """可被停止或“立即检测”打断，但不并发启动第二轮。"""
        if seconds > 0:
            context.wake_event.wait(seconds)

    @staticmethod
    def _brief_error(exc: BaseException) -> str:
        text = str(exc)
        return text if len(text) <= 300 else text[:300] + "…"

    def _emit(
        self,
        context: _RunContext,
        event: MonitorEvent,
        *,
        force: bool = False,
    ) -> None:
        if context.stop_event.is_set() and not force:
            return
        self.event_callback(replace(event, generation=context.generation))
