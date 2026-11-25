from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field, replace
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
# 仅在用户启用后处理「直连在线 + Shadowrocket 系统传输全部失败」。
# 连续 3 轮才重建；前两轮间隔 20 秒，避免故障后继续等待 5 分钟。
SHADOWROCKET_TRANSPORT_ESCALATE_AFTER = 3
SHADOWROCKET_TRANSPORT_RETRY_SECONDS = 20
SHADOWROCKET_RECOVERY_SETTLE_SECONDS = 5
SHADOWROCKET_RECOVERY_COOLDOWN_SECONDS = 30 * 60
# 认证通过物理直连被门户接受后，多长时间内仍视为“校园链路可用”的证据。
# 僵局期间后续轮次可能因直连 DNS 抖动无法重新认证，证据不能凭空消失。
SHADOWROCKET_AUTH_EVIDENCE_SECONDS = 30 * 60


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
    ):
        self.event_callback = event_callback
        self.config_provider = config_provider
        self.client_factory = client_factory
        self.environment_provider = environment_provider
        self._thread: threading.Thread | None = None
        self._context: _RunContext | None = None
        self._lock = threading.Lock()
        self._desired_running = False
        self._generation = 0
        self._auth_deadlock = 0
        self._deadlock_context: tuple[object, ...] | None = None
        self._shadowrocket_transport_failures = 0
        self._shadowrocket_context: tuple[object, ...] | None = None
        self._last_shadowrocket_restart: float | None = None
        self._last_auth_accepted_at: float | None = None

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
            self._shadowrocket_transport_failures = 0
            self._shadowrocket_context = None
            self._last_shadowrocket_restart = None
            self._last_auth_accepted_at = None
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
                if result.auth_succeeded:
                    # 门户刚经物理链路接受过认证：校园链路可用的直接证据。
                    self._last_auth_accepted_at = time.monotonic()
                if context.stop_event.is_set():
                    break

                result = self._handle_auth_deadlock(context, config, result)
                result = self._handle_shadowrocket_transport_deadlock(context, config, result)
                if context.stop_event.is_set():
                    break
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

    def _next_wait_seconds(self, config: AppConfig, result: ConnectionResult) -> float:
        cooling_down = bool(
            self._last_shadowrocket_restart is not None
            and time.monotonic() - self._last_shadowrocket_restart
            < SHADOWROCKET_RECOVERY_COOLDOWN_SECONDS
        )
        if (
            self._shadowrocket_transport_failures
            and not cooling_down
            and self._shadowrocket_transport_wedged(config, result)
        ):
            return SHADOWROCKET_TRANSPORT_RETRY_SECONDS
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
        try:
            client = self.client_factory()
            initial = client.ensure_connected(config, progress_callback=progress)
        except Exception as exc:
            # 网络/解析异常是本轮失败，不是监控线程退出的理由。
            initial = self._exception_result(config, exc)
        if (
            initial.connected
            or initial.status == InternetStatus.DEGRADED
            or initial.auth_status == AuthStatus.REJECTED
        ):
            return initial
        return self._recover_and_retry(context, config, initial, progress)

    def _recover_and_retry(
        self,
        context: _RunContext,
        config: AppConfig,
        initial: ConnectionResult,
        progress,
    ) -> ConnectionResult:
        from .wifi import recover_wifi

        latest = initial
        for attempt in range(1, RECOVERY_ATTEMPTS + 1):
            if context.stop_event.is_set():
                return latest
            link_changed = False
            if config.wifi_ssid:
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

            self._pause(context, RECOVERY_SETTLE_SECONDS)
            if context.stop_event.is_set():
                return latest
            client = None
            try:
                client = self.client_factory()
                if latest.auth_succeeded and not link_changed:
                    # 链路未重建时重复登录没有意义，只重新验证公共互联网。
                    verified = client.check_connection(config)
                    current = replace(
                        verified,
                        auth_status=AuthStatus.ACCEPTED,
                        auth_client_ip=latest.auth_client_ip,
                    )
                else:
                    current = client.ensure_connected(
                        config,
                        progress_callback=progress,
                    )
            except Exception as exc:
                current = replace(
                    latest,
                    message=f"恢复重试仍失败：{self._brief_error(exc)}",
                )
            latest = self._merge_results(latest, current)
            if (
                latest.connected
                or latest.status == InternetStatus.DEGRADED
                or latest.auth_status == AuthStatus.REJECTED
            ):
                return latest
            if attempt < RECOVERY_ATTEMPTS:
                progress(f"公共互联网尚未恢复，{RECOVERY_RETRY_DELAY:g} 秒后再重试…")
                self._pause(context, RECOVERY_RETRY_DELAY)
        return latest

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
            or not config.wifi_ssid
            or context.stop_event.is_set()
        ):
            return result

        self._emit(
            context,
            MonitorEvent(
                "reconnecting",
                f"已连续 {AUTH_DEADLOCK_ESCALATE_AFTER} 轮认证已接受但公共互联网不放行，"
                "正在重置 Wi-Fi 接口；重置后仍需重新验证…",
                "warning",
            ),
        )
        from .wifi import reset_wifi_interface

        try:
            reset = reset_wifi_interface(
                ssid=config.wifi_ssid,
                progress_callback=lambda message: self._emit(
                    context,
                    MonitorEvent("reconnecting", message, "warning"),
                ),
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
            client = self.client_factory()
            verified = client.ensure_connected(
                config,
                progress_callback=lambda message: self._emit(
                    context,
                    MonitorEvent("reconnecting", message, "warning"),
                ),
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

    def _physical_link_present(self) -> bool:
        """物理网卡仍有 IPv4。链路本身已消失时属于 Wi-Fi 问题，不是 VPN 僵局。"""
        try:
            return bool(self.environment_provider())
        except Exception:
            # 探测失败不能误判成“链路不存在”；此时仍按既有证据处理。
            return True

    def _campus_link_evidence(self, result: ConnectionResult) -> bool:
        """直连在线，或门户刚刚经物理链路接受过认证。

        僵局期间直连 DNS 可能一起抖动，后续轮次无法重新认证；
        此时“刚才认证被接受”仍是校园链路可用的有效证据。
        """
        direct = result.direct_report
        if direct and direct.status == InternetStatus.ONLINE:
            return True
        if not self._physical_link_present():
            return False
        if result.auth_succeeded:
            return True
        return bool(
            self._last_auth_accepted_at is not None
            and time.monotonic() - self._last_auth_accepted_at
            < SHADOWROCKET_AUTH_EVIDENCE_SECONDS
        )

    def _shadowrocket_transport_wedged(
        self,
        config: AppConfig,
        result: ConnectionResult,
    ) -> bool:
        """校园链路可用而系统路径全部传输失败，才指向 VPN 本身。

        HTTP 内容异常（门户拦截页）不属于传输失败，不会触发。
        """
        system = result.system_report
        return bool(
            config.shadowrocket_recovery
            and config.direct_mode
            and not result.connected
            and self._campus_link_evidence(result)
            and system
            and system.only_transport_errors
        )

    def _handle_shadowrocket_transport_deadlock(
        self,
        context: _RunContext,
        config: AppConfig,
        result: ConnectionResult,
    ) -> ConnectionResult:
        """直连正常而系统传输持续失败时重建 VPN，HTTP 内容异常不触发。"""
        direct = result.direct_report
        wedged = self._shadowrocket_transport_wedged(config, result)
        fingerprint = (
            config.shadowrocket_recovery,
            config.direct_mode,
            direct.interface if direct else "",
            direct.source_ip if direct else "",
        )
        if fingerprint != self._shadowrocket_context:
            self._shadowrocket_context = fingerprint
            self._shadowrocket_transport_failures = 0
        if not wedged or context.stop_event.is_set():
            self._shadowrocket_transport_failures = 0
            return result

        self._shadowrocket_transport_failures += 1
        if self._shadowrocket_transport_failures < SHADOWROCKET_TRANSPORT_ESCALATE_AFTER:
            return result

        now = time.monotonic()
        if self._last_shadowrocket_restart is not None:
            elapsed = now - self._last_shadowrocket_restart
            if elapsed < SHADOWROCKET_RECOVERY_COOLDOWN_SECONDS:
                remaining = round(
                    (SHADOWROCKET_RECOVERY_COOLDOWN_SECONDS - elapsed) / 60
                )
                return replace(
                    result,
                    message=result.message
                    + f"；Shadowrocket 重建冷却中，约 {remaining} 分钟后才允许再次尝试",
                )
        self._last_shadowrocket_restart = now
        self._shadowrocket_transport_failures = 0

        self._emit(
            context,
            MonitorEvent(
                "reconnecting",
                "物理直连正常，但系统网络传输已连续失败；正在停止并重新启动 "
                "Shadowrocket 网络扩展，VPN 流量会短暂中断…",
                "warning",
            ),
        )
        from .vpn import restart_shadowrocket

        restarted = restart_shadowrocket(
            sleeper=lambda seconds: self._pause(context, seconds)
        )
        if not restarted.restarted:
            return replace(
                result,
                message=result.message + f"；{restarted.message}，30 分钟内不再自动重建",
            )
        if context.stop_event.is_set():
            return result

        self._emit(
            context,
            MonitorEvent(
                "reconnecting",
                "Shadowrocket 网络扩展已重建，等待路由、DNS 和代理就绪后重新验证…",
                "warning",
            ),
        )
        self._pause(context, SHADOWROCKET_RECOVERY_SETTLE_SECONDS)
        if context.stop_event.is_set():
            return result
        try:
            # 物理校园链路未变化，只重新检测；不重复认证或重置 Wi-Fi。
            verified = self.client_factory().check_connection(config)
        except Exception as exc:
            return replace(
                result,
                message=f"Shadowrocket 已重建，但公网复查异常：{self._brief_error(exc)}",
            )
        final = self._merge_results(result, verified)
        if not final.connected:
            final = replace(
                final,
                message=final.message + "；Shadowrocket 已重建，但系统路径仍未恢复",
            )
        return final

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
