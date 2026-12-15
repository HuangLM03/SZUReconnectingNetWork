"""监控线程只负责调度、取消和发布结论；选路、认证及 VPN 收尾只在选择器中执行。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

from .connectivity import InternetStatus
from .links import Links, discover_links
from .models import AppConfig
from .recovery import LinkSelector, Selection
from .system_network import SystemRoutes


POLL_SECONDS = 2.0
OFFLINE_CHECK_SECONDS = 15
WIFI_CHECK_SECONDS = 30
WIRED_CHECK_SECONDS = 90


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
    link: str = ""


@dataclass(slots=True)
class _RunContext:
    generation: int
    stop_event: threading.Event = field(default_factory=threading.Event)
    wake_event: threading.Event = field(default_factory=threading.Event)


class MonitorController:
    def __init__(
        self,
        event_callback: Callable[[MonitorEvent], None],
        config_provider: Callable[[], AppConfig],
        *,
        restore_state_path: Path | None = None,
        order_state_path: Path | None = None,
        environment_provider: Callable[[], Links] = discover_links,
        selector: LinkSelector | None = None,
    ):
        self.event_callback = event_callback
        self.config_provider = config_provider
        self.environment_provider = environment_provider
        self.selector = selector or LinkSelector(
            snapshot=environment_provider,
            routes=SystemRoutes(order_state_path),
            restore_path=restore_state_path,
        )
        self._thread: threading.Thread | None = None
        self._context: _RunContext | None = None
        self._lock = threading.Lock()
        # 旧线程可能尚未结束阻塞请求；切换代次也不能并行操作网卡或 VPN。
        self._cycle_lock = threading.Lock()
        self._generation = 0

    @property
    def running(self) -> bool:
        return bool(self._context and not self._context.stop_event.is_set()
                    and self._thread and self._thread.is_alive())

    def start(self) -> bool:
        with self._lock:
            if self.running:
                self.check_now()
                return True
            self._generation += 1
            self._context = _RunContext(self._generation)
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(self._context,),
                name=f"szu-network-monitor-{self._generation}",
                daemon=True,
            )
            self._thread.start()
        return True

    def check_now(self) -> None:
        context = self._context
        if context and not context.stop_event.is_set():
            context.wake_event.set()

    def restart(self) -> None:
        self.stop()
        self.start()

    def stop(self) -> None:
        with self._lock:
            context, thread = self._context, self._thread
            if context:
                context.stop_event.set()
                context.wake_event.set()
        if thread and thread is not threading.current_thread():
            thread.join(timeout=2)
        if not thread:
            self.event_callback(MonitorEvent("stopped", "监控已停止"))

    def _emit(self, context: _RunContext, event: MonitorEvent) -> None:
        if event.state != "stopped" and context.stop_event.is_set():
            return
        if self._context and context is not self._context:
            return
        self.event_callback(replace(event, generation=context.generation))

    def _run_loop(self, context: _RunContext) -> None:
        stop = context.stop_event
        try:
            self._emit(context, MonitorEvent("started", "监控线程已启动"))
            while not stop.is_set():
                context.wake_event.clear()
                with self._cycle_lock:
                    if stop.is_set():
                        break
                    self._emit(context, MonitorEvent("checking", "正在按有线、Wi-Fi 顺序检查出口…"))
                    config = self.config_provider()
                    try:
                        chosen = self.selector.run(
                            config,
                            progress=lambda message: self._emit(context, MonitorEvent(
                                "checking" if message.startswith("检测") else "reconnecting",
                                message,
                            )),
                            sleeper=stop.wait,
                            cancelled=stop.is_set,
                        )
                    except Exception as exc:
                        # 一轮查询异常不能终止监控；异常文本可能含请求参数，勿写入日志。
                        self._emit(context, MonitorEvent(
                            "offline", f"本轮检查未完成（{type(exc).__name__}），稍后重试", "error",
                        ))
                        seconds, baseline = OFFLINE_CHECK_SECONDS, None
                    else:
                        if stop.is_set():
                            break
                        self._emit(context, self._result_event(chosen))
                        seconds = self._next_wait_seconds(config, chosen)
                        # 从选路开始时的快照比较，不能错过恢复过程中插入的网线。
                        baseline = self.selector.last_links if config.direct_mode else None
                if stop.is_set():
                    break
                self._emit(context, MonitorEvent(
                    "waiting", f"{seconds} 秒内复查；链路或地址变化时立即重选",
                ))
                self._wait_between_cycles(context, seconds, baseline)
        except Exception as exc:
            self._emit(context, MonitorEvent(
                "offline", f"监控线程异常退出：{type(exc).__name__}", "error",
            ))
        finally:
            stop.set()
            self._emit(context, MonitorEvent("stopped", "监控已停止"))

    @staticmethod
    def _next_wait_seconds(config: AppConfig, selection: Selection) -> int:
        # 认证退避只限制提交密码，不限制发现更高优先级的已可用出口。
        if not selection.result.connected:
            return OFFLINE_CHECK_SECONDS
        limit = WIFI_CHECK_SECONDS if selection.label == "Wi-Fi" else WIRED_CHECK_SECONDS
        return min(config.interval_minutes * 60, limit)

    def _wait_between_cycles(self, context: _RunContext, seconds: float, baseline: Links | None = None) -> None:
        deadline = time.monotonic() + seconds
        while not context.stop_event.is_set():
            try:
                current = self.environment_provider()
            except OSError:
                current = None  # 读取失败不等于拔线。
            if current is not None:
                if baseline is not None and current != baseline:
                    self._emit(context, MonitorEvent(
                        "checking", "检测到物理链路或 IP 变化，立即重新检测…",
                    ))
                    return
                baseline = current
            remaining = deadline - time.monotonic()
            if remaining <= 0 or context.wake_event.wait(min(POLL_SECONDS, remaining)):
                return

    @staticmethod
    def _result_event(selection: Selection) -> MonitorEvent:
        result = selection.result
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
            state, result.message, level, result.latency_ms,
            details=details, recovered=result.recovered,
            link=f"{selection.label} {selection.interface}" if selection.label else "",
        )
