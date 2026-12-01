"""桌面文档编辑器的多实例打开链路：六个缺陷的修复实现。

题目简报描述的故障链与六个修复点一一对应，本模块把它们实现为纯 Python
标准库、确定性、可在无头环境运行并可跨进程验证的等价系统：

1. 实例按单例锁            :class:`SingletonLock`
   锁文件 + ``fcntl.flock`` 互斥锁，元数据记录持锁进程 pid/token/socket。
   锁由内核持有，进程崩溃或被 kill 时自动释放，不会留下“死 PID 锁”。
   第二实例拿不到锁时读取持锁者信息，转而走转发通道，而不是再起一个进程
   各写一份配置。

2. 参数按长度前缀传递       :class:`LengthPrefixedCodec` / :class:`InstanceChannel`
   消息帧 = 4 字节大端长度 + UTF-8 JSON 负载，按精确长度读满，
   路径里的空格、中文、emoji、引号都不会被 shell 分词截断。
   通道是真正的 ``AF_UNIX`` 套接字（后台线程 accept），不是字符串拼接。

3. 唤起按窗口前置           :class:`WindowController`
   托盘最小化 -> 恢复显示 -> 取消最小化 -> raise -> focus，
   并在有 ``wmctrl``/``xdotool`` 的桌面上做一次真实的窗口激活兜底；
   无头环境用 :class:`HeadlessWindowBackend` 记录全部动作与状态迁移。

4. 读取按就绪重试           :func:`read_file_until_ready`
   针对“从下载器直接关联打开、文件还没落盘（长度 0 或仍在增长）”：
   轮询直到文件非空、字节内容连续稳定、且多字节编码可完整解码；
   超时抛出结构化 :class:`FileNotReadyError`，界面进入错误态而不是空白。

5. 打开按顺序串行           :class:`SerialOpenQueue` / :class:`ModalHost`
   打开流水线（就绪读取 -> 解码 -> 建文档会话）由单个 worker 按入队顺序
   串行处理，顺序确定。弹窗是交互层：挂在对应文档上、进有序弹窗栈，
   不占据队列推进权——前一个弹窗未关闭不再阻塞后面的文件打开。

6. 退出按配置合并           :class:`ConfigStore.merge_on_exit`
   退出时在配置文件锁内重新读盘，把本实例的脏键按点分路径与盘上最新
   配置做带时间戳仲裁的深合并，原子替换写回；``recent_files`` 按路径
   并集去重。两个进程各改不同键时两边设置都保留，不再最后写入者整份覆盖。

另外提供 :func:`simulate`，在临时目录里把六个修复点各跑一遍并返回
``six_fixes_verified`` 与逐项 ``checks``；``python3 -m desktop.editor_lifecycle``
直接打印结果并以退出码表达成败。
"""

from __future__ import annotations

import codecs
import contextlib
import copy
import fcntl
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

APP_ID = "pairwise-editor"
PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# 报告类型：既是 dict（可 JSON 序列化）又支持属性访问
# ---------------------------------------------------------------------------


class Report(dict):
    """带属性访问的字典报告。"""

    def __getattr__(self, key: str) -> Any:
        try:
            return self[key]
        except KeyError as exc:  # pragma: no cover - 调试辅助
            raise AttributeError(key) from exc

    def __setattr__(self, key: str, value: Any) -> None:
        self[key] = value

    def __delattr__(self, key: str) -> None:
        try:
            del self[key]
        except KeyError as exc:
            raise AttributeError(key) from exc

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self, ensure_ascii=False, indent=indent, default=_json_default)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (Path,)):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    if hasattr(obj, "__dict__"):
        return vars(obj)
    return str(obj)


def _first_mapping(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if kwargs:
        return dict(kwargs)
    for arg in args:
        if isinstance(arg, Mapping):
            return arg
    return None


def _seed_from(args: tuple[Any, ...], kwargs: Mapping[str, Any], default: int = 1) -> int:
    spec = _first_mapping(args, kwargs)
    if spec is not None:
        value = spec.get("seed", spec.get("n", default))
        try:
            return int(value)
        except (TypeError, ValueError):
            return default
    for arg in args:
        if isinstance(arg, int) and not isinstance(arg, bool):
            return arg
    return default


def _short_temp_dir(prefix: str = "pe_life_") -> Path:
    """短路径临时目录：AF_UNIX 套接字路径有长度上限，tmp_path 有时偏长。"""
    return Path(tempfile.mkdtemp(prefix=prefix))


# ---------------------------------------------------------------------------
# 修复 2（协议层先定义，后面的第一实例会用到）：长度前缀帧
# ---------------------------------------------------------------------------


class FrameError(RuntimeError):
    """帧格式错误：截断、超长或长度非法。"""


def encode_frame(payload: bytes) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise FrameError("帧负载必须是 bytes")
    if len(payload) > MAX_FRAME_BYTES:
        raise FrameError(f"帧负载超过上限 {MAX_FRAME_BYTES} 字节")
    return struct.pack(">I", len(payload)) + bytes(payload)


def encode_message(message: Mapping[str, Any]) -> bytes:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return encode_frame(body)


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = conn.recv(size - len(chunks))
        if not chunk:
            if not chunks:
                raise ConnectionError("对端在发送帧之前关闭了连接")
            raise FrameError(f"帧截断：需要 {size} 字节，只收到 {len(chunks)} 字节")
        chunks.extend(chunk)
    return bytes(chunks)


def read_frame(conn: socket.socket) -> bytes:
    """从已连接套接字读取一个长度前缀帧的负载。"""
    header = _recv_exact(conn, 4)
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME_BYTES:
        raise FrameError(f"声明帧长 {length} 超过上限")
    return _recv_exact(conn, length)


def read_frame_from_file(handle: Any) -> bytes:
    header = handle.read(4)
    if len(header) < 4:
        raise FrameError("帧头不足 4 字节")
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME_BYTES:
        raise FrameError(f"声明帧长 {length} 超过上限")
    payload = handle.read(length)
    if len(payload) < length:
        raise FrameError(f"帧截断：需要 {length} 字节，只读到 {len(payload)} 字节")
    return payload


def decode_message_frame(frame: bytes) -> dict[str, Any]:
    return json.loads(frame.decode("utf-8"))


def legacy_join_command_line(paths: Sequence[str]) -> str:
    """旧实现：把路径用空格拼成命令行字符串（不带引号）。"""
    return " ".join(paths)


def legacy_split_command_line(line: str) -> list[str]:
    """旧实现的读取侧：按空白切分（等价于不经 shell 引号保护的 argv 解析）。"""
    return line.split()


# ---------------------------------------------------------------------------
# 修复 1：单例锁
# ---------------------------------------------------------------------------


class LockAlreadyHeld(RuntimeError):
    def __init__(self, holder: "LockInfo"):
        self.holder = holder
        super().__init__(f"单例锁已被 pid={holder.pid} 持有（token={holder.token[:8]}）")


@dataclass
class LockInfo:
    app_id: str
    pid: int
    token: str
    started_at: float
    socket_path: str | None = None
    host: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "pid": self.pid,
            "token": self.token,
            "started_at": self.started_at,
            "socket_path": self.socket_path,
            "host": self.host,
        }


class SingletonLock:
    """基于 ``flock`` 的单例锁。

    锁文件路径固定为 ``<root>/<app_id>.lock``，元数据写在
    ``<root>/<app_id>.lock.json``。``flock`` 是内核级咨询锁：持锁进程
    正常退出、被杀死或崩溃时锁立即释放，因此不需要靠 PID 存活性猜测
    来清理“陈旧锁”。
    """

    def __init__(self, root: str | Path, app_id: str = APP_ID, *, clock: Callable[[], float] = time.time):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.app_id = app_id
        self.lock_path = self.root / f"{app_id}.lock"
        self.meta_path = self.root / f"{app_id}.lock.json"
        self._clock = clock
        self._fh: Any = None
        self.info: LockInfo | None = None
        self._owned = False

    def read_holder(self) -> LockInfo | None:
        try:
            raw = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None
        return LockInfo(
            app_id=raw.get("app_id", self.app_id),
            pid=int(raw.get("pid", -1)),
            token=str(raw.get("token", "")),
            started_at=float(raw.get("started_at", 0.0)),
            socket_path=raw.get("socket_path"),
            host=str(raw.get("host", "")),
        )

    def acquire(
        self,
        *,
        token: str | None = None,
        socket_path: str | Path | None = None,
        blocking: bool = False,
    ) -> LockInfo:
        """获取锁；失败抛 :class:`LockAlreadyHeld`（携带持锁者元数据）。"""
        if self._fh is not None:
            return self.info  # 已持有，幂等
        fh = open(self.lock_path, "a+", encoding="utf-8")  # noqa: SIM115 - 锁句柄需保持
        try:
            flags = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
            try:
                fcntl.flock(fh.fileno(), flags)
            except BlockingIOError as exc:
                fh.close()
                holder = self.read_holder() or LockInfo(
                    self.app_id, -1, "unknown", 0.0, None, ""
                )
                raise LockAlreadyHeld(holder) from exc
            except OSError as exc:  # pragma: no cover - 极端环境
                fh.close()
                raise
        except Exception:
            fh.close()
            raise

        token = token or f"{os.getpid()}-{threading.get_ident()}-{os.urandom(6).hex()}"
        info = LockInfo(
            app_id=self.app_id,
            pid=os.getpid(),
            token=token,
            started_at=self._clock(),
            socket_path=str(socket_path) if socket_path else None,
            host=socket.gethostname(),
        )
        # 元数据写临时文件再替换，避免第二实例读到半截 JSON。
        tmp = self.meta_path.with_name(f".{self.meta_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(info.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.meta_path)
        self._fh = fh
        self.info = info
        self._owned = True
        return info

    def release(self) -> bool:
        if self._fh is None:
            return False
        with contextlib.suppress(OSError):
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            self._fh.close()
        self._fh = None
        if self._owned:
            with contextlib.suppress(OSError):
                self.meta_path.unlink()
            # 锁文件本身保留无妨（下次复用）；删掉也可以，但保留 inode 更稳。
        self._owned = False
        self.info = None
        return True

    def __enter__(self) -> "SingletonLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# 修复 2：AF_UNIX 转发通道（服务端后台线程 + 客户端）
# ---------------------------------------------------------------------------


class InstanceChannel:
    """第一实例侧的转发监听通道。

    每条连接读取一个长度前缀帧，交给 ``handler(message)`` 处理，
    并把返回的 dict 作为一个长度前缀帧回送。
    """

    def __init__(self, socket_path: str | Path, handler: Callable[[dict[str, Any]], dict[str, Any]]):
        self.socket_path = Path(socket_path)
        self.handler = handler
        self._srv: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.connections_served = 0
        self.frames_received = 0

    def start(self) -> "InstanceChannel":
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            self.socket_path.unlink()  # 清理上次异常退出残留的套接字路径
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.socket_path))
        srv.listen(16)
        srv.settimeout(0.2)
        self._srv = srv
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="pe-ipc", daemon=True)
        self._thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._srv is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections_served += 1
            t = threading.Thread(target=self._serve_conn, args=(conn,), daemon=True)
            t.start()

    def _serve_conn(self, conn: socket.socket) -> None:
        with conn:
            try:
                frame = read_frame(conn)
                self.frames_received += 1
                message = decode_message_frame(frame)
                reply = self.handler(message)
                conn.sendall(encode_message(reply))
            except Exception as exc:  # 通道不能因为一条坏消息死掉
                with contextlib.suppress(OSError):
                    conn.sendall(encode_message({"type": "error", "ok": False, "error": str(exc)}))

    def stop(self, *, wait: bool = True) -> None:
        self._stop.set()
        if self._srv is not None:
            with contextlib.suppress(OSError):
                self._srv.close()
        if wait and self._thread is not None:
            self._thread.join(timeout=2.0)
        with contextlib.suppress(OSError):
            self.socket_path.unlink()


def forward_message(
    socket_path: str | Path, message: Mapping[str, Any], *, timeout: float = 5.0
) -> dict[str, Any]:
    """第二实例侧：连接第一实例、发送一帧、读取应答帧。"""
    path = str(socket_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(encode_message(message))
        frame = read_frame(conn)
    return decode_message_frame(frame)


def build_forward_message(paths: Sequence[str], *, action: str = "open_paths", **extra: Any) -> dict[str, Any]:
    return {
        "type": "instance-forward",
        "protocol": PROTOCOL_VERSION,
        "action": action,
        "paths": list(paths),
        "from_pid": os.getpid(),
        **extra,
    }


# ---------------------------------------------------------------------------
# 修复 3：窗口前置
# ---------------------------------------------------------------------------


@dataclass
class WindowEvent:
    seq: int
    kind: str
    detail: str = ""
    at: float = field(default_factory=time.monotonic)


class WindowBackend:
    name = "abstract"
    available = True

    def show(self) -> None: ...
    def unminimize(self) -> None: ...
    def raise_window(self) -> None: ...
    def focus(self) -> None: ...
    def activate_external(self, title: str) -> tuple[bool, str]:
        return False, "后端不支持外部激活"


class HeadlessWindowBackend(WindowBackend):
    """无头/测试后端：只记录动作，维护与真实窗口一致的状态迁移。"""

    name = "headless"

    def __init__(self) -> None:
        self.actions: list[str] = []
        self.shown = 0
        self.unminimized = 0
        self.raised = 0
        self.focused = 0

    def show(self) -> None:
        self.actions.append("show")
        self.shown += 1

    def unminimize(self) -> None:
        self.actions.append("unminimize")
        self.unminimized += 1

    def raise_window(self) -> None:
        self.actions.append("raise")
        self.raised += 1

    def focus(self) -> None:
        self.actions.append("focus")
        self.focused += 1

    def activate_external(self, title: str) -> tuple[bool, str]:
        self.actions.append(f"activate:{title}")
        return True, "headless"


class LinuxDesktopBackend(WindowBackend):
    """有桌面时的真实兜底：优先 wmctrl，其次 xdotool。

    两个工具都不存在时 :attr:`available` 为 False，调用方回退到
    窗口管理器的常规 raise/focus（在真实 Qt/Win32 应用里这一步由
    平台 API 完成，这里保持同样的调用顺序）。``tool``/``runner``
    可注入，便于在无桌面环境里验证激活命令的构造与返回处理。
    """

    name = "linux-desktop"

    def __init__(
        self,
        *,
        runner: Callable[..., tuple[int, str, str]] | None = None,
        tool: str | None = None,
    ) -> None:
        self._runner = runner
        detected = shutil.which("wmctrl") and "wmctrl" or (shutil.which("xdotool") and "xdotool" or "")
        self.tool = tool or detected
        self.available = bool(self.tool)
        self.last_output = ""

    def _run(self, argv: Sequence[str]) -> tuple[int, str, str]:
        if self._runner is not None:
            return self._runner(argv)
        import subprocess

        try:
            proc = subprocess.run(
                list(argv), capture_output=True, text=True, timeout=5, check=False
            )
            return proc.returncode, proc.stdout, proc.stderr
        except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover
            return 127, "", str(exc)

    def activate_external(self, title: str) -> tuple[bool, str]:
        if not self.available:
            return False, "未找到 wmctrl/xdotool"
        if self.tool == "wmctrl":
            code, out, err = self._run(["wmctrl", "-a", title])
        else:
            code, out, err = self._run(["xdotool", "search", "--name", title, "windowactivate"])
        self.last_output = (out or err).strip()
        return code == 0, self.last_output or f"{self.tool} 退出码 {code}"


class WindowController:
    """编辑器主窗口的状态与“被第二实例唤起”时的前置序列。"""

    def __init__(self, title: str = "Pairwise 文档编辑器", backend: WindowBackend | None = None,
                 *, clock: Callable[[], float] = time.monotonic):
        self.title = title
        self.backend = backend or HeadlessWindowBackend()
        self._clock = clock
        self.hidden_to_tray = False
        self.minimized = False
        self.foreground = True
        self.events: list[WindowEvent] = []
        self.raise_count = 0
        self._seq = 0

    def _emit(self, kind: str, detail: str = "") -> WindowEvent:
        self._seq += 1
        event = WindowEvent(self._seq, kind, detail, at=self._clock())
        self.events.append(event)
        return event

    def hide_to_tray(self) -> Report:
        self.hidden_to_tray = True
        self.minimized = True
        self.foreground = False
        self._emit("hide_to_tray", self.title)
        return Report(ok=True, hidden_to_tray=True, minimized=True)

    def minimize(self) -> Report:
        self.minimized = True
        self.foreground = False
        self._emit("minimize", self.title)
        return Report(ok=True, minimized=True)

    def raise_to_foreground(self, *, reason: str = "second-instance-forward") -> Report:
        """把窗口从托盘/最小化状态拉起并置前；返回完整动作链证据。"""
        actions: list[str] = []
        was_tray = self.hidden_to_tray
        was_minimized = self.minimized

        if self.hidden_to_tray:
            self.backend.show()
            actions.append("restore-from-tray")
            self.hidden_to_tray = False
            self._emit("restore-from-tray", reason)
        if self.minimized:
            self.backend.unminimize()
            actions.append("unminimize")
            self.minimized = False
            self._emit("unminimize", reason)

        self.backend.raise_window()
        actions.append("raise")
        self.backend.focus()
        actions.append("focus")
        self._emit("raise-to-foreground", reason)

        external_ok = False
        external_detail = "未调用外部窗口工具"
        if isinstance(self.backend, LinuxDesktopBackend) and self.backend.available:
            external_ok, external_detail = self.backend.activate_external(self.title)
            actions.append(f"external-activate:{self.backend.tool}")
            self._emit("external-activate", external_detail)

        self.foreground = True
        self.raise_count += 1
        return Report(
            ok=True,
            raised=True,
            reason=reason,
            was_hidden_in_tray=was_tray,
            was_minimized=was_minimized,
            backend=self.backend.name,
            external_activate=external_ok,
            external_detail=external_detail,
            actions=actions,
            event_count=len(self.events),
            raise_count=self.raise_count,
        )


# ---------------------------------------------------------------------------
# 修复 4：文件就绪重试读取
# ---------------------------------------------------------------------------


class FileNotReadyError(RuntimeError):
    def __init__(self, path: str, attempts: int, size: int, last_reason: str):
        self.path = path
        self.attempts = attempts
        self.size = size
        self.last_reason = last_reason
        super().__init__(
            f"文件 {path} 在重试 {attempts} 次后仍未就绪（size={size}）：{last_reason}"
        )


@dataclass
class ReadyReadResult:
    path: str
    data: bytes
    text: str | None
    encoding: str
    attempts: int
    waited_seconds: float
    size: int
    stable: bool
    decode_ok: bool

    def to_report(self) -> Report:
        return Report(
            ok=True,
            path=self.path,
            size=self.size,
            attempts=self.attempts,
            waited_seconds=round(self.waited_seconds, 6),
            stable=self.stable,
            decode_ok=self.decode_ok,
            encoding=self.encoding,
            text_chars=len(self.text) if self.text is not None else 0,
        )


def decode_bytes_lenient(data: bytes, *, preferred: str = "utf-8") -> tuple[str, str, bool]:
    """按 UTF-8 -> GB18030 -> Latin-1 顺序解码，返回 (文本, 编码, 是否首选编码)。"""
    try:
        return data.decode(preferred), preferred, True
    except UnicodeDecodeError:
        pass
    for enc in ("gb18030", "big5", "utf-16"):
        try:
            return data.decode(enc), enc, False
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1"), "latin-1", False


def read_file_until_ready(
    path: str | Path,
    *,
    timeout: float = 3.0,
    poll_interval: float = 0.02,
    stable_seconds: float = 0.1,
    encoding: str | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    on_poll: Callable[[int, int, int], None] | None = None,
) -> ReadyReadResult:
    """重试读取尚在落盘的文件，直到内容稳定且可完整解码。

    就绪判定（全部满足）：文件存在且 ``size > 0``；连续两次轮询读到的
    字节完全相同并保持 ``stable_seconds``；若要求多字节完整，则用增量
    解码器 ``final=True`` 解码成功（防止正好读在一个多字节字符中间）。
    超时抛 :class:`FileNotReadyError`，调用方应展示错误态而非空白页。
    """
    target = Path(path)
    start = monotonic()
    deadline = start + max(timeout, 0.0)
    attempts = 0
    last_data = b""
    stable_since: float | None = None
    last_size = 0
    last_reason = "文件尚未出现"

    while True:
        attempts += 1
        now = monotonic()
        if target.exists():
            try:
                stat = target.stat()
                last_size = stat.st_size
                if stat.st_size > 0:
                    data = target.read_bytes()
                    decode_ok = True
                    strict_text: str | None = None
                    if encoding is not None:
                        decoder = codecs.getincrementaldecoder(encoding)(errors="strict")
                        try:
                            strict_text = decoder.decode(data, final=True)
                        except UnicodeDecodeError:
                            decode_ok = False
                            last_reason = f"按 {encoding} 解码不完整（多字节字符可能还在写入）"
                    if on_poll is not None:
                        on_poll(attempts, stat.st_size, len(data))

                    bytes_stable = data == last_data
                    if bytes_stable and decode_ok:
                        if stable_since is None:
                            stable_since = now
                        if now - stable_since >= stable_seconds:
                            waited = monotonic() - start
                            if encoding is not None:
                                text: str | None = strict_text
                                used_encoding = encoding
                            else:
                                text, used_encoding, _confident = decode_bytes_lenient(data)
                            return ReadyReadResult(
                                path=str(target),
                                data=data,
                                text=text,
                                encoding=used_encoding,
                                attempts=attempts,
                                waited_seconds=waited,
                                size=len(data),
                                stable=True,
                                decode_ok=decode_ok,
                            )
                    else:
                        stable_since = None
                        if not bytes_stable:
                            last_reason = f"内容仍在增长（{len(last_data)} -> {len(data)} 字节）"
                        elif not decode_ok:
                            pass  # last_reason 已在解码分支设置
                    last_data = data
                else:
                    last_reason = "文件长度为 0（下载器尚未写入）"
            except OSError as exc:
                last_reason = f"读取失败：{exc}"
        if monotonic() >= deadline:
            raise FileNotReadyError(str(target), attempts, last_size, last_reason)
        sleeper(poll_interval)


def write_file_in_chunks(
    path: str | Path,
    chunks: Sequence[bytes],
    *,
    delay: float = 0.02,
    stop_event: threading.Event | None = None,
) -> threading.Thread:
    """后台线程模拟下载器/关联打开的写入：分块落盘，块间停顿。"""
    target = Path(path)

    def _run() -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as handle:
            for chunk in chunks:
                if stop_event is not None and stop_event.is_set():
                    break
                handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())
                if delay:
                    time.sleep(delay)

    thread = threading.Thread(target=_run, name="pe-downloader", daemon=True)
    thread.start()
    return thread


# ---------------------------------------------------------------------------
# 修复 5：顺序串行打开队列 + 有序弹窗栈
# ---------------------------------------------------------------------------


@dataclass
class ModalDialog:
    dialog_id: str
    kind: str
    document_path: str
    title: str
    message: str = ""
    response: str | None = None
    _event: threading.Event = field(default_factory=threading.Event, repr=False)

    def dismiss(self, response: str = "confirm") -> None:
        self.response = response
        self._event.set()

    def wait_dismissed(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)

    @property
    def dismissed(self) -> bool:
        return self._event.is_set()


class ModalHost:
    """弹窗按文档登记、按顺序展示；弹窗不参与文件队列的推进。"""

    def __init__(self) -> None:
        self.dialogs: list[ModalDialog] = []
        self.events: list[tuple[str, str]] = []

    def show(self, dialog: ModalDialog) -> ModalDialog:
        self.dialogs.append(dialog)
        self.events.append(("show", dialog.dialog_id))
        return dialog

    def dismiss(self, dialog_id: str, response: str = "confirm") -> ModalDialog:
        dialog = self.get(dialog_id)
        dialog.dismiss(response)
        self.events.append(("dismiss", dialog_id))
        return dialog

    def get(self, dialog_id: str) -> ModalDialog:
        for dialog in self.dialogs:
            if dialog.dialog_id == dialog_id:
                return dialog
        raise KeyError(dialog_id)

    def pending(self) -> list[ModalDialog]:
        return [d for d in self.dialogs if not d.dismissed]

    def active(self) -> ModalDialog | None:
        for dialog in self.dialogs:
            if not dialog.dismissed:
                return dialog
        return None

    def dismiss_all_in_order(self, response: str = "confirm") -> list[str]:
        ids = [d.dialog_id for d in self.dialogs if not d.dismissed]
        for dialog_id in ids:
            self.dismiss(dialog_id, response)
        return ids


@dataclass
class DocumentSession:
    order: int
    path: str
    name: str
    size: int
    text: str
    encoding: str
    encoding_confident: bool
    status: str = "opened"
    dialog_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "path": self.path,
            "name": self.name,
            "size": self.size,
            "encoding": self.encoding,
            "encoding_confident": self.encoding_confident,
            "status": self.status,
            "dialog_id": self.dialog_id,
            "text_chars": len(self.text),
        }


class SerialOpenQueue:
    """按入队顺序串行完成“就绪读取 -> 解码 -> 建会话”。

    需要用户确认的编码问题会生成 :class:`ModalDialog` 挂到会话上并进入
    :class:`ModalHost`，但 ``drain`` 不会等待弹窗关闭——这正是旧队列
    “前一个弹窗不关闭、后面全部阻塞”的修复点。
    """

    def __init__(
        self,
        *,
        modal_host: ModalHost | None = None,
        reader: Callable[..., ReadyReadResult] | None = None,
        read_timeout: float = 3.0,
        stable_seconds: float = 0.05,
    ):
        self.host = modal_host or ModalHost()
        self._reader = reader or read_file_until_ready
        self.read_timeout = read_timeout
        self.stable_seconds = stable_seconds
        self.pending_paths: list[str] = []
        self.sessions: list[DocumentSession] = []
        self.open_order: list[str] = []
        self.events: list[tuple[str, str, int]] = []
        self._seq = 0

    def enqueue(self, paths: Sequence[str]) -> None:
        self.pending_paths.extend(str(p) for p in paths)

    def open_one(self, path: str) -> DocumentSession:
        self._seq += 1
        order = self._seq
        self.events.append(("open-start", str(path), order))
        result = self._reader(
            path, timeout=self.read_timeout, stable_seconds=self.stable_seconds
        )
        text, encoding, confident = decode_bytes_lenient(result.data)
        dialog_id: str | None = None
        if not confident:
            dialog = ModalDialog(
                dialog_id=f"encoding-{order}",
                kind="encoding-confirm",
                document_path=str(path),
                title=f"选择编码：{Path(path).name}",
                message=f"文件不是合法 UTF-8，探测为 {encoding}，是否按该编码打开？",
            )
            self.host.show(dialog)
            dialog_id = dialog.dialog_id
        session = DocumentSession(
            order=order,
            path=str(path),
            name=Path(path).name,
            size=result.size,
            text=text,
            encoding=encoding,
            encoding_confident=confident,
            dialog_id=dialog_id,
        )
        self.sessions.append(session)
        self.open_order.append(str(path))
        self.events.append(("open-done", str(path), order))
        return session

    def drain(self, paths: Sequence[str] | None = None) -> list[DocumentSession]:
        if paths is not None:
            self.enqueue(paths)
        opened: list[DocumentSession] = []
        while self.pending_paths:
            path = self.pending_paths.pop(0)  # FIFO：顺序即入队顺序
            opened.append(self.open_one(path))
        return opened


class LegacyBlockingOpenQueue(SerialOpenQueue):
    """旧实现对照：弹窗关闭是队列推进条件，未关闭就停在当前文档。"""

    def __init__(self, *, modal_wait_timeout: float = 0.05, **kwargs: Any):
        super().__init__(**kwargs)
        self.modal_wait_timeout = modal_wait_timeout
        self.blocked_at: str | None = None
        self.remaining_when_blocked: list[str] = []

    def drain(self, paths: Sequence[str] | None = None) -> list[DocumentSession]:  # type: ignore[override]
        if paths is not None:
            self.enqueue(paths)
        opened: list[DocumentSession] = []
        while self.pending_paths:
            path = self.pending_paths.pop(0)
            session = self.open_one(path)
            opened.append(session)
            if session.dialog_id is not None:
                dialog = self.host.get(session.dialog_id)
                if not dialog.wait_dismissed(self.modal_wait_timeout):
                    self.blocked_at = path
                    self.remaining_when_blocked = list(self.pending_paths)
                    break  # 旧行为：前一个弹窗没关，后面全部不打开
        return opened


# ---------------------------------------------------------------------------
# 修复 6：退出时配置合并
# ---------------------------------------------------------------------------

CONFIG_VERSION = 1
RECENT_FILES_KEY = "recent_files"
_TIMESTAMPS_KEY = "_timestamps"
_WRITERS_KEY = "_writers"


def deep_merge(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    """递归合并两个字典；overlay 的叶子覆盖 base，字典继续递归。"""
    merged: dict[str, Any] = dict(base)
    for key, value in overlay.items():
        if key in merged and isinstance(merged[key], Mapping) and isinstance(value, Mapping):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _set_dotted(data: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cursor = data
    for part in parts[:-1]:
        nxt = cursor.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cursor[part] = nxt
        cursor = nxt
    cursor[parts[-1]] = value


def _get_dotted(data: Mapping[str, Any], dotted: str) -> Any:
    cursor: Any = data
    for part in dotted.split("."):
        if not isinstance(cursor, Mapping) or part not in cursor:
            return None
        cursor = cursor[part]
    return cursor


def merge_recent_files(existing: Any, incoming: Any) -> list[dict[str, Any]]:
    """recent_files 按 path 并集去重，opened_at 取较新值，按时间倒序。"""
    entries: dict[str, dict[str, Any]] = {}
    for item in list(existing or []) + list(incoming or []):
        if not isinstance(item, Mapping) or not item.get("path"):
            continue
        path = str(item["path"])
        ts = float(item.get("opened_at", 0.0) or 0.0)
        if path not in entries or ts > float(entries[path].get("opened_at", 0.0) or 0.0):
            entries[path] = {"path": path, "opened_at": ts}
    return sorted(entries.values(), key=lambda e: e["opened_at"], reverse=True)


class ConfigStore:
    """编辑器配置：内存改动按脏键跟踪，退出时与盘上最新配置合并。"""

    def __init__(self, path: str | Path, *, writer_id: str | None = None,
                 clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self._clock = clock
        self.writer_id = writer_id or f"pid{os.getpid()}-{os.urandom(4).hex()}"
        self.data: dict[str, Any] = self._read_disk()
        self.dirty: dict[str, Any] = {}
        self.dirty_ts: dict[str, float] = {}
        self.merge_history: list[dict[str, Any]] = []

    def _read_disk(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            pass
        return {"version": CONFIG_VERSION}

    def get(self, dotted: str, default: Any = None) -> Any:
        value = _get_dotted(self.data, dotted)
        return default if value is None else value

    def set(self, dotted: str, value: Any, *, ts: float | None = None) -> None:
        _set_dotted(self.data, dotted, value)
        self.dirty[dotted] = value
        self.dirty_ts[dotted] = float(self._clock() if ts is None else ts)

    def add_recent_file(self, path: str, *, opened_at: float | None = None) -> None:
        ts = float(self._clock() if opened_at is None else opened_at)
        current = list(self.data.get(RECENT_FILES_KEY, []))
        current = merge_recent_files(current, [{"path": str(path), "opened_at": ts}])
        self.data[RECENT_FILES_KEY] = current
        self.dirty[RECENT_FILES_KEY] = self.data[RECENT_FILES_KEY]
        self.dirty_ts[RECENT_FILES_KEY] = ts

    @contextlib.contextmanager
    def _file_lock(self):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.lock_path, "a+")  # noqa: SIM115
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            fh.close()

    def merge_on_exit(self) -> Report:
        """读盘 -> 合并本实例脏键（时间戳仲裁）-> 原子写回。"""
        with self._file_lock():
            disk = self._read_disk()
            timestamps = dict(disk.get(_TIMESTAMPS_KEY, {}))
            writers = dict(disk.get(_WRITERS_KEY, {}))
            merged = dict(disk)
            merged.pop(_TIMESTAMPS_KEY, None)
            merged.pop(_WRITERS_KEY, None)
            conflicts: list[dict[str, Any]] = []
            local_written: list[str] = []

            for dotted, value in self.dirty.items():
                t_local = self.dirty_ts[dotted]
                if dotted == RECENT_FILES_KEY:
                    merged[RECENT_FILES_KEY] = merge_recent_files(
                        merged.get(RECENT_FILES_KEY, []), value
                    )
                    timestamps[RECENT_FILES_KEY] = max(
                        float(timestamps.get(RECENT_FILES_KEY, 0.0) or 0.0), t_local
                    )
                    writers[RECENT_FILES_KEY] = self.writer_id
                    local_written.append(dotted)
                    continue

                t_disk = float(timestamps.get(dotted, 0.0) or 0.0)
                w_disk = writers.get(dotted)
                if w_disk and w_disk != self.writer_id and t_disk > t_local:
                    # 盘上的同键更新来自另一个实例且时间戳更新：保留盘上值。
                    conflicts.append({
                        "key": dotted,
                        "kept": "remote",
                        "local_ts": t_local,
                        "disk_ts": t_disk,
                        "remote_writer": w_disk,
                    })
                    continue
                _set_dotted(merged, dotted, value)
                timestamps[dotted] = max(t_disk, t_local) if w_disk == self.writer_id else t_local
                writers[dotted] = self.writer_id
                local_written.append(dotted)

            merged["version"] = CONFIG_VERSION
            merged[_TIMESTAMPS_KEY] = timestamps
            merged[_WRITERS_KEY] = writers
            self._atomic_write_json(merged)
            self.data = merged
            record = {
                "writer": self.writer_id,
                "local_written": local_written,
                "conflicts": conflicts,
                "path": str(self.path),
            }
            self.merge_history.append(record)
            return Report(
                ok=True,
                merged=True,
                path=str(self.path),
                local_written=local_written,
                conflicts=conflicts,
                keys_total=len([k for k in merged if not k.startswith("_")]),
                config=merged,
            )

    def _atomic_write_json(self, data: Mapping[str, Any]) -> None:
        target = self.path
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
            # 目录 fsync：保证改名落盘（Linux）。
            with contextlib.suppress(OSError):
                dir_fd = os.open(str(target.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except Exception:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise


def legacy_full_overwrite(config_path: str | Path, data: Mapping[str, Any]) -> None:
    """旧退出路径：把本进程内存里的整份配置直接覆盖写盘（无合并、无锁）。"""
    target = Path(config_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# 第一实例门面：把锁 + 通道 + 窗口 + 队列 + 配置串成完整链路
# ---------------------------------------------------------------------------


class PrimaryEditor:
    """模拟第一实例：持锁运行，接收第二实例转发并完成唤起与串行打开。"""

    def __init__(
        self,
        root: str | Path,
        *,
        app_id: str = APP_ID,
        window: WindowController | None = None,
        config: ConfigStore | None = None,
        read_timeout: float = 3.0,
    ):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.app_id = app_id
        self.lock = SingletonLock(self.root, app_id)
        self.socket_path = self.root / "instance-forward.sock"
        self.window = window or WindowController()
        self.queue = SerialOpenQueue(read_timeout=read_timeout)
        self.config = config or ConfigStore(self.root / "editor-config.json")
        self.channel: InstanceChannel | None = None
        self.forwarded: list[dict[str, Any]] = []
        self.last_activation: Report | None = None

    def start(self) -> "PrimaryEditor":
        info = self.lock.acquire(socket_path=self.socket_path)
        self.channel = InstanceChannel(self.socket_path, self.handle_forward).start()
        self.lock.info = info
        return self

    def handle_forward(self, message: dict[str, Any]) -> dict[str, Any]:
        self.forwarded.append(message)
        action = message.get("action", "open_paths")
        if action == "raise":
            activation = self.window.raise_to_foreground(reason="second-instance-raise")
            self.last_activation = activation
            return {"type": "ack", "ok": True, "action": action, "raised": True}
        paths = list(message.get("paths", []))
        activation = self.window.raise_to_foreground(
            reason=f"second-instance-forward:{len(paths)}paths"
        )
        self.last_activation = activation
        sessions = self.queue.drain(paths)
        return {
            "type": "ack",
            "ok": True,
            "action": "open_paths",
            "raised": activation["raised"],
            "window_actions": activation["actions"],
            "open_order": [s.path for s in sessions],
            "opened": [s.to_dict() for s in sessions],
            "dialogs_pending": [d.dialog_id for d in self.queue.host.pending()],
        }

    def forward(self, paths: Sequence[str], **extra: Any) -> dict[str, Any]:
        if self.channel is None:
            raise RuntimeError("PrimaryEditor 尚未 start")
        return forward_message(
            self.socket_path, build_forward_message(paths, **extra), timeout=5.0
        )

    def shutdown(self, *, merge_config: bool = True) -> Report | None:
        if self.channel is not None:
            self.channel.stop()
            self.channel = None
        merged = self.config.merge_on_exit() if merge_config else None
        self.lock.release()
        return merged


# ---------------------------------------------------------------------------
# 六个修复点的 canonical 场景检查（供 simulate 与命令行自检）
# ---------------------------------------------------------------------------


def _check_singleton(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    lock_root = root / "singleton"
    first = SingletonLock(lock_root, f"app-{seed}")
    info = first.acquire()
    second = SingletonLock(lock_root, f"app-{seed}")
    held_by_other = False
    holder_pid = None
    try:
        second.acquire(blocking=False)
    except LockAlreadyHeld as exc:
        held_by_other = True
        holder_pid = exc.holder.pid
    # 同进程第二个独立句柄也应被 flock 拒绝；持锁者元数据可读。
    meta = first.read_holder()
    first.release()
    # 释放后新实例可以拿到锁（崩溃后内核同样释放）。
    third = SingletonLock(lock_root, f"app-{seed}")
    third_info = third.acquire()
    third.release()
    ok = held_by_other and holder_pid == os.getpid() and meta is not None and meta.pid == os.getpid()
    return ok, {
        "lock_path": str(first.lock_path),
        "holder_pid": holder_pid,
        "meta_pid": meta.pid if meta else None,
        "after_release_acquired": third_info.pid == os.getpid(),
        "kernel_flock": "fcntl.flock(LOCK_EX|LOCK_NB)",
    }


def _check_framing(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    ipc_root = root / "ipc"
    ipc_root.mkdir(parents=True, exist_ok=True)
    tricky = [
        str(ipc_root / "my document with spaces.txt"),
        str(ipc_root / "报告 文档（终稿） 2026.txt"),
        str(ipc_root / "a'b\"c`$x 路径😀.md"),
        str(ipc_root / "	tab_and	space.log"),
    ]
    received: list[dict[str, Any]] = []

    def handler(message: dict[str, Any]) -> dict[str, Any]:
        received.append(message)
        return {"type": "ack", "ok": True, "echo_paths": message.get("paths", [])}

    channel = InstanceChannel(ipc_root / "forward.sock", handler).start()
    try:
        reply = forward_message(
            ipc_root / "forward.sock",
            build_forward_message(tricky, from_demo=seed),
            timeout=5.0,
        )
    finally:
        channel.stop()

    # 旧的空格拼接/切分必然截断带空格路径：任何一条原始路径都无法作为
    # 单个 token 存活，第一份路径只剩空格前的半段。
    legacy_line = legacy_join_command_line(tricky[:2])
    legacy_tokens = legacy_split_command_line(legacy_line)
    legacy_broken = (
        tricky[0] not in legacy_tokens
        and tricky[1] not in legacy_tokens
        and legacy_tokens[0] == tricky[0].split(" ", 1)[0]
    )
    exact = reply.get("echo_paths") == tricky and received and received[0]["paths"] == tricky

    # 帧编解码的边界：分片读取（用 socketpair 逐字节喂入）。
    a, b = socket.socketpair()
    try:
        payload = encode_message({"paths": tricky, "n": seed})
        a.sendall(payload[:7])
        time.sleep(0.02)
        a.sendall(payload[7:])
        frame = read_frame(b)
        framed_ok = decode_message_frame(frame)["paths"] == tricky
    finally:
        a.close()
        b.close()

    ok = bool(exact and framed_ok and legacy_broken)
    return ok, {
        "tricky_paths": tricky,
        "forward_reply_ok": reply.get("ok"),
        "exact_roundtrip": exact,
        "partial_frame_reassembly": framed_ok,
        "legacy_split_tokens": legacy_tokens[:6],
        "legacy_truncates_spaces": legacy_broken,
        "frames_served": channel.connections_served,
    }


def _check_window(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    backend = HeadlessWindowBackend()
    win = WindowController(title=f"Pairwise 文档编辑器-{seed}", backend=backend)
    win.hide_to_tray()
    before = {"tray": win.hidden_to_tray, "min": win.minimized, "fg": win.foreground}
    report = win.raise_to_foreground(reason="demo-second-double-click")
    after = {"tray": win.hidden_to_tray, "min": win.minimized, "fg": win.foreground}
    kinds = [e.kind for e in win.events]
    # 外部窗口工具路径：注入一个假 runner，验证 wmctrl 激活命令与成功判定。
    invoked: list[list[str]] = []

    def _fake_runner(argv: Sequence[str]) -> tuple[int, str, str]:
        invoked.append(list(argv))
        return 0, "window activated", ""

    linux = LinuxDesktopBackend(runner=_fake_runner, tool="wmctrl")
    ext_ok, ext_detail = linux.activate_external("Pairwise 文档编辑器-1")
    ext_command_ok = invoked and invoked[0][0] == "wmctrl" and invoked[0][1] == "-a"
    real_backend = LinuxDesktopBackend()
    ok = bool(
        before == {"tray": True, "min": True, "fg": False}
        and after == {"tray": False, "min": False, "fg": True}
        and report["raised"] is True
        and "restore-from-tray" in report["actions"]
        and "unminimize" in report["actions"]
        and report["actions"][-2:] == ["raise", "focus"]
        and kinds.count("raise-to-foreground") == 1
        and backend.raised == 1 and backend.focused == 1
        and ext_ok and ext_command_ok
    )
    return ok, {
        "before": before,
        "after": after,
        "actions": report["actions"],
        "event_kinds": kinds,
        "headless_backend_actions": backend.actions,
        "linux_backend_available_on_machine": real_backend.available,
        "linux_tool_detected": real_backend.tool or "(none)",
        "external_activate_injected": ext_detail,
        "external_activate_argv": invoked[0] if invoked else None,
    }


def _check_readiness(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    files = root / "files"
    files.mkdir(parents=True, exist_ok=True)
    content = f"关联打开的文档 {seed}：你好，世界！ spaces in name 𠮷😀".encode("utf-8")
    # 故意把多字节字符切在块边界中间。
    chunks = [content[:5], content[5:13], content[13:29], content[29:]]
    target = files / "downloaded document 就绪.txt"
    thread = write_file_in_chunks(target, chunks, delay=0.03)
    result = read_file_until_ready(
        target, timeout=3.0, poll_interval=0.01, stable_seconds=0.05
    )
    thread.join(timeout=5)
    got_full = result.data == content and result.text == content.decode("utf-8")

    # 旧路径：写入前/写入瞬间立即读 -> 0 字节 -> 空白界面。
    zero_target = files / "still-empty.txt"
    zero_target.write_bytes(b"")
    legacy_read = zero_target.read_bytes()
    legacy_blank = legacy_read == b""

    # 一直不落盘 -> 结构化超时错误，而不是返回空白。
    missing = files / "never-arrives.txt"
    timed_out = False
    err_info: dict[str, Any] = {}
    try:
        read_file_until_ready(
            missing, timeout=0.12, poll_interval=0.01, stable_seconds=0.03
        )
    except FileNotReadyError as exc:
        timed_out = True
        err_info = {"attempts": exc.attempts, "size": exc.size, "reason": exc.last_reason}

    # 先缺失后出现（下载器晚启动）。
    late = files / "late-appears.txt"

    def _late() -> None:
        time.sleep(0.08)
        late.write_bytes("晚到的内容".encode("utf-8"))

    t = threading.Thread(target=_late, daemon=True)
    t.start()
    late_result = read_file_until_ready(late, timeout=2.0, poll_interval=0.01, stable_seconds=0.03)
    t.join(timeout=2)

    ok = got_full and legacy_blank and timed_out and late_result.text == "晚到的内容"
    return ok, {
        "full_content_after_retry": got_full,
        "attempts": result.attempts,
        "waited_seconds": result.waited_seconds,
        "size": result.size,
        "legacy_immediate_read_length": len(legacy_read),
        "legacy_blank_ui": legacy_blank,
        "timeout_structured_error": timed_out,
        "timeout_detail": err_info,
        "late_appear_read": late_result.text,
    }


def _check_serial_queue(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    docs = root / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    paths = [
        docs / "01 first with dialog.txt",   # GBK -> 触发编码弹窗且保持未关闭
        docs / "02 second plain.txt",       # UTF-8
        docs / "03 third 带空格.txt",        # UTF-8
    ]
    paths[0].write_bytes("第一个文档是 GBK 编码：中文".encode("gb18030"))
    paths[1].write_text("second document utf-8\n", encoding="utf-8")
    paths[2].write_text("third document with spaces\n", encoding="utf-8")

    # 旧队列：第一个弹窗不关闭 -> 只打开 1 个。
    legacy = LegacyBlockingOpenQueue(modal_wait_timeout=0.05, read_timeout=2.0)
    legacy_opened = legacy.drain([str(p) for p in paths])
    legacy_count = len(legacy_opened)
    legacy_blocked = legacy.blocked_at is not None and len(legacy.remaining_when_blocked) == 2

    # 新队列：弹窗不阻塞，三个文件按顺序全部打开；第一个弹窗仍挂起。
    queue = SerialOpenQueue(read_timeout=2.0, stable_seconds=0.02)
    opened = queue.drain([str(p) for p in paths])
    order_ok = [s.path for s in opened] == [str(p) for p in paths]
    all_opened = len(opened) == 3
    first_dialog_pending = queue.host.active() is not None and \
        queue.host.active().document_path == str(paths[0]) and \
        not queue.host.active().dismissed
    dialog_count = len(queue.host.dialogs)
    # 用户按顺序关掉弹窗后全部了结。
    dismissed = queue.host.dismiss_all_in_order()
    all_resolved = all(d.dismissed for d in queue.host.dialogs)

    ok = legacy_count == 1 and legacy_blocked and all_opened and order_ok \
        and first_dialog_pending and dialog_count == 1 and all_resolved and len(dismissed) == 1
    return ok, {
        "legacy_opened_before_block": legacy_count,
        "legacy_blocked_at": legacy.blocked_at,
        "legacy_remaining": legacy.remaining_when_blocked,
        "fixed_opened_count": len(opened),
        "fixed_open_order": [Path(p).name for p in queue.open_order],
        "order_preserved": order_ok,
        "first_modal_still_pending_does_not_block": first_dialog_pending,
        "dialogs_registered": dialog_count,
        "dialogs_dismissed_in_order": dismissed,
        "all_dialogs_resolved": all_resolved,
    }


def _check_config_merge(root: Path, seed: int) -> tuple[bool, dict[str, Any]]:
    cfg_root = root / "config"
    cfg_root.mkdir(parents=True, exist_ok=True)
    config_path = cfg_root / "editor-config.json"
    config_path.write_text(json.dumps({
        "version": 1,
        "theme": "system",
        "window": {"width": 1200, "height": 800},
    }, ensure_ascii=False), encoding="utf-8")

    # 两个长驻实例各自基于同一份基线内存，改不同的键。
    store_a = ConfigStore(config_path, writer_id="process-A", clock=lambda: 1000.0)
    store_b = ConfigStore(config_path, writer_id="process-B", clock=lambda: 1001.0)
    store_a.set("window.width", 900, ts=1000.0)
    store_a.add_recent_file("/docs/报告 A.txt", opened_at=1000.0)
    rep_a = store_a.merge_on_exit()

    store_b.set("theme", "dark", ts=1001.0)
    store_b.set("window.height", 900, ts=1001.0)
    store_b.add_recent_file("/docs/报告 B 带空格.txt", opened_at=1002.0)
    rep_b = store_b.merge_on_exit()

    final = json.loads(config_path.read_text(encoding="utf-8"))
    both_kept = (
        final.get("theme") == "dark"
        and final.get("window", {}).get("width") == 900
        and final.get("window", {}).get("height") == 900
        and {f["path"] for f in final.get("recent_files", [])}
        == {"/docs/报告 A.txt", "/docs/报告 B 带空格.txt"}
    )

    # 旧路径对照：B 用自己的整份内存快照覆盖，A 的 width=900 丢失。
    legacy_path = cfg_root / "legacy-config.json"
    legacy_base = {
        "version": 1, "theme": "system", "window": {"width": 1200, "height": 800},
    }
    legacy_a = copy.deepcopy(legacy_base)
    _set_dotted(legacy_a, "window.width", 900)
    legacy_full_overwrite(legacy_path, legacy_a)
    legacy_b = copy.deepcopy(legacy_base)  # B 的内存里没有 A 的改动
    legacy_b["theme"] = "dark"
    _set_dotted(legacy_b, "window.height", 900)
    legacy_full_overwrite(legacy_path, legacy_b)
    legacy_final = json.loads(legacy_path.read_text(encoding="utf-8"))
    legacy_lost = legacy_final["window"]["width"] == 1200 and legacy_final["theme"] == "dark"

    # 同键冲突时间戳仲裁：较新者胜，且与退出顺序无关。
    conflict_path = cfg_root / "conflict.json"
    conflict_path.write_text(json.dumps({"theme": "system"}), encoding="utf-8")
    c_old = ConfigStore(conflict_path, writer_id="old", clock=lambda: 1.0)
    c_new = ConfigStore(conflict_path, writer_id="new", clock=lambda: 2.0)
    c_old.set("theme", "light", ts=1000.0)
    c_new.set("theme", "high-contrast", ts=2000.0)
    c_new.merge_on_exit()   # 新者先写
    c_old.merge_on_exit()   # 旧者后退出：盘上时间戳更新 -> 保留新值
    conflict_final = json.loads(conflict_path.read_text(encoding="utf-8"))
    conflict_resolved = conflict_final["theme"] == "high-contrast"
    conflict_record = c_old.merge_history[-1]["conflicts"]

    ok = bool(both_kept and legacy_lost and conflict_resolved and conflict_record)
    return ok, {
        "merge_a_written": rep_a["local_written"],
        "merge_b_written": rep_b["local_written"],
        "final_theme": final.get("theme"),
        "final_window": final.get("window"),
        "final_recent": final.get("recent_files"),
        "both_instances_changes_merged": both_kept,
        "legacy_overwrite_loses_a_width": legacy_lost,
        "conflict_newer_wins_regardless_of_exit_order": conflict_resolved,
        "conflict_arbitration_record": conflict_record,
        "lock_file": str(ConfigStore(config_path).lock_path),
    }


CHECK_FUNCTIONS: list[tuple[str, str, Callable[[Path, int], tuple[bool, dict[str, Any]]]]] = [
    ("singleton_lock", "实例按单例锁", _check_singleton),
    ("length_prefixed_args", "参数按长度前缀传递", _check_framing),
    ("window_foreground", "唤起按窗口前置", _check_window),
    ("readiness_retry", "读取按就绪重试", _check_readiness),
    ("serial_open", "打开按顺序串行", _check_serial_queue),
    ("config_merge", "退出按配置合并", _check_config_merge),
]


def run_canonical(seed: int = 1, root: str | Path | None = None) -> Report:
    """运行六个修复点的 canonical 场景，返回汇总报告。"""
    base = Path(root) if root is not None else _short_temp_dir()
    base.mkdir(parents=True, exist_ok=True)
    checks: dict[str, bool] = {}
    details: dict[str, Any] = {}
    for key, label, fn in CHECK_FUNCTIONS:
        try:
            ok, detail = fn(base, seed)
        except Exception as exc:  # 单个检查失败不吞掉其它检查的证据
            ok, detail = False, {"exception": f"{type(exc).__name__}: {exc}"}
        checks[key] = bool(ok)
        details[key] = {"label": label, **detail}
    verified = sum(1 for value in checks.values() if value)
    return Report(
        ok=verified == len(CHECK_FUNCTIONS),
        seed=seed,
        root=str(base),
        six_fixes_total=len(CHECK_FUNCTIONS),
        six_fixes_verified=verified,
        checks=checks,
        details=details,
    )


def simulate(*args: Any, **kwargs: Any) -> Report:
    """与仓库其它入口一致的 ``simulate(1)`` 调用约定。"""
    spec = _first_mapping(args, kwargs)
    seed = _seed_from(args, kwargs, default=1)
    root = None
    if spec is not None:
        root = spec.get("root")
    return run_canonical(seed=seed, root=root)


# 六个修复点的具名入口（便于评审与脚本直接引用）
def fix_singleton_lock(*args: Any, **kwargs: Any) -> Report:
    spec = _first_mapping(args, kwargs) or {}
    root = Path(spec.get("root") or _short_temp_dir()) / "singleton-entry"
    ok, detail = _check_singleton(root, _seed_from(args, kwargs))
    return Report(ok=ok, fix="singleton_lock", **detail)


def fix_length_prefixed_args(*args: Any, **kwargs: Any) -> Report:
    spec = _first_mapping(args, kwargs) or {}
    root = Path(spec.get("root") or _short_temp_dir()) / "framing-entry"
    ok, detail = _check_framing(root, _seed_from(args, kwargs))
    return Report(ok=ok, fix="length_prefixed_args", **detail)


def fix_window_foreground(*args: Any, **kwargs: Any) -> Report:
    ok, detail = _check_window(Path(spec_root(args, kwargs)), _seed_from(args, kwargs))
    return Report(ok=ok, fix="window_foreground", **detail)


def fix_readiness_retry(*args: Any, **kwargs: Any) -> Report:
    spec = _first_mapping(args, kwargs) or {}
    root = Path(spec.get("root") or _short_temp_dir()) / "readiness-entry"
    ok, detail = _check_readiness(root, _seed_from(args, kwargs))
    return Report(ok=ok, fix="readiness_retry", **detail)


def fix_serial_open(*args: Any, **kwargs: Any) -> Report:
    spec = _first_mapping(args, kwargs) or {}
    root = Path(spec.get("root") or _short_temp_dir()) / "serial-entry"
    ok, detail = _check_serial_queue(root, _seed_from(args, kwargs))
    return Report(ok=ok, fix="serial_open", **detail)


def fix_config_merge(*args: Any, **kwargs: Any) -> Report:
    spec = _first_mapping(args, kwargs) or {}
    root = Path(spec.get("root") or _short_temp_dir()) / "config-entry"
    ok, detail = _check_config_merge(root, _seed_from(args, kwargs))
    return Report(ok=ok, fix="config_merge", **detail)


def spec_root(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Path:
    spec = _first_mapping(args, kwargs) or {}
    return Path(spec.get("root") or _short_temp_dir())


def main(argv: Sequence[str] | None = None) -> int:
    parser_args = list(argv if argv is not None else sys.argv[1:])
    seed = 1
    if parser_args and parser_args[0].isdigit():
        seed = int(parser_args[0])
    report = run_canonical(seed=seed)
    print(f"ok = {report['ok']}")
    print(f"six_fixes_verified = {report['six_fixes_verified']}")
    print("checks =", json.dumps(report["checks"], ensure_ascii=False))
    for key, label, _ in CHECK_FUNCTIONS:
        detail = report["details"][key]
        print(f"[{'PASS' if report['checks'][key] else 'FAIL'}] {key}（{label}）")
        for evidence_key, evidence_value in detail.items():
            if evidence_key == "label":
                continue
            print(f"    - {evidence_key}: {json.dumps(evidence_value, ensure_ascii=False, default=str)[:400]}")
    if not report["ok"]:
        print("LIFECYCLE SELF-CHECK FAILED", file=sys.stderr)
        return 1
    print("ALL SIX LIFECYCLE FIXES VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
