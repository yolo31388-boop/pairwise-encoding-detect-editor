"""desktop.editor_lifecycle 六个修复点的行为回归测试。

除了进程内的状态机断言，这里还用真实子进程验证三件只有跨进程才能
证明的事：flock 单例锁的互斥、AF_UNIX 长度前缀帧对带空格/中文路径的
完整转发、两个进程并发退出时配置合并不丢键。
全部只依赖标准库，确定性、可重复。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import desktop.editor_lifecycle as life
from desktop.editor_lifecycle import (
    FrameError,
    HeadlessWindowBackend,
    InstanceChannel,
    LegacyBlockingOpenQueue,
    LinuxDesktopBackend,
    ModalHost,
    PrimaryEditor,
    SerialOpenQueue,
    SingletonLock,
    LockAlreadyHeld,
    WindowController,
    build_forward_message,
    decode_bytes_lenient,
    encode_frame,
    encode_message,
    forward_message,
    read_file_until_ready,
)

REPO = Path(life.__file__).parents[1]
PY = sys.executable


# ---------------------------------------------------------------------------
# 总自检与命令行入口
# ---------------------------------------------------------------------------


def test_simulate_reports_six_verified():
    report = life.simulate(1)
    assert report["ok"] is True
    assert report["six_fixes_verified"] == 6
    assert set(report["checks"]) == {
        "singleton_lock", "length_prefixed_args", "window_foreground",
        "readiness_retry", "serial_open", "config_merge",
    }
    assert all(report["checks"].values())


def test_cli_self_check_exits_zero():
    proc = subprocess.run(
        [PY, "-m", "desktop.editor_lifecycle"], cwd=REPO,
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ok = True" in proc.stdout
    assert "six_fixes_verified = 6" in proc.stdout
    assert "ALL SIX LIFECYCLE FIXES VERIFIED" in proc.stdout


# ---------------------------------------------------------------------------
# 1. 实例按单例锁
# ---------------------------------------------------------------------------


def test_singleton_lock_mutual_exclusion_and_release(tmp_path):
    first = SingletonLock(tmp_path, "editor-app")
    info = first.acquire()
    assert info.pid == os.getpid() and info.token

    second = SingletonLock(tmp_path, "editor-app")
    with pytest.raises(LockAlreadyHeld) as exc:
        second.acquire()
    assert exc.value.holder.pid == os.getpid()
    assert exc.value.holder.token == info.token

    # 元数据文件可读且完整。
    holder = first.read_holder()
    assert holder is not None and holder.pid == os.getpid()

    assert first.release() is True
    third = SingletonLock(tmp_path, "editor-app")
    new_info = third.acquire()  # 释放后可立即获取
    assert new_info.pid == os.getpid()
    third.release()


LOCK_CHILD_CODE = """
import sys, time
sys.path.insert(0, %r)
from pathlib import Path
from desktop.editor_lifecycle import SingletonLock
root = Path(sys.argv[1])
lock = SingletonLock(root, "cross-app")
info = lock.acquire()
print("READY", info.pid, flush=True)
gate = root / "lock-stop.gate"
for _ in range(400):
    if gate.exists():
        break
    time.sleep(0.05)
lock.release()
print("RELEASED", flush=True)
"""


def test_cross_process_singleton_lock(tmp_path):
    err_file = open(tmp_path / "child.err", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [PY, "-I", "-c", LOCK_CHILD_CODE % str(REPO), str(tmp_path)],
        stdout=subprocess.PIPE, stderr=err_file, text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("READY"), line
        child_pid = int(line.split()[1])
        assert child_pid == proc.pid

        # 父进程（pytest）抢同一把锁必须失败，且持锁者是子进程。
        parent_lock = SingletonLock(tmp_path, "cross-app")
        with pytest.raises(LockAlreadyHeld) as exc:
            parent_lock.acquire()
        assert exc.value.holder.pid == proc.pid

        (tmp_path / "lock-stop.gate").write_text("stop", encoding="utf-8")
        out, _ = proc.communicate(timeout=15)
        assert proc.returncode == 0, err_file.name
        assert "RELEASED" in out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        err_file.close()


# ---------------------------------------------------------------------------
# 2. 参数按长度前缀传递
# ---------------------------------------------------------------------------


TRICKY_PATHS = [
    "/tmp/dir with spaces/my document.txt",
    "/tmp/报告 文档（终稿） 2026.txt",
    "/tmp/a'b\"c`$x 路径😀.md",
    "/tmp/\ttab_and\tspace.log",
]


def test_length_prefixed_frame_roundtrip_and_partial_read():
    payload = encode_message({"paths": TRICKY_PATHS, "n": 7})
    # 经 socketpair 分片到达，read_frame 必须按长度读满并重组。
    a, b = __import__("socket").socketpair()
    try:
        a.sendall(payload[:9])
        time.sleep(0.02)
        a.sendall(payload[9:-3])
        time.sleep(0.02)
        a.sendall(payload[-3:])
        frame = life.read_frame(b)
        message = life.decode_message_frame(frame)
        assert message["paths"] == TRICKY_PATHS
        assert message["n"] == 7
    finally:
        a.close()
        b.close()


def test_frame_oversize_rejected():
    with pytest.raises(FrameError):
        encode_frame(b"x" * (life.MAX_FRAME_BYTES + 1))


def test_legacy_space_split_truncates_paths():
    line = life.legacy_join_command_line(TRICKY_PATHS[:2])
    tokens = life.legacy_split_command_line(line)
    assert TRICKY_PATHS[0] not in tokens
    assert tokens[0] == TRICKY_PATHS[0].split(" ", 1)[0]
    # 长度前缀协议下四条路径原样往返（见通道测试）。


def test_named_socket_channel_forwards_tricky_paths(tmp_path):
    sock = tmp_path / "ipc.sock"
    received = []

    def handler(message):
        received.append(message)
        return {"type": "ack", "ok": True, "echo": message["paths"]}

    channel = InstanceChannel(sock, handler).start()
    try:
        reply = forward_message(sock, build_forward_message(TRICKY_PATHS), timeout=5)
        assert reply["ok"] is True
        assert reply["echo"] == TRICKY_PATHS
        assert received[0]["paths"] == TRICKY_PATHS
    finally:
        channel.stop()
    assert not sock.exists()


PRIMARY_CHILD_CODE = """
import sys, time
sys.path.insert(0, %r)
from pathlib import Path
from desktop.editor_lifecycle import PrimaryEditor
root = Path(sys.argv[1])
ed = PrimaryEditor(root).start()
print("READY " + str(ed.socket_path), flush=True)
gate = root / "primary-stop.gate"
for _ in range(400):
    if gate.exists():
        break
    time.sleep(0.05)
ed.shutdown()
print("PRIMARY-DONE", flush=True)
"""


def test_cross_process_primary_forward_preserves_paths_and_raises(tmp_path):
    err_fh = open(tmp_path / "primary.err", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [PY, "-I", "-c", PRIMARY_CHILD_CODE % str(REPO), str(tmp_path)],
        stdout=subprocess.PIPE, stderr=err_fh, text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("READY "), line
        sock_path = line[len("READY "):]

        # 子进程持着单例锁。
        with pytest.raises(LockAlreadyHeld) as exc:
            SingletonLock(tmp_path).acquire()
        assert exc.value.holder.pid == proc.pid

        # 准备带空格/中文的真实文件，让第一实例的串行队列真正读取。
        docs = tmp_path / "docs"
        docs.mkdir(exist_ok=True)
        paths = [
            str(docs / "01 报告 终稿.txt"),
            str(docs / "02 second file.txt"),
            str(docs / "03 第三份😀.txt"),
        ]
        (docs / "01 报告 终稿.txt").write_bytes("第一个 GBK 文档".encode("gb18030"))
        (docs / "02 second file.txt").write_text("second\n", encoding="utf-8")
        (docs / "03 第三份😀.txt").write_text("third\n", encoding="utf-8")

        reply = forward_message(sock_path, build_forward_message(paths), timeout=15)
        assert reply.get("ok") is True, reply
        assert reply["open_order"] == paths
        assert reply["raised"] is True
        assert "restore-from-tray" in reply["window_actions"] or "raise" in reply["window_actions"]
        # 第一个 GBK 文件触发编码弹窗，但不阻塞其余文件打开。
        assert len(reply["opened"]) == 3
        assert any(item["encoding"] == "gb18030" for item in reply["opened"])

        (tmp_path / "primary-stop.gate").write_text("stop", encoding="utf-8")
        out, _ = proc.communicate(timeout=20)
        assert proc.returncode == 0, (out, (tmp_path / "primary.err").read_text())
        assert "PRIMARY-DONE" in out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        err_fh.close()


def test_inprocess_primary_editor_end_to_end(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    paths = [str(docs / "a b.txt"), str(docs / "c.txt")]
    Path(paths[0]).write_text("hello", encoding="utf-8")
    Path(paths[1]).write_text("world", encoding="utf-8")
    ed = PrimaryEditor(tmp_path / "inst").start()
    try:
        assert ed.lock.info is not None
        reply = ed.forward(paths)
        assert reply["ok"] is True
        assert reply["open_order"] == paths
        assert ed.window.raise_count == 1
        merged = ed.shutdown()
        assert merged["ok"] is True
    finally:
        if ed.channel is not None:
            ed.channel.stop()


# ---------------------------------------------------------------------------
# 3. 唤起按窗口前置
# ---------------------------------------------------------------------------


def test_window_controller_raises_from_tray():
    backend = HeadlessWindowBackend()
    win = WindowController(title="编辑器", backend=backend)
    win.hide_to_tray()
    assert win.hidden_to_tray and win.minimized and not win.foreground
    report = win.raise_to_foreground(reason="forward")
    assert report["raised"] is True
    assert report["was_hidden_in_tray"] is True
    assert not win.hidden_to_tray and not win.minimized and win.foreground
    assert backend.actions == ["show", "unminimize", "raise", "focus"]
    assert [e.kind for e in win.events][-1] == "raise-to-foreground"
    # 再次唤起幂等计数。
    win.raise_to_foreground()
    assert win.raise_count == 2


def test_linux_backend_builds_wmctrl_argv():
    invoked = []
    backend = LinuxDesktopBackend(runner=lambda argv: (invoked.append(list(argv)) or 0, "done", ""),
                                  tool="wmctrl")
    ok, detail = backend.activate_external("Pairwise")
    assert ok is True and detail == "done"
    assert invoked[0] == ["wmctrl", "-a", "Pairwise"]

    xdotool = LinuxDesktopBackend(runner=lambda argv: (0, "", ""), tool="xdotool")
    assert xdotool.activate_external("T")[0] is True

    missing = LinuxDesktopBackend(runner=None, tool="")
    assert missing.available is False
    assert missing.activate_external("T")[0] is False


# ---------------------------------------------------------------------------
# 4. 读取按就绪重试
# ---------------------------------------------------------------------------


def test_readiness_retries_chunked_download(tmp_path):
    target = tmp_path / "downloaded 文档.txt"
    content = "关联打开的内容：你好世界 😀，多字节切分。".encode("utf-8")
    chunks = [content[:4], content[4:11], content[11:23], content[23:]]
    thread = life.write_file_in_chunks(target, chunks, delay=0.02)
    result = life.read_file_until_ready(target, timeout=5, poll_interval=0.01, stable_seconds=0.03)
    thread.join(timeout=5)
    assert result.data == content
    assert result.text == content.decode("utf-8")
    assert result.attempts > 1
    assert result.size == len(content)


def test_readiness_timeout_is_structured(tmp_path):
    missing = tmp_path / "never.txt"
    with pytest.raises(life.FileNotReadyError) as exc:
        life.read_file_until_ready(missing, timeout=0.1, poll_interval=0.01, stable_seconds=0.02)
    assert exc.value.attempts >= 1
    assert "仍未就绪" in str(exc.value)


def test_readiness_empty_then_late_appear(tmp_path):
    target = tmp_path / "late.txt"
    target.write_bytes(b"")

    def writer():
        time.sleep(0.08)
        target.write_bytes("晚到内容".encode("utf-8"))

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    result = life.read_file_until_ready(target, timeout=3, poll_interval=0.01, stable_seconds=0.03)
    t.join(timeout=3)
    assert result.text == "晚到内容"


def test_legacy_immediate_read_of_zero_length_is_blank(tmp_path):
    target = tmp_path / "zero.txt"
    target.write_bytes(b"")
    assert target.read_bytes() == b""  # 旧路径直接读 -> 界面空白的根因


def test_lenient_decode_distinguishes_gbk():
    text, encoding, confident = decode_bytes_lenient("中文 GBK".encode("gb18030"))
    assert text == "中文 GBK"
    assert encoding.lower().startswith("gb")
    assert confident is False
    assert decode_bytes_lenient("utf8 中文".encode("utf-8"))[2] is True


# ---------------------------------------------------------------------------
# 5. 打开按顺序串行
# ---------------------------------------------------------------------------


def _make_doc_set(tmp_path: Path) -> list[str]:
    docs = tmp_path / "docs"
    docs.mkdir(exist_ok=True)
    paths = [
        str(docs / "01 first（GBK 弹窗）.txt"),
        str(docs / "02 second utf8.txt"),
        str(docs / "03 third 带空格.txt"),
    ]
    Path(paths[0]).write_bytes("第一个文档：GBK 编码内容".encode("gb18030"))
    Path(paths[1]).write_text("second\n", encoding="utf-8")
    Path(paths[2]).write_text("third\n", encoding="utf-8")
    return paths


def test_serial_queue_opens_all_in_order_despite_pending_modal(tmp_path):
    paths = _make_doc_set(tmp_path)
    queue = SerialOpenQueue(read_timeout=3, stable_seconds=0.02)
    sessions = queue.drain(paths)
    assert [s.path for s in sessions] == paths
    assert [s.order for s in sessions] == [1, 2, 3]
    assert len(queue.sessions) == 3
    # 第一个 GBK 文档挂了编码弹窗，且仍未关闭。
    active = queue.host.active()
    assert active is not None and active.document_path == paths[0]
    assert active.dismissed is False
    assert queue.host.pending()[0].dialog_id == sessions[0].dialog_id
    # 弹窗栈按顺序登记；关闭后全部了结，队列早已完成。
    ids = queue.host.dismiss_all_in_order()
    assert ids == [sessions[0].dialog_id]
    assert all(d.dismissed for d in queue.host.dialogs)


def test_legacy_blocking_queue_stops_at_first_modal(tmp_path):
    paths = _make_doc_set(tmp_path)
    legacy = LegacyBlockingOpenQueue(modal_wait_timeout=0.05, read_timeout=3, stable_seconds=0.02)
    opened = legacy.drain(paths)
    assert len(opened) == 1  # 第一个弹窗没关 -> 后面全部阻塞
    assert legacy.blocked_at == paths[0]
    assert legacy.remaining_when_blocked == paths[1:]


def test_modal_host_dismiss_advances_active():
    host = ModalHost()
    d1 = life.ModalDialog("d1", "kind", "/a", "t1")
    d2 = life.ModalDialog("d2", "kind", "/b", "t2")
    host.show(d1)
    host.show(d2)
    assert host.active().dialog_id == "d1"
    host.dismiss("d1")
    assert host.active().dialog_id == "d2"
    host.dismiss("d2", "cancel")
    assert host.active() is None


def test_serial_queue_fifo_with_many_files(tmp_path):
    paths = []
    for i in range(8):
        p = tmp_path / f"f{i:02d}.txt"
        p.write_text(f"content {i}\n", encoding="utf-8")
        paths.append(str(p))
    queue = SerialOpenQueue(stable_seconds=0.01)
    sessions = queue.drain(paths)
    assert [Path(s.path).name for s in sessions] == [Path(p).name for p in paths]
    assert all(s.status == "opened" for s in sessions)


# ---------------------------------------------------------------------------
# 6. 退出按配置合并
# ---------------------------------------------------------------------------


def test_config_merge_preserves_distinct_keys(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"theme": "system", "window": {"width": 1200, "height": 800}}),
                   encoding="utf-8")
    a = life.ConfigStore(cfg, writer_id="A", clock=lambda: 1000.0)
    b = life.ConfigStore(cfg, writer_id="B", clock=lambda: 1001.0)
    a.set("window.width", 900, ts=1000.0)
    a.add_recent_file("/docs/A 报告.txt", opened_at=1000.0)
    ra = a.merge_on_exit()
    assert ra["ok"]
    b.set("theme", "dark", ts=1001.0)
    b.set("window.height", 900, ts=1001.0)
    b.add_recent_file("/docs/B 带空格.txt", opened_at=1002.0)
    rb = b.merge_on_exit()
    assert rb["ok"]

    final = json.loads(cfg.read_text(encoding="utf-8"))
    assert final["theme"] == "dark"
    assert final["window"] == {"width": 900, "height": 900}
    recent = {f["path"] for f in final["recent_files"]}
    assert recent == {"/docs/A 报告.txt", "/docs/B 带空格.txt"}
    # 配置文件是合法 JSON 且带时间戳/写入者仲裁元数据。
    assert final["_timestamps"]["theme"] == 1001.0
    assert final["_writers"]["theme"] == "B"


def test_config_conflict_newer_timestamp_wins_regardless_of_order(tmp_path):
    cfg = tmp_path / "conflict.json"
    cfg.write_text(json.dumps({"theme": "system"}), encoding="utf-8")
    old = life.ConfigStore(cfg, writer_id="old")
    new = life.ConfigStore(cfg, writer_id="new")
    old.set("theme", "light", ts=1000.0)
    new.set("theme", "high-contrast", ts=2000.0)
    new.merge_on_exit()
    old.merge_on_exit()  # 旧实例后退出
    final = json.loads(cfg.read_text(encoding="utf-8"))
    assert final["theme"] == "high-contrast"
    assert old.merge_history[-1]["conflicts"][0]["kept"] == "remote"


def test_recent_files_union_dedup():
    merged = life.merge_recent_files(
        [{"path": "/a.txt", "opened_at": 1.0}],
        [{"path": "/a.txt", "opened_at": 9.0}, {"path": "/b.txt", "opened_at": 2.0}],
    )
    assert merged == [
        {"path": "/a.txt", "opened_at": 9.0},
        {"path": "/b.txt", "opened_at": 2.0},
    ]


CONFIG_CHILD_CODE = """
import sys
sys.path.insert(0, %r)
from desktop.editor_lifecycle import ConfigStore
path, key, value, writer = sys.argv[1:5]
store = ConfigStore(path, writer_id=writer)
store.set(key, value)
result = store.merge_on_exit()
print("MERGE-OK" if result["ok"] else "MERGE-BAD")
"""


def test_cross_process_concurrent_config_merge(tmp_path):
    cfg = tmp_path / "shared-config.json"
    err1 = open(tmp_path / "c1.err", "w", encoding="utf-8")
    err2 = open(tmp_path / "c2.err", "w", encoding="utf-8")
    p1 = subprocess.Popen(
        [PY, "-I", "-c", CONFIG_CHILD_CODE % str(REPO),
         str(cfg), "theme", "dark", "proc-A"],
        stdout=subprocess.PIPE, stderr=err1, text=True,
    )
    p2 = subprocess.Popen(
        [PY, "-I", "-c", CONFIG_CHILD_CODE % str(REPO),
         str(cfg), "window.width", "900", "proc-B"],
        stdout=subprocess.PIPE, stderr=err2, text=True,
    )
    out1, _ = p1.communicate(timeout=20)
    out2, _ = p2.communicate(timeout=20)
    err1.close()
    err2.close()
    assert p1.returncode == 0, (out1, (tmp_path / "c1.err").read_text())
    assert p2.returncode == 0, (out2, (tmp_path / "c2.err").read_text())
    assert "MERGE-OK" in out1 and "MERGE-OK" in out2

    final = json.loads(cfg.read_text(encoding="utf-8"))
    # 两个进程各改不同键，文件锁 + 读-合并-写保证两边都在。
    assert final.get("theme") == "dark"
    assert final.get("window", {}).get("width") == "900"
