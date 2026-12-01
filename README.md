# pairwise-encoding-detect-editor

## 领域

应用开发（桌面端文本编辑器）

## 主题

文本编码探测与安全回写；同时修复编辑器多实例打开链路上的六个缺陷。

编码按统计探测、保存按可表示性校验、写回按原子替换；多实例链路按
单例锁、长度前缀传参、窗口前置、就绪重试、顺序串行、退出合并配置。

## 目录

- `desktop/encdetect.py`：编码探测与安全回写核心，15 个入口全部实现
  （`enc_probe` / `enc_savable_check` / `enc_grapheme_wrap` /
  `enc_external_change` / `enc_chunk_load` / `enc_atomic_write`，以及
  `load/build/render/validate/metrics/audit/fallback/determinism/replay`
  九个流水线入口）。每个入口既支持仓库契约要求的 `f(1)` canonical 场景，
  也接受 dict 规格 / 路径 / bytes / 关键字输入，返回 `Report`
  （dict 子类，可属性访问、可 JSON 序列化）。
- `desktop/editor_lifecycle.py`：本次反馈的六个多实例/生命周期修复，
  纯标准库实现，关键进程语义用真实 OS 原语（`fcntl.flock`、`AF_UNIX`
  长度前缀帧、原子改名、文件锁），桌面窗口接口在无头环境用等价状态机
  与可注入后端验证，有 `wmctrl`/`xdotool` 时会做真实激活兜底。
- `tests/test_encdetect.py`：仓库自带的 15 个参数化契约用例（未改动）。
- `tests/test_encdetect_behavior.py`：编码模块六个能力与九个流水线入口
  的行为回归（含跨块多字节、故障注入清理、12 个非法配置等）。
- `tests/test_lifecycle_behavior.py`：六个生命周期修复的行为回归，
  其中单例锁互斥、长度前缀转发、并发配置合并用真实子进程验证。
- `conftest.py`：把仓库根目录加入 `sys.path`。

## 六个修复点与代码对应

| 反馈中的故障 | 修复要求 | 实现位置 | 验证方式 |
| --- | --- | --- | --- |
| 双击第二个文档又起进程，两进程各写配置、退出互相覆盖 | 实例按单例锁 | `SingletonLock`（锁文件 + `flock` 互斥 + 持锁者元数据，崩溃内核自动释放） | 进程内竞争 + 真实子进程抢锁 |
| 第二实例命令行转发路径，带空格被截断成半个文件名 | 参数按长度前缀传递 | `encode_frame/read_frame`（4 字节大端长度 + UTF-8 JSON，精确读满）、`InstanceChannel`/`forward_message`（AF_UNIX） | 空格/中文/emoji/引号/Tab 路径原样往返、分片重组、跨进程转发 |
| 第一实例缩在托盘，收到转发窗口没拉起 | 唤起按窗口前置 | `WindowController.raise_to_foreground`（恢复托盘→取消最小化→raise→focus），`HeadlessWindowBackend` 记录动作，`LinuxDesktopBackend` 接 `wmctrl`/`xdotool` | 状态迁移与动作序列断言、注入 argv 断言 |
| 关联打开的文件还没落盘（下载器直接打开），读到长度 0 界面空白 | 读取按就绪重试 | `read_file_until_ready`（非空 + 字节稳定 + 可选多字节完整解码，超时结构化报错）、`write_file_in_chunks` 模拟分块落盘 | 分块写入线程、空文件后出现、超时错误三类用例 |
| 多文件队列逐个打开，前一个弹窗未关导致后面全阻塞 | 打开按顺序串行 | `SerialOpenQueue` 单 worker FIFO 串行完成读取/解码/建会话；`ModalHost` 弹窗进有序栈但不占队列推进权；`LegacyBlockingOpenQueue` 保留旧行为对照 | 首个 GBK 弹窗挂起时 3 个文件仍按序打开；旧队列只开 1 个 |
| 两个进程退出时整份配置互相覆盖 | 退出按配置合并 | `ConfigStore.merge_on_exit`（配置文件锁内重读盘、脏键按时间戳仲裁深合并、`recent_files` 并集去重、临时文件原子替换） | 进程内双实例不同键合并、同键新旧仲裁、两个真实子进程并发合并 |

## 运行

```bash
python3 -m pytest -q
```

当前结果：`79 passed`（仓库自带 15 个契约用例 + 新增 64 个行为用例）。

六个生命周期修复的一键自检（约 1 秒，全部在临时目录完成）：

```bash
python3 -m desktop.editor_lifecycle
```

输出包含 `ok = True`、`six_fixes_verified = 6` 与六项逐项 PASS，
任一失败时退出码非 0。

编码模块总自检：

```bash
python3 -c "import desktop.encdetect as m; r=m.simulate(1); print(r['ok'], r['six_fixes_verified'], r['checks'])"
```

## 实现边界

仓库基线是纯 Python 占位模块，没有 Qt/Tk 等 GUI 依赖，也没有真实的
Windows/桌面会话。因此窗口前置、托盘、模态弹窗等桌面交互被抽象为
无头环境可运行的等价状态机（动作、状态迁移、事件顺序均可断言）；
而单例锁、跨进程通道、文件就绪、配置合并这四类链路使用的是真实的
内核/文件系统机制，并有跨进程测试覆盖。所有代码只依赖 Python 标准库，
clone 后即可运行，无外部服务与第三方依赖。
