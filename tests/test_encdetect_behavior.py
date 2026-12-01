"""desktop.encdetect 六个编码能力与九个流水线入口的行为回归测试。

仓库自带 tests/test_encdetect.py 只校验 15 个入口 f(1) 非 None；
本文件把 README 承诺的具体行为逐条钉死，全部只用标准库与本仓库模块。
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import desktop.encdetect as enc
from desktop.encdetect import (
    MAX_CHUNK_SIZE,
    atomic_write,
    check_external_change,
    check_savable,
    chunk_load,
    detect_encoding,
    grapheme_clusters,
    snapshot_file,
    wrap_graphemes,
)

ENTRY_NAMES = [
    "enc_probe", "enc_savable_check", "enc_grapheme_wrap", "enc_external_change",
    "enc_chunk_load", "enc_atomic_write", "load_encdetect", "build_encdetect",
    "render_encdetect", "validate_encdetect", "metrics_encdetect", "audit_encdetect",
    "fallback_encdetect", "determinism_encdetect", "replay_encdetect",
]


# ---------------------------------------------------------------------------
# 0. 契约入口
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ENTRY_NAMES)
def test_every_entry_f1_returns_ok_report(name):
    result = getattr(enc, name)(1)
    assert isinstance(result, dict)
    assert result.get("ok") is True, f"{name}(1) -> {result.get('ok')} {result.get('error', '')}"


def test_module_has_no_placeholder_residue():
    source = Path(enc.__file__).read_text(encoding="utf-8")
    assert "NotImplementedError" not in source
    assert "raise NotImplemented" not in source


# ---------------------------------------------------------------------------
# 1. 编码按统计探测
# ---------------------------------------------------------------------------


def test_probe_gbk_without_bom_is_detected_not_utf8():
    text = "编码探测：没有 BOM 的 GBK 文件不能被当成 UTF-8，中文不能全变问号。" * 3
    data = text.encode("gb18030")
    result = detect_encoding(data)
    assert result["ok"] is True
    assert result["encoding"].lower().startswith("gb"), result["encoding"]
    assert result["confidence"] > 0.8
    assert result["bom"] is None
    # 候选榜里 gb 系必须排在 utf-8 前面（utf-8 严格解码直接失败）。
    encodings = [c["encoding"] for c in result["candidates"]]
    assert encodings[0].lower().startswith("gb")
    assert any(c["encoding"] == "utf-8" and c["valid"] is False for c in result["candidates"])
    # 旧的“无 BOM 即 UTF-8”路径必然产生替换字符。
    assert data.decode("utf-8", errors="replace").count("�") > 0


def test_probe_utf8_and_bom():
    text = "UTF-8 中文与 English 混排。"
    assert detect_encoding(text.encode("utf-8"))["encoding"] == "utf-8"
    bom = detect_encoding(b"\xef\xbb\xbf" + text.encode("utf-8"))
    assert bom["encoding"] == "utf-8-sig"
    assert bom["bom"] is not None and "BOM" in bom["bom"]
    u16 = detect_encoding("你好".encode("utf-16"))
    assert u16["encoding"] in ("utf-16-le", "utf-16-be", "utf-16")


def test_probe_canonical_entry_f1():
    r = enc.enc_probe(1)
    assert r["ok"] is True
    assert r["checks"]["gbk_detected"] is True
    assert r["checks"]["naive_utf8_corrupts"] is True
    assert r["legacy_utf8_replace_chars"] > 0


def test_probe_accepts_path_and_garbage(tmp_path):
    # 路径输入。
    p = tmp_path / "gbk.txt"
    p.write_bytes("路径探测中文".encode("gb18030"))
    by_path = enc.enc_probe({"path": str(p)})
    assert by_path["ok"] is True and str(by_path["encoding"]).lower().startswith("gb")
    # 非法输入返回结构化报告而不是抛异常。
    bad = detect_encoding(123)  # type: ignore[arg-type]
    assert bad["ok"] is False
    assert enc.enc_probe(object())["ok"] is True  # 回退 canonical 场景


# ---------------------------------------------------------------------------
# 2. 保存按可表示性校验
# ---------------------------------------------------------------------------


def test_savable_locates_astral_and_emoji():
    text = "普通中文。新增 𠮷 和 😀。"
    result = check_savable(text, "gbk")
    assert result["savable"] is False
    assert result["unrepresentable_count"] == 2
    codepoints = {u["codepoint"] for u in result["unrepresentable"]}
    assert "U+20BB7" in codepoints
    assert "U+1F600" in codepoints
    for item in result["unrepresentable"]:
        assert item["index"] >= 0 and item["name"]
        assert item["encodable_in_gb18030"] is True
        assert item["encodable_in_utf8"] is True
    assert result["legacy_question_marks"] == 2
    assert {s["encoding"] for s in result["suggestions"]} == {"gb18030", "utf-8"}


def test_savable_plain_and_upgrades():
    assert check_savable("纯中文内容：编码、保存、写回。", "gbk")["savable"] is True
    tricky = "𠮷😀"
    assert check_savable(tricky, "gb18030")["savable"] is True
    assert check_savable(tricky, "utf-8")["savable"] is True


def test_savable_entry_f1_canonical():
    r = enc.enc_savable_check(1)
    assert r["ok"] is True
    assert r["checks"]["finds_both_bad_chars"]
    assert r["checks"]["locates_codepoints"]
    assert r["checks"]["legacy_silent_questions_quantified"]


# ---------------------------------------------------------------------------
# 3. 字素宽度换行
# ---------------------------------------------------------------------------


def test_grapheme_clusters_keep_sequences_whole():
    text = "é 👨‍👩‍👧 🇨🇳 汉"
    clusters = grapheme_clusters(text)
    assert "é" in clusters
    assert "👨‍👩‍👧" in clusters
    assert "🇨🇳" in clusters
    assert "汉" in clusters
    # 切分后重组必须与原文一致（只切不丢）。
    assert "".join(clusters) == text


def test_wrap_respects_width_and_boundaries():
    text = "汉字占两列 ABC 123，组合 é，emoji 👨‍👩‍👧 与国旗 🇨🇳。" * 3
    width = 20
    result = wrap_graphemes(text, width)
    assert "".join(result.lines) == text  # 换行不丢字符
    for line, w in zip(result.lines, result.line_widths):
        clusters = grapheme_clusters(line)
        if len(clusters) == 1:
            continue  # 单个超宽簇允许独占一行
        assert w <= width, (line, w)
    # ZWJ 序列与国旗没有被拆到两行。
    joined = "\n".join(result.lines)
    assert "👨‍👩‍👧" in joined
    assert "🇨🇳" in joined
    assert "é" in joined


def test_wrap_rejects_bad_width():
    with pytest.raises(ValueError):
        wrap_graphemes("x", 0)


def test_wrap_entry_f1_canonical():
    r = enc.enc_grapheme_wrap(1)
    assert r["ok"] is True
    for key, value in r["checks"].items():
        assert value is True, key
    assert r["legacy_splits_multibyte"] is True


# ---------------------------------------------------------------------------
# 4. 外部变更检测与保存保护
# ---------------------------------------------------------------------------


def test_external_change_detects_and_guards(tmp_path):
    target = tmp_path / "doc.txt"
    atomic_write(target, "v1 内容\n".encode("utf-8"))
    snap = snapshot_file(target)["snapshot"]
    target.write_bytes("外部改写后的不同内容，更长\n".encode("utf-8"))
    change = check_external_change(snap, target)
    assert change["changed"] is True
    assert {"size", "sha256"} & set(change["mismatches"])

    blocked = enc.guarded_save(target, "编辑器保存".encode("utf-8"), snap)
    assert blocked["blocked"] is True and blocked["saved"] is False
    assert target.read_bytes().startswith("外部改写".encode("utf-8"))

    forced = enc.guarded_save(target, "强制保存".encode("utf-8"), snap, force=True)
    assert forced["saved"] is True
    assert target.read_text(encoding="utf-8") == "强制保存"

    save_as = tmp_path / "另存.txt"
    asr = enc.guarded_save(target, "另存内容".encode("utf-8"), snap, save_as=save_as)
    assert asr["saved"] is True and save_as.exists()


def test_external_entry_f1_canonical():
    r = enc.enc_external_change(1)
    assert r["ok"] is True
    assert r["checks"]["detects_external_change"]
    assert r["checks"]["blocks_stale_overwrite"]
    assert r["checks"]["blocked_target_untouched"]
    assert r["checks"]["force_works"]


# ---------------------------------------------------------------------------
# 5. 分块载入
# ---------------------------------------------------------------------------


def test_chunk_load_tiny_chunks_reassembles_multibyte(tmp_path):
    body = "分块载入：中文与 emoji 😀🎉，跨块多字节不能坏。" * 20
    raw = body.encode("utf-8")
    path = tmp_path / "big.txt"
    path.write_bytes(raw)
    progress = []
    result = chunk_load(path, chunk_size=7, encoding="utf-8", on_progress=progress.append)
    assert result["ok"] is True
    assert result["text"] == body
    assert result["chunks"] == (len(raw) + 6) // 7
    assert len(progress) == result["chunks"]
    assert progress[-1]["percent"] == 100.0
    # 硬切 7 字节必然在某些块切断多字节字符。
    with pytest.raises(UnicodeDecodeError):
        for i in range(0, len(raw), 7):
            raw[i:i + 7].decode("utf-8")


def test_chunk_load_gbk_and_bound(tmp_path):
    body = "GBK 分块解码验证。" * 10
    path = tmp_path / "gbk.txt"
    path.write_bytes(body.encode("gb18030"))
    result = chunk_load(path, chunk_size=5, encoding="gb18030")
    assert result["text"] == body
    too_big = chunk_load(b"x", chunk_size=MAX_CHUNK_SIZE + 1)
    assert too_big["ok"] is False


def test_chunk_entry_f1_canonical():
    r = enc.enc_chunk_load(1)
    assert r["ok"] is True
    for key, value in r["checks"].items():
        assert value is True, key


# ---------------------------------------------------------------------------
# 6. 原子写回
# ---------------------------------------------------------------------------


def test_atomic_write_roundtrip_and_failure_cleanup(tmp_path):
    target = tmp_path / "doc.txt"
    assert atomic_write(target, "第一版".encode("utf-8"))["replaced"] is True
    assert target.read_text(encoding="utf-8") == "第一版"
    assert atomic_write(target, "第二版".encode("utf-8"))["replaced"] is True
    assert target.read_text(encoding="utf-8") == "第二版"

    with pytest.raises(RuntimeError):
        atomic_write(target, "故障".encode("utf-8"), fault="before_replace")
    assert target.read_text(encoding="utf-8") == "第二版"  # 旧完整版本仍在
    assert list(tmp_path.glob(".*.tmp")) == []  # 临时文件已清理

    dir_target = tmp_path / "adir"
    dir_target.mkdir()
    with pytest.raises(OSError):
        atomic_write(dir_target, b"x")
    assert list(tmp_path.glob(".adir.*.tmp")) == []


def test_atomic_entry_f1_canonical():
    r = enc.enc_atomic_write(1)
    assert r["ok"] is True
    for key, value in r["checks"].items():
        assert value is True, key


# ---------------------------------------------------------------------------
# 流水线入口
# ---------------------------------------------------------------------------


def test_build_render_load_pipeline():
    built = enc.build_encdetect(1)
    assert built["ok"] is True
    assert all(built["stage_ok"].values())
    assert Path(built["output"]).exists()

    rendered = enc.render_encdetect(1)
    assert rendered["ok"] is True
    assert rendered["length_preserved"] is True
    assert rendered["summary"]["lines"] >= 1

    loaded = enc.load_encdetect(1)
    assert loaded["ok"] is True


def test_validate_battery():
    v = enc.validate_encdetect(1)
    assert v["ok"] is True
    assert v["valid_config"] is True
    assert v["bad_config_rejected"] is True
    assert v["rejected_count"] == v["bad_config_count"] == 12
    assert v["checks_passed"] == v["checks_total"]


def test_metrics_audit_fallback_determinism_replay():
    m = enc.metrics_encdetect(1)
    assert m["ok"] is True and m["all_requirements_met"] is True
    assert all(m["checks"].values())

    a = enc.audit_encdetect(1)
    assert a["ok"] is True and a["all_stages_ran"] is True
    assert len(a["events"]) == 7 and a["violations"] == []

    fb = enc.fallback_encdetect(1)
    assert fb["ok"] is True and fb["all_safe"] is True
    assert fb["canonical_still_works"] is True

    d = enc.determinism_encdetect(1)
    assert d["ok"] is True and d["deterministic"] is True and d["identical"] is True

    rp = enc.replay_encdetect(1)
    assert rp["ok"] is True
    assert rp["transition_count"] == 11
    assert rp["blocked_transition"] and rp["blocked_transition"]["blocked"] is True
    blocked_op = next(t for t in rp["transitions"] if t["op"] == "external_check")
    assert blocked_op["changed"] is True


def test_simulate_aggregate_six_checks():
    sim = enc.simulate(1)
    assert sim["ok"] is True
    assert sim["six_fixes_verified"] == 6
    assert all(sim["checks"].values())


def test_cli_module_runs_self_check():
    repo = Path(enc.__file__).parents[1]
    proc = subprocess.run(
        [sys.executable, "-c",
         "import desktop.encdetect as m; r=m.simulate(1); "
         "print('SIM', r['ok'], r['six_fixes_verified'])"],
        cwd=repo, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SIM True 6" in proc.stdout
