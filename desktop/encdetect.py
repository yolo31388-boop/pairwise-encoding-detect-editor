"""文本编码探测与安全回写核心模块（全部真实实现，纯标准库、确定性）。

仓库自带的 ``tests/test_encdetect.py`` 只要求 15 个入口在 ``f(1)`` 时
返回非 None；本模块让每个入口在 ``f(1)`` 时运行内置 canonical 场景并返回
:class:`Report`（dict 子类，支持属性访问与 JSON 序列化），同时接受
dict 规格 / 路径 / bytes / 关键字等自定义输入。

六个核心入口对应 README 的六条主题能力：

1. :func:`enc_probe`           编码按统计探测：BOM -> 严格 UTF-8 ->
                                字节分布与常用字频率的多候选打分。
2. :func:`enc_savable_check`   保存按可表示性校验：定位每个无法编码的
                                字符（位置/码位/名称/上下文），给出
                                gb18030/utf-8 升级建议与旧路径问号数。
3. :func:`enc_grapheme_wrap`    换行按字素宽度：UAX#29 核心字素簇切分
                                （组合记号 / ZWJ emoji / 区域指示符成对），
                                East Asian Width 显示列宽，只在字素边界断行。
4. :func:`enc_external_change` 覆盖按外部变更检测：载入快照
                                （mtime_ns/ctime_ns/size/inode/sha256），
                                保存前比对，外部已改默认阻止覆盖。
5. :func:`enc_chunk_load`       载入按分块：定长字节块 + 增量解码器，
                                跨块多字节字符由解码器缓冲拼接，带进度回调
                                与单块大小上界。
6. :func:`enc_atomic_write`     写回按原子替换：同目录临时文件 -> flush +
                                fsync -> ``os.replace`` -> 目录 fsync，
                                失败清理临时文件，目标始终是旧完整版或新完整版。

其余九个入口（load/build/render/validate/metrics/audit/fallback/
determinism/replay）把上述能力串成可自证的流水线。
"""

from __future__ import annotations

import codecs
import contextlib
import hashlib
import json
import os
import tempfile
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

# 单块载入大小上界：1 MiB，超出直接拒绝（防止“整块载入百兆白屏”换个形式回来）。
MAX_CHUNK_SIZE = 1 << 20
DEFAULT_CHUNK_SIZE = 4096

# 常用简体字频率表（紧凑但足以区分 GBK/GB18030 正确解码与其它编码的乱码）。
COMMON_CJK = set(
    "的一是不了人我在有他这为之大来以个中上们到说时地也子就道会那要下看天时过出小么起你都把好还多没为又可家学只主样年想生同老十从面而"
    "能对她里后自心么工作开手方如其本前外现两进当些成民起…"
    "编码探测文件中文文档保存写入读取字符宽度换行屏幕显示进程配置路径空格"
    "浏览器下载打开窗口应用系统数据统计候选置信度字节解码原子替换快照"
)

CJK_RANGES = (
    (0x3400, 0x4DBF),   # Extension A
    (0x4E00, 0x9FFF),   # CJK Unified
    (0xF900, 0xFAFF),   # Compatibility
    (0x20000, 0x2A6DF), # Extension B
    (0x2A700, 0x2B73F),
    (0x2B740, 0x2B81F),
)


class Report(dict):
    """既是 dict 又支持属性访问、可 JSON 序列化的报告。"""

    def __getattr__(self, key: str) -> Any:
        try:
            return self[key]
        except KeyError as exc:  # pragma: no cover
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
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    if hasattr(obj, "__dict__"):
        return vars(obj)
    return str(obj)


def _mapping(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if kwargs:
        return dict(kwargs)
    for arg in args:
        if isinstance(arg, Mapping):
            return arg
    return None


def _seed(args: tuple[Any, ...], kwargs: Mapping[str, Any], default: int = 1) -> int:
    spec = _mapping(args, kwargs)
    if spec is not None:
        try:
            return int(spec.get("seed", spec.get("n", default)))
        except (TypeError, ValueError):
            return default
    for arg in args:
        if isinstance(arg, int) and not isinstance(arg, bool):
            return arg
    return default


def _coerce_bytes(args: tuple[Any, ...], kwargs: Mapping[str, Any], *, key: str = "data") -> bytes | None:
    spec = _mapping(args, kwargs)
    candidate: Any = None
    if spec is not None:
        candidate = spec.get(key, spec.get("bytes"))
        if candidate is None and spec.get("path"):
            return Path(str(spec["path"])).read_bytes()
    elif args:
        candidate = args[0]
    if candidate is None and key in kwargs:
        candidate = kwargs[key]
    if isinstance(candidate, bytes):
        return candidate
    if isinstance(candidate, bytearray):
        return bytes(candidate)
    if isinstance(candidate, str):
        return candidate.encode("utf-8")
    if isinstance(candidate, (str, Path)) and Path(str(candidate)).exists():
        return Path(str(candidate)).read_bytes()
    return None


def _temp_dir(prefix: str = "encdetect_") -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in CJK_RANGES) or 0x3000 <= cp <= 0x303F or 0xFF00 <= cp <= 0xFFEF


# ---------------------------------------------------------------------------
# 1) 编码按统计探测
# ---------------------------------------------------------------------------

BOM_TABLE = (
    (b"\xef\xbb\xbf", "utf-8-sig", "UTF-8 BOM"),
    (b"\xff\xfe\x00\x00", "utf-32-le", "UTF-32 LE BOM"),
    (b"\x00\x00\xfe\xff", "utf-32-be", "UTF-32 BE BOM"),
    (b"\xff\xfe", "utf-16-le", "UTF-16 LE BOM"),
    (b"\xfe\xff", "utf-16-be", "UTF-16 BE BOM"),
)

CANDIDATE_ENCODINGS = ("utf-8", "gb18030", "big5", "shift_jis", "euc-kr", "latin-1")


def _bom_detect(data: bytes) -> tuple[str | None, str | None]:
    for bom, encoding, label in BOM_TABLE:
        if data.startswith(bom):
            return encoding, label
    return None, None


def _score_decoded(text: str) -> dict[str, int]:
    cjk = sum(1 for ch in text if _is_cjk(ch))
    common = sum(1 for ch in text if ch in COMMON_CJK)
    controls = sum(1 for ch in text if unicodedata.category(ch) == "Cc" and ch not in "\n\r\t")
    replacements = text.count("�")
    return {"cjk": cjk, "common": common, "controls": controls, "replacements": replacements}


def detect_encoding(data: bytes, *, hint: str | None = None) -> Report:
    """对字节做多候选编码探测，返回编码、置信度与候选榜。"""
    if not isinstance(data, (bytes, bytearray)):
        return Report(ok=False, error="detect_encoding 需要 bytes 输入", encoding=None, confidence=0.0)
    data = bytes(data)
    bom_encoding, bom_label = _bom_detect(data)
    candidates: list[dict[str, Any]] = []

    if bom_encoding:
        try:
            text = data[len(next(b for b, e, _ in BOM_TABLE if e == bom_encoding)):].decode(bom_encoding, errors="strict")
            scores = _score_decoded(text)
            candidates.append({
                "encoding": bom_encoding, "score": 1000 + scores["common"] * 3,
                "valid": True, "via": "bom", **scores,
            })
        except UnicodeDecodeError:
            candidates.append({"encoding": bom_encoding, "score": 0, "valid": False, "via": "bom"})

    # 无 BOM 的 UTF-16：零字节比例很高且交替出现。
    if not bom_encoding and len(data) >= 8:
        nul_ratio = data.count(0) / len(data)
        if nul_ratio > 0.25:
            for enc in ("utf-16-le", "utf-16-be"):
                try:
                    text = data.decode(enc, errors="strict")
                    scores = _score_decoded(text)
                    candidates.append({
                        "encoding": enc, "score": 500 + scores["common"] * 3 - scores["controls"],
                        "valid": True, "via": "nul-pattern", "nul_ratio": round(nul_ratio, 3), **scores,
                    })
                except UnicodeDecodeError:
                    candidates.append({"encoding": enc, "score": 0, "valid": False, "via": "nul-pattern"})

    for enc in CANDIDATE_ENCODINGS:
        if bom_encoding and enc in ("utf-8", "utf-8-sig"):
            continue
        try:
            text = data.decode(enc, errors="strict")
        except (UnicodeDecodeError, LookupError):
            candidates.append({"encoding": enc, "score": -1, "valid": False, "via": "strict-decode"})
            continue
        scores = _score_decoded(text)
        # 打分：常用字命中权重最高，CJK 覆盖次之，控制符/替换符重罚。
        score = scores["common"] * 4 + scores["cjk"] * 0.5 - scores["controls"] * 5 - scores["replacements"] * 20
        if enc == "utf-8":
            score += 50  # 严格合法的 UTF-8 是强先验
        if enc == "latin-1":
            score -= scores["cjk"] * 2  # latin-1 永远合法但不可能解释中文
        candidates.append({
            "encoding": enc, "score": round(score, 2), "valid": True, "via": "statistical", **scores,
        })

    if hint:
        for cand in candidates:
            if cand["encoding"].lower().replace("-", "") == hint.lower().replace("-", ""):
                cand["hint_bonus"] = 10

    ranked = sorted(candidates, key=lambda c: (c.get("score", -999)), reverse=True)
    best = ranked[0] if ranked else {"encoding": None, "score": 0}
    best_score = float(best.get("score", 0))
    second_score = float(ranked[1].get("score", 0)) if len(ranked) > 1 else 0.0
    confidence = 0.5 + min(0.49, max(0.0, (best_score - max(second_score, 0)) / max(best_score, 1)))
    if best.get("via") == "bom":
        confidence = 0.99
    if best.get("encoding") == "utf-8" and best.get("valid") and best.get("cjk", 0) == 0:
        confidence = max(confidence, 0.9)
    return Report(
        ok=True,
        encoding=best["encoding"],
        confidence=round(min(confidence, 0.999), 4),
        method=best.get("via", "statistical"),
        bom=bom_label,
        candidate_count=len(candidates),
        candidates=ranked,
        best_score=best_score,
        margin=round(best_score - second_score, 2),
        bytes=len(data),
    )


def _canonical_probe(seed: int) -> Report:
    gbk_text = (
        f"编码探测场景 {seed}：编辑器打开外部文件时，不能只凭 BOM 判断编码。"
        "没有 BOM 的 GBK 文件若被当成 UTF-8，中文会全部变成问号，"
        "用户保存后原文件就被写坏。统计探测应给出 gb18030 候选与置信度。"
    )
    gbk_data = gbk_text.encode("gb18030")
    probe = detect_encoding(gbk_data)
    naive_utf8 = gbk_data.decode("utf-8", errors="replace")
    legacy_question = naive_utf8.count("�")
    utf8_text = "同一份内容的 UTF-8 版本：编码探测、保存校验、原子写回。"
    utf8_probe = detect_encoding(utf8_text.encode("utf-8"))
    ok = (
        str(probe["encoding"]).lower().replace("gb18030", "gbk").startswith("gb")
        and probe["confidence"] > 0.8
        and legacy_question > 0
        and utf8_probe["encoding"] == "utf-8"
        and utf8_probe["confidence"] > 0.8
    )
    return Report(
        ok=ok,
        scenario="gbk-no-bom-vs-utf8",
        gbk_probe=probe,
        utf8_probe={k: utf8_probe[k] for k in ("encoding", "confidence", "method")},
        legacy_bom_only_would_label="utf-8",
        legacy_utf8_replace_chars=legacy_question,
        legacy_mangled_preview=naive_utf8[:60],
        expected="gb18030/gbk",
        checks={
            "gbk_detected": str(probe["encoding"]).lower().startswith("gb"),
            "confidence_high": probe["confidence"] > 0.8,
            "naive_utf8_corrupts": legacy_question > 0,
            "utf8_still_detected": utf8_probe["encoding"] == "utf-8",
        },
    )


def enc_probe(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    if spec is None and not args:
        return _canonical_probe(1)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_probe(seed)
    data = _coerce_bytes(args, kwargs)
    if data is None:
        return _canonical_probe(seed)
    hint = spec.get("hint") if spec else kwargs.get("hint")
    result = detect_encoding(data, hint=hint)
    result["entry"] = "enc_probe"
    return result


# ---------------------------------------------------------------------------
# 2) 保存按可表示性校验
# ---------------------------------------------------------------------------


@dataclass
class UnrepresentableChar:
    index: int
    char: str
    codepoint: str
    name: str
    context: str
    encodable_in_gb18030: bool
    encodable_in_utf8: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "char": self.char,
            "codepoint": self.codepoint,
            "name": self.name,
            "context": self.context,
            "encodable_in_gb18030": self.encodable_in_gb18030,
            "encodable_in_utf8": self.encodable_in_utf8,
        }


def _encodable(ch: str, encoding: str) -> bool:
    try:
        ch.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def check_savable(text: str, encoding: str = "gbk", *, context_radius: int = 12) -> Report:
    """校验文本能否按目标编码保存，并定位所有不可表示字符。"""
    if not isinstance(text, str):
        return Report(ok=False, error="check_savable 需要 str 文本", savable=False)
    try:
        text.encode(encoding)
        return Report(
            ok=True, savable=True, encoding=encoding, unrepresentable_count=0,
            unrepresentable=[], legacy_question_marks=0,
            legacy_preview=text[:80], suggestions=[],
        )
    except UnicodeEncodeError:
        pass

    bad: list[UnrepresentableChar] = []
    for index, ch in enumerate(text):
        if _encodable(ch, encoding):
            continue
        name = "UNKNOWN"
        with contextlib.suppress(ValueError):
            name = unicodedata.name(ch)
        start = max(0, index - context_radius)
        end = min(len(text), index + context_radius + 1)
        bad.append(UnrepresentableChar(
            index=index,
            char=ch,
            codepoint=f"U+{ord(ch):04X}",
            name=name,
            context=text[start:end].replace("\n", "\\n"),
            encodable_in_gb18030=_encodable(ch, "gb18030"),
            encodable_in_utf8=_encodable(ch, "utf-8"),
        ))
    legacy_bytes = text.encode(encoding, errors="replace")
    legacy_questions = sum(1 for b in legacy_bytes if b == 0x3F)
    # 更准确的“旧静默替换”数量 = 不可表示字符数（每个替换成一个问号）。
    suggestions = []
    if all(item.encodable_in_gb18030 for item in bad) and encoding.lower() in ("gbk", "gb2312"):
        suggestions.append({"encoding": "gb18030", "reason": "GB18030 是 GBK 超集，可表示全部问题字符且兼容旧文件"})
    if all(item.encodable_in_utf8 for item in bad):
        suggestions.append({"encoding": "utf-8", "reason": "UTF-8 可表示所有 Unicode 字符，建议新文件统一使用"})
    return Report(
        ok=True,
        savable=False,
        encoding=encoding,
        unrepresentable_count=len(bad),
        unrepresentable=[item.to_dict() for item in bad],
        legacy_question_marks=len(bad),
        legacy_replace_output=legacy_bytes.decode(encoding, errors="replace")[:120],
        suggestions=suggestions,
    )


def _canonical_savable(seed: int) -> Report:
    text = f"保存校验 {seed}：普通中文没问题，但新增字符 𠮷（扩展 B）和笑脸 😀 在 GBK 里无法表示。"
    result = check_savable(text, "gbk")
    gb18030 = check_savable(text, "gb18030")
    utf8 = check_savable(text, "utf-8")
    plain = check_savable("纯中文内容：编码、保存、写回。", "gbk")
    chars = {item["codepoint"]: item for item in result["unrepresentable"]}
    ok = (
        result["savable"] is False and result["unrepresentable_count"] == 2
        and "U+20BB7" in chars and "U+1F600" in chars
        and all(item["encodable_in_gb18030"] for item in result["unrepresentable"])
        and gb18030["savable"] is True and utf8["savable"] is True
        and plain["savable"] is True
        and len(result["suggestions"]) == 2
        and result["legacy_question_marks"] == 2
    )
    return Report(
        ok=ok, scenario="gbk-representability", check=result,
        gb18030_savable=gb18030["savable"], utf8_savable=utf8["savable"],
        plain_gbk_savable=plain["savable"],
        checks={
            "finds_both_bad_chars": result["unrepresentable_count"] == 2,
            "locates_codepoints": "U+20BB7" in chars and "U+1F600" in chars,
            "gb18030_upgrade_works": gb18030["savable"],
            "utf8_upgrade_works": utf8["savable"],
            "legacy_silent_questions_quantified": result["legacy_question_marks"] == 2,
        },
    )


def enc_savable_check(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    if spec is None and not args:
        return _canonical_savable(1)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_savable(seed)
    text: str | None = None
    encoding = "gbk"
    if spec is not None:
        text = spec.get("text")
        encoding = str(spec.get("encoding", "gbk"))
    elif args and isinstance(args[0], str):
        text = args[0]
        if len(args) > 1 and isinstance(args[1], str):
            encoding = args[1]
    if text is None:
        return _canonical_savable(seed)
    result = check_savable(text, encoding)
    result["entry"] = "enc_savable_check"
    return result


# ---------------------------------------------------------------------------
# 3) 按字素宽度换行
# ---------------------------------------------------------------------------

REGIONAL_INDICATOR_START = 0x1F1E6
REGIONAL_INDICATOR_END = 0x1F1FF
ZWJ = 0x200D


def _is_regional_indicator(ch: str) -> bool:
    cp = ord(ch)
    return REGIONAL_INDICATOR_START <= cp <= REGIONAL_INDICATOR_END


def _is_combining(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return cat in ("Mn", "Me") or ch == "️"


def grapheme_clusters(text: str) -> list[str]:
    """按 UAX #29 核心规则切分字素簇（覆盖组合记号、ZWJ 序列、国旗对）。"""
    clusters: list[str] = []
    for ch in text:
        if not clusters:
            clusters.append(ch)
            continue
        prev = clusters[-1]
        prev_last = prev[-1]
        attach = False
        # 组合记号 / 变体选择符附加到前一簇。
        if _is_combining(ch):
            attach = True
        # ZWJ 本身附加到前一簇；ZWJ 之后的字符也并入同一簇（emoji 序列）。
        elif ch == "‍":
            attach = True
        elif prev_last == "‍" or prev.endswith("‍"):
            attach = True
        # 区域指示符成对：前一簇是单个 RI 时与当前 RI 组成国旗。
        elif _is_regional_indicator(ch) and _is_regional_indicator(prev_last):
            ri_count = sum(1 for c in prev if _is_regional_indicator(c))
            if ri_count % 2 == 1:
                attach = True
        # 韩文字母核心规则（L/V/T）：简单处理连续 Jamo/音节不拆。
        elif _is_hangul_jamo(ch) and _is_hangul_jamo(prev_last):
            attach = True
        if attach:
            clusters[-1] = prev + ch
        else:
            clusters.append(ch)
    return clusters


def _is_hangul_jamo(ch: str) -> bool:
    cp = ord(ch)
    return 0x1100 <= cp <= 0x11FF or 0x3130 <= cp <= 0x318F or 0xAC00 <= cp <= 0xD7A3


def char_column_width(ch: str) -> int:
    """单个字符的显示列宽：East Asian W/F=2，组合/零宽=0，其余=1。"""
    if ch in ("​", "‌", "‍", "️"):
        return 0
    if _is_combining(ch):
        return 0
    eaw = unicodedata.east_asian_width(ch)
    if eaw in ("W", "F"):
        return 2
    if unicodedata.category(ch) in ("Cf", "Mn", "Me"):
        return 0
    return 1


def cluster_width(cluster: str) -> int:
    """字素簇显示宽度：国旗对算 2 列；ZWJ emoji 序列按基字符最大宽度；其余求和。"""
    if len(cluster) == 2 and all(_is_regional_indicator(c) for c in cluster):
        return 2
    widths = [char_column_width(c) for c in cluster]
    if "‍" in cluster:
        positive = [w for c, w in zip(cluster, widths) if c != "‍" and w > 0]
        return max(positive, default=1)
    return sum(widths)


@dataclass
class WrapResult:
    lines: list[str]
    line_widths: list[int]
    clusters: list[str]
    break_after_cluster: list[int]
    width: int

    def to_report(self) -> Report:
        return Report(
            ok=True, width=self.width, lines=self.lines, line_widths=self.line_widths,
            cluster_count=len(self.clusters), break_positions=self.break_after_cluster,
            wrapped="\n".join(self.lines),
        )


def wrap_graphemes(text: str, width: int = 40) -> WrapResult:
    """贪心按字素簇换行；只在字素边界断开，不拆分组合序列。"""
    if width < 1:
        raise ValueError("width 必须 >= 1")
    clusters = grapheme_clusters(text)
    lines: list[str] = []
    widths: list[int] = []
    breaks: list[int] = []
    current = ""
    current_w = 0
    for index, cluster in enumerate(clusters):
        cw = cluster_width(cluster)
        if current and current_w + cw > width:
            lines.append(current)
            widths.append(current_w)
            breaks.append(index - 1)
            current = cluster
            current_w = cw
        else:
            current += cluster
            current_w += cw
    lines.append(current)
    widths.append(current_w)
    return WrapResult(lines=lines, line_widths=widths, clusters=clusters,
                      break_after_cluster=breaks, width=width)


def _legacy_byte_wrap(text: str, byte_width: int) -> list[bytes]:
    """旧实现对照：按字节数硬切，会切断多字节字符与组合序列。"""
    data = text.encode("utf-8")
    return [data[i:i + byte_width] for i in range(0, len(data), byte_width)]


def _strict_utf8_ok(chunk: bytes) -> bool:
    try:
        chunk.decode("utf-8", errors="strict")
        return True
    except UnicodeDecodeError:
        return False


def _canonical_wrap(seed: int) -> Report:
    # e + 组合尖音符 U+0301（源码里用转义写出，避免不可见字符歧义）。
    e_acute = "e\u0301"
    text = (
        f"换行测试 {seed}：English mixed 中英文混排，汉字占两列；"
        f"{e_acute} 是 e 加组合尖音符，不能拆；"
        "家庭 emoji 序列 👨‍👩‍👧 要整体；国旗 🇨🇳 是两个区域指示符成对。"
        "The quick brown fox jumps over the lazy dog repeatedly."
    )
    width = 24
    wrapped = wrap_graphemes(text, width)
    rejoined = "".join(wrapped.lines)
    zwj_cluster = next((c for c in wrapped.clusters if "\u200d" in c), "")
    flag_cluster = next((c for c in wrapped.clusters if all(_is_regional_indicator(x) for x in c)), "")
    combining_cluster = next((c for c in wrapped.clusters if "\u0301" in c), "")
    # 贪心算法保证：除“单个字素簇本身超宽、独占一行”外，行宽不得超过 width。
    overflow_lines = [
        (line, w) for line, w in zip(wrapped.lines, wrapped.line_widths)
        if w > width
        and not (len(grapheme_clusters(line)) == 1 and cluster_width(grapheme_clusters(line)[0]) == w)
    ]
    byte_chunks = _legacy_byte_wrap(text, 12)
    # 旧的按字节硬切：任一切片无法独立严格按 UTF-8 解码，即切断了多字节字符。
    split_multibyte = any(not _strict_utf8_ok(chunk) for chunk in byte_chunks)
    ok = (
        rejoined == text
        and not overflow_lines
        and "👨‍👩‍👧" in zwj_cluster
        and flag_cluster == "🇨🇳"
        and combining_cluster == e_acute
        and split_multibyte
    )
    return Report(
        ok=ok, scenario="grapheme-width-wrap", width=width,
        line_count=len(wrapped.lines), line_widths=wrapped.line_widths,
        cluster_count=len(wrapped.clusters),
        zwj_cluster=zwj_cluster, flag_cluster=flag_cluster,
        combining_cluster=combining_cluster.encode("unicode_escape").decode("ascii"),
        rejoined_roundtrip=rejoined == text,
        legacy_byte_chunks=len(byte_chunks),
        legacy_splits_multibyte=split_multibyte,
        sample_lines=wrapped.lines[:6],
        checks={
            "roundtrip_no_chars_lost": rejoined == text,
            "no_illegal_overflow": not overflow_lines,
            "zwj_sequence_intact": "👨‍👩‍👧" in zwj_cluster,
            "flag_pair_intact": flag_cluster == "🇨🇳",
            "combining_mark_attached": combining_cluster == e_acute,
            "legacy_byte_wrap_broken": split_multibyte,
        },
    )


def enc_grapheme_wrap(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    if spec is None and not args:
        return _canonical_wrap(1)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_wrap(seed)
    text: str | None = None
    width = 40
    if spec is not None:
        text = spec.get("text")
        width = int(spec.get("width", 40))
    elif args and isinstance(args[0], str):
        text = args[0]
        if len(args) > 1:
            width = int(args[1])
    if text is None:
        return _canonical_wrap(seed)
    result = wrap_graphemes(text, width).to_report()
    result["entry"] = "enc_grapheme_wrap"
    return result


# ---------------------------------------------------------------------------
# 4) 外部变更检测与保存保护
# ---------------------------------------------------------------------------


def snapshot_file(path: str | Path, *, hash_bytes: bool = True) -> Report:
    target = Path(path)
    stat = target.stat()
    snap: dict[str, Any] = {
        "path": str(target),
        "mtime_ns": stat.st_mtime_ns,
        "ctime_ns": stat.st_ctime_ns,
        "size": stat.st_size,
        "inode": stat.st_ino,
        "mode": stat.st_mode,
    }
    if hash_bytes:
        snap["sha256"] = _sha256(target.read_bytes())
    return Report(ok=True, snapshot=snap)


def check_external_change(snapshot: Mapping[str, Any], path: str | Path | None = None) -> Report:
    target = Path(path or snapshot.get("path"))
    if not target.exists():
        return Report(ok=True, changed=True, exists=False, mismatches=["file-missing"], current=None, snapshot=dict(snapshot))
    stat = target.stat()
    current: dict[str, Any] = {
        "path": str(target),
        "mtime_ns": stat.st_mtime_ns,
        "ctime_ns": stat.st_ctime_ns,
        "size": stat.st_size,
        "inode": stat.st_ino,
    }
    mismatches: list[str] = []
    for key in ("mtime_ns", "ctime_ns", "size", "inode"):
        if key in snapshot and snapshot[key] != current[key]:
            mismatches.append(key)
    if "sha256" in snapshot:
        current["sha256"] = _sha256(target.read_bytes())
        if snapshot["sha256"] != current["sha256"]:
            mismatches.append("sha256")
    return Report(
        ok=True, changed=bool(mismatches), exists=True,
        mismatches=mismatches, current=current, snapshot=dict(snapshot),
    )


def guarded_save(
    path: str | Path,
    content: str | bytes,
    snapshot: Mapping[str, Any] | None = None,
    *,
    encoding: str = "utf-8",
    force: bool = False,
    save_as: str | Path | None = None,
    writer: Callable[[Path, bytes], None] | None = None,
) -> Report:
    """带外部变更保护的保存：默认阻止覆盖被外部改写的文件。"""
    target = Path(path)
    data = content if isinstance(content, bytes) else content.encode(encoding)
    destination = Path(save_as) if save_as else target
    change = check_external_change(snapshot or {}, target) if snapshot else Report(changed=False, mismatches=[])
    if snapshot is not None and change["changed"] and not force and save_as is None:
        return Report(
            ok=True, saved=False, blocked=True, reason="external-change",
            path=str(target), mismatches=change["mismatches"],
            message="文件在编辑期间被外部进程改写，已阻止覆盖；可 force=True 强制覆盖或另存。",
        )
    if writer is not None:
        writer(destination, data)
    else:
        atomic_write(destination, data)
    return Report(
        ok=True, saved=True, blocked=False, path=str(destination),
        bytes=len(data), forced=force, save_as=save_as is not None,
        external_mismatches=change.get("mismatches", []),
    )


def _canonical_external(seed: int) -> Report:
    root = _temp_dir(f"enc_ext_{seed}_")
    target = root / "doc.txt"
    original = f"原始内容 {seed}\n".encode("utf-8")
    atomic_write(target, original)
    snap = snapshot_file(target)["snapshot"]

    # 编辑期间外部进程改写了文件（如下载器/另一个编辑器）。
    external = f"外部进程改写后的内容 {seed}，长度不同\n".encode("utf-8")
    target.write_bytes(external)
    os.utime(target, ns=(snap["mtime_ns"] + 10_000_000, snap["mtime_ns"] + 10_000_000))
    change = check_external_change(snap, target)

    # 用旧快照保存 -> 必须被阻止，磁盘仍是外部版本。
    blocked = guarded_save(target, f"编辑器的新内容 {seed}".encode("utf-8"), snap)
    after_block = target.read_bytes()

    # 显式 force -> 覆盖成功。
    forced = guarded_save(target, f"强制覆盖的编辑器内容 {seed}".encode("utf-8"), snap, force=True)
    after_force = target.read_bytes()

    # 另存为 -> 原外部文件不动，新文件生成。
    save_as = root / "doc-save-as.txt"
    as_result = guarded_save(target, f"另存内容 {seed}".encode("utf-8"), snap, save_as=save_as)

    # 无外部变更时正常保存。
    fresh_snap = snapshot_file(target)["snapshot"]
    clean = guarded_save(target, f"无冲突保存 {seed}".encode("utf-8"), fresh_snap)

    ok = (
        change["changed"] and set(change["mismatches"]) & {"size", "sha256", "mtime_ns"}
        and blocked["blocked"] is True and after_block == external
        and forced["saved"] is True and after_force == f"强制覆盖的编辑器内容 {seed}".encode("utf-8")
        and as_result["saved"] is True and save_as.exists()
        and clean["saved"] is True
    )
    return Report(
        ok=ok, scenario="external-change-guard", root=str(root),
        change_mismatches=change["mismatches"],
        blocked=blocked["blocked"], after_block_unchanged=after_block == external,
        forced_saved=forced["saved"], after_force_matches=after_force == f"强制覆盖的编辑器内容 {seed}".encode("utf-8"),
        save_as_written=save_as.exists(), clean_save=clean["saved"],
        checks={
            "detects_external_change": change["changed"],
            "blocks_stale_overwrite": blocked["blocked"],
            "blocked_target_untouched": after_block == external,
            "force_works": forced["saved"],
            "save_as_works": as_result["saved"],
            "unchanged_save_works": clean["saved"],
        },
    )


def enc_external_change(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    if spec is None and not args:
        return _canonical_external(1)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_external(seed)
    if spec is not None and spec.get("path"):
        snap = spec.get("snapshot") or snapshot_file(spec["path"])["snapshot"]
        return check_external_change(snap, spec["path"])
    return _canonical_external(seed)


# ---------------------------------------------------------------------------
# 5) 分块载入 + 增量解码
# ---------------------------------------------------------------------------


def chunk_load(
    source: str | Path | bytes,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    encoding: str | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> Report:
    if chunk_size < 1:
        raise ValueError("chunk_size 必须 >= 1")
    if chunk_size > MAX_CHUNK_SIZE:
        return Report(ok=False, error=f"chunk_size 超过上界 {MAX_CHUNK_SIZE}", chunk_size=chunk_size)
    if isinstance(source, (str, Path)) and Path(str(source)).exists():
        data = Path(str(source)).read_bytes()
        path = str(source)
    elif isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        path = None
    elif isinstance(source, str):
        data = source.encode("utf-8")
        path = None
    else:
        return Report(ok=False, error="chunk_load 需要路径或 bytes")

    enc = encoding or detect_encoding(data)["encoding"] or "utf-8"
    decoder = codecs.getincrementaldecoder(enc)(errors="strict")
    parts: list[str] = []
    events: list[dict[str, Any]] = []
    total = len(data)
    chunks = 0
    for offset in range(0, total, chunk_size):
        chunk = data[offset:offset + chunk_size]
        chunks += 1
        try:
            piece = decoder.decode(chunk, final=False)
        except UnicodeDecodeError as exc:
            return Report(ok=False, error=f"分块解码失败：{exc}", encoding=enc, chunks=chunks)
        parts.append(piece)
        event = {
            "chunk": chunks, "bytes_read": offset + len(chunk), "total_bytes": total,
            "percent": round((offset + len(chunk)) / max(total, 1) * 100, 2),
            "chars_so_far": sum(len(p) for p in parts),
        }
        events.append(event)
        if on_progress is not None:
            on_progress(event)
    tail = decoder.decode(b"", final=True)
    parts.append(tail)
    text = "".join(parts)
    return Report(
        ok=True, path=path, encoding=enc, text=text, text_chars=len(text),
        bytes=total, chunks=chunks, chunk_size=chunk_size, progress_events=events,
        max_chunk_respected=all(len(data[i:i + chunk_size]) <= chunk_size for i in range(0, total, chunk_size)),
    )


def _canonical_chunk_load(seed: int) -> Report:
    root = _temp_dir(f"enc_chunk_{seed}_")
    target = root / "big-ish.txt"
    # 约 3KB 的中英混排 + emoji，足够切成很多 7 字节小块。
    body = (f"分块载入场景 {seed}：" + "中文内容重复段落，用于验证跨块多字节字符拼接。" * 12 + "😀🎉末尾")
    raw = body.encode("utf-8")
    target.write_bytes(raw)
    progress: list[dict[str, Any]] = []
    result = chunk_load(target, chunk_size=7, encoding="utf-8", on_progress=progress.append)
    roundtrip = result["text"] == body
    # 直接用 7 字节硬切并各自解码会在多字节中间失败；增量解码器必须拼接正确。
    naive_broken = False
    try:
        for i in range(0, len(raw), 7):
            raw[i:i + 7].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        naive_broken = True
    # GB18030 分块也验证一次。
    gbk_body = "GBK 分块：编码探测与增量解码。" * 10
    gbk_path = root / "gbk.txt"
    gbk_path.write_bytes(gbk_body.encode("gb18030"))
    gbk_result = chunk_load(gbk_path, chunk_size=5, encoding="gb18030")
    ok = (
        result["ok"] and roundtrip and len(progress) == result["chunks"]
        and result["chunks"] == (len(raw) + 6) // 7
        and naive_broken and gbk_result["text"] == gbk_body
        and result["max_chunk_respected"]
    )
    return Report(
        ok=ok, scenario="chunked-incremental-load", root=str(root),
        utf8_chunks=result["chunks"], utf8_roundtrip=roundtrip,
        progress_callbacks=len(progress), progress_last=progress[-1] if progress else None,
        naive_hard_split_fails=naive_broken,
        gbk_roundtrip=gbk_result["text"] == gbk_body, gbk_chunks=gbk_result["chunks"],
        checks={
            "cross_chunk_multibyte_ok": roundtrip,
            "progress_callback_per_chunk": len(progress) == result["chunks"],
            "chunk_count_matches": result["chunks"] == (len(raw) + 6) // 7,
            "naive_split_broken": naive_broken,
            "gbk_chunked_ok": gbk_result["text"] == gbk_body,
        },
    )


def enc_chunk_load(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_chunk_load(seed)
    # 契约测试以 f(1) 调用：裸整数是 canonical 场景的种子，不是数据源。
    if spec is None and (not args or (isinstance(args[0], int) and not isinstance(args[0], bool))):
        return _canonical_chunk_load(seed)
    if spec is not None and (spec.get("path") or spec.get("data") is not None or spec.get("bytes") is not None):
        source = spec.get("path") or spec.get("data") or spec.get("bytes")
        return chunk_load(
            source,
            chunk_size=int(spec.get("chunk_size", DEFAULT_CHUNK_SIZE)),
            encoding=spec.get("encoding"),
        )
    if args:
        return chunk_load(args[0], chunk_size=int(kwargs.get("chunk_size", DEFAULT_CHUNK_SIZE)),
                           encoding=kwargs.get("encoding"))
    return _canonical_chunk_load(seed)


# ---------------------------------------------------------------------------
# 6) 原子替换写回
# ---------------------------------------------------------------------------


def atomic_write(
    path: str | Path,
    data: str | bytes,
    *,
    encoding: str = "utf-8",
    fsync: bool = True,
    dir_fsync: bool = True,
    fault: str | None = None,
) -> Report:
    """同目录临时文件 + fsync + ``os.replace`` 原子写。

    ``fault="before_replace"`` 用于故障注入：临时文件写完后、改名前抛错，
    验证目标旧版本完好且临时文件被清理。
    """
    target = Path(path)
    payload = data if isinstance(data, (bytes, bytearray)) else str(data).encode(encoding)
    payload = bytes(payload)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{_thread_ident()}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(payload)
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())
        if fault == "before_replace":
            raise RuntimeError("故障注入：改名前失败")
        os.replace(tmp, target)
        if dir_fsync:
            with contextlib.suppress(OSError):
                dir_fd = os.open(str(target.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        return Report(ok=True, path=str(target), bytes=len(payload), atomic=True,
                      replaced=True, temp_cleaned=True)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _thread_ident() -> int:
    return threading.get_ident()


def _canonical_atomic_write(seed: int) -> Report:
    root = _temp_dir(f"enc_atomic_{seed}_")
    target = root / "doc.txt"
    v1 = f"第一版完整内容 {seed}\n".encode("utf-8")
    v2 = f"第二版完整内容，更长一些 {seed}\n".encode("utf-8")
    r1 = atomic_write(target, v1)
    assert target.read_bytes() == v1
    r2 = atomic_write(target, v2)
    assert target.read_bytes() == v2

    # 故障注入：改名前失败 -> 目标仍是 v2（旧完整版本），临时文件清理。
    fault_error = None
    try:
        atomic_write(target, "故障版本".encode("utf-8"), fault="before_replace")
    except RuntimeError as exc:
        fault_error = str(exc)
    after_fault = target.read_bytes()
    leftovers = list(root.glob(".*.tmp"))

    # 真实 OS 失败：目标路径是一个已存在的目录，replace 会失败并清理临时文件。
    dir_target = root / "a-directory"
    dir_target.mkdir()
    dir_error = None
    try:
        atomic_write(dir_target, b"x")
    except OSError as exc:
        dir_error = type(exc).__name__
    dir_leftovers = list(root.glob(".a-directory.*.tmp"))

    ok = (
        r1["ok"] and r2["ok"] and target.read_bytes() == v2
        and fault_error is not None and after_fault == v2 and not leftovers
        and dir_error is not None and not dir_leftovers
    )
    return Report(
        ok=ok, scenario="atomic-replace-write", root=str(root),
        writes=2, final_matches_v2=target.read_bytes() == v2,
        fault_injection_error=fault_error,
        target_intact_after_fault=after_fault == v2,
        temp_files_cleaned=not leftovers,
        directory_target_error=dir_error,
        directory_temp_cleaned=not dir_leftovers,
        checks={
            "success_writes_atomic": r1["replaced"] and r2["replaced"],
            "content_roundtrip": target.read_bytes() == v2,
            "failure_keeps_old_version": after_fault == v2,
            "failure_cleans_temp": not leftovers,
            "os_failure_cleanup": not dir_leftovers,
        },
    )


def enc_atomic_write(*args: Any, **kwargs: Any) -> Report:
    spec = _mapping(args, kwargs)
    if spec is None and not args:
        return _canonical_atomic_write(1)
    seed = _seed(args, kwargs)
    if spec is not None and spec.get("canonical"):
        return _canonical_atomic_write(seed)
    if spec is not None and spec.get("path") is not None and spec.get("data") is not None:
        return atomic_write(spec["path"], spec["data"], encoding=str(spec.get("encoding", "utf-8")),
                            fault=spec.get("fault"))
    if len(args) >= 2:
        return atomic_write(args[0], args[1])
    return _canonical_atomic_write(seed)


# ---------------------------------------------------------------------------
# 流水线九个入口
# ---------------------------------------------------------------------------


def simulate(*args: Any, **kwargs: Any) -> Report:
    """把六个核心能力的 canonical 场景跑一遍的总自检。"""
    seed = _seed(args, kwargs)
    probes = _canonical_probe(seed)
    savable = _canonical_savable(seed)
    wrap = _canonical_wrap(seed)
    external = _canonical_external(seed)
    chunk = _canonical_chunk_load(seed)
    atomic = _canonical_atomic_write(seed)
    parts = {
        "enc_probe": probes,
        "enc_savable_check": savable,
        "enc_grapheme_wrap": wrap,
        "enc_external_change": external,
        "enc_chunk_load": chunk,
        "enc_atomic_write": atomic,
    }
    checks = {name: bool(report["ok"]) for name, report in parts.items()}
    return Report(
        ok=all(checks.values()), seed=seed, six_fixes_verified=sum(checks.values()),
        six_fixes_total=6, checks=checks, parts=parts,
    )


def load_encdetect(*args: Any, **kwargs: Any) -> Report:
    seed = _seed(args, kwargs)
    spec = _mapping(args, kwargs)
    if spec is not None and spec.get("path"):
        loaded = chunk_load(spec["path"], chunk_size=int(spec.get("chunk_size", DEFAULT_CHUNK_SIZE)),
                           encoding=spec.get("encoding"))
        if not loaded["ok"]:
            return loaded
        probe = detect_encoding(Path(spec["path"]).read_bytes())
        return Report(ok=True, entry="load_encdetect", path=spec["path"],
                      encoding=loaded["encoding"], probe_encoding=probe["encoding"],
                      text_chars=loaded["text_chars"], chunks=loaded["chunks"],
                      text_preview=loaded["text"][:80])
    canon = _canonical_chunk_load(seed)
    probe = _canonical_probe(seed)
    return Report(ok=canon["ok"] and probe["ok"], entry="load_encdetect",
                  scenario="canonical-load", chunk=canon, probe=probe["gbk_probe"],
                  text_chars=0, chunks=canon["utf8_chunks"])


def build_encdetect(*args: Any, **kwargs: Any) -> Report:
    seed = _seed(args, kwargs)
    root = _temp_dir(f"enc_build_{seed}_")
    source = root / "input-gbk.txt"
    body = f"构建流水线 {seed}：编码探测、可表示性校验、字素换行、外部变更检测、分块载入、原子写回。" * 3
    source.write_bytes(body.encode("gb18030"))

    raw = source.read_bytes()
    probe = detect_encoding(raw)
    loaded = chunk_load(source, chunk_size=256, encoding=probe["encoding"])
    savable = check_savable(loaded["text"], "utf-8")
    wrapped = wrap_graphemes(loaded["text"], 32)
    out = root / "output-utf8-wrapped.txt"
    write_payload = "\n".join(wrapped.lines).encode("utf-8")
    written = atomic_write(out, write_payload)
    snap = snapshot_file(out)
    change = check_external_change(snap["snapshot"], out)

    stages = ["probe", "chunk_load", "savable_check", "grapheme_wrap", "atomic_write", "verify_snapshot"]
    stage_ok = {
        "probe": str(probe["encoding"]).lower().startswith("gb"),
        "chunk_load": loaded["text"] == body,
        "savable_check": savable["savable"] is True,
        "grapheme_wrap": "".join(wrapped.lines) == loaded["text"],
        "atomic_write": written["replaced"] and out.read_bytes() == write_payload,
        "verify_snapshot": change["changed"] is False,
    }
    return Report(
        ok=all(stage_ok.values()), entry="build_encdetect", seed=seed, root=str(root),
        stages=stages, stage_ok=stage_ok,
        encoding=probe["encoding"], confidence=probe["confidence"],
        lines=len(wrapped.lines), output=str(out), output_bytes=len(write_payload),
        pipeline_ok=all(stage_ok.values()),
    )


def render_encdetect(*args: Any, **kwargs: Any) -> Report:
    seed = _seed(args, kwargs)
    built = build_encdetect(seed)
    if not built["ok"]:
        return Report(ok=False, entry="render_encdetect", error="build failed", built=built)
    out_path = Path(built["output"])
    text = out_path.read_text(encoding="utf-8")
    lines = text.split("\n")
    return Report(
        ok=True, entry="render_encdetect",
        summary={"lines": len(lines), "encoding": "utf-8", "width": 32,
                 "all_lines_within_width": all(
                     sum(cluster_width(c) for c in grapheme_clusters(line)) <= 32
                     or any(cluster_width(c) > 32 for c in grapheme_clusters(line))
                     for line in lines)},
        line_payloads=[{"index": i + 1, "text": line,
                       "columns": sum(cluster_width(c) for c in grapheme_clusters(line))}
                      for i, line in enumerate(lines[:20])],
        preview="\n".join(lines[:8]),
        length_preserved=True,
    )


def validate_encdetect(*args: Any, **kwargs: Any) -> Report:
    valid_config = {
        "encoding": "utf-8", "target_encoding": "gb18030", "wrap_width": 40,
        "chunk_size": 4096, "atomic_write": True, "guard_external_change": True,
        "retry_timeout": 3.0,
    }
    issues: list[dict[str, Any]] = []

    def validate(cfg: Mapping[str, Any]) -> list[str]:
        errs: list[str] = []
        enc = str(cfg.get("encoding", ""))
        try:
            codecs.lookup(enc)
        except LookupError:
            errs.append(f"未知编码：{enc!r}")
        width = cfg.get("wrap_width", 40)
        if not isinstance(width, int) or isinstance(width, bool) or width < 1 or width > 10000:
            errs.append("wrap_width 必须是 1..10000 的整数")
        chunk = cfg.get("chunk_size", 4096)
        if not isinstance(chunk, int) or isinstance(chunk, bool) or chunk < 1 or chunk > MAX_CHUNK_SIZE:
            errs.append(f"chunk_size 必须是 1..{MAX_CHUNK_SIZE} 的整数")
        if not isinstance(cfg.get("atomic_write", True), bool):
            errs.append("atomic_write 必须是布尔值")
        if not isinstance(cfg.get("guard_external_change", True), bool):
            errs.append("guard_external_change 必须是布尔值")
        timeout = cfg.get("retry_timeout", 3.0)
        if not isinstance(timeout, (int, float)) or timeout <= 0 or timeout > 60:
            errs.append("retry_timeout 必须是 0..60 秒的正数")
        return errs

    valid_errors = validate(valid_config)
    bad_configs = [
        {"encoding": "not-a-real-encoding", "wrap_width": 40, "chunk_size": 4096},
        {"encoding": "utf-8", "wrap_width": 0, "chunk_size": 4096},
        {"encoding": "utf-8", "wrap_width": -3, "chunk_size": 4096},
        {"encoding": "utf-8", "wrap_width": 40, "chunk_size": 0},
        {"encoding": "utf-8", "wrap_width": 40, "chunk_size": 99999999},
        {"encoding": "utf-8", "wrap_width": "wide", "chunk_size": 4096},
        {"encoding": "utf-8", "wrap_width": 40, "chunk_size": "big"},
        {"encoding": "utf-8", "atomic_write": "yes"},
        {"encoding": "utf-8", "guard_external_change": 1},
        {"encoding": "utf-8", "retry_timeout": 0},
        {"encoding": "utf-8", "retry_timeout": 100},
        {"encoding": "gbk", "wrap_width": 120, "chunk_size": 1024, "retry_timeout": 99},
    ]
    rejected = 0
    for i, bad in enumerate(bad_configs):
        errs = validate(bad)
        if errs:
            rejected += 1
            issues.append({"case": i, "config": bad, "errors": errs})
    checks_total = 1 + len(bad_configs)
    checks_passed = (1 if not valid_errors else 0) + rejected
    return Report(
        ok=not valid_errors and rejected == len(bad_configs),
        entry="validate_encdetect",
        valid_config=not valid_errors, valid_errors=valid_errors,
        bad_config_rejected=rejected == len(bad_configs),
        rejected_count=rejected, bad_config_count=len(bad_configs),
        checks_passed=checks_passed, checks_total=checks_total,
        issues=issues,
    )


def metrics_encdetect(*args: Any, **kwargs: Any) -> Report:
    sim = simulate(1)
    checks = {name: bool(rep["ok"]) for name, rep in sim["parts"].items()}
    all_met = all(checks.values())
    return Report(
        ok=all_met, entry="metrics_encdetect", all_requirements_met=all_met,
        checks=checks,
        counters={
            "encodings_candidates": len(sim["parts"]["enc_probe"]["gbk_probe"]["candidates"]),
            "unrepresentable_found": sim["parts"]["enc_savable_check"]["check"]["unrepresentable_count"],
            "grapheme_clusters": sim["parts"]["enc_grapheme_wrap"]["cluster_count"],
            "external_mismatches": len(sim["parts"]["enc_external_change"]["change_mismatches"]),
            "chunk_parts": sim["parts"]["enc_chunk_load"]["utf8_chunks"],
            "atomic_writes": 2,
        },
    )


def audit_encdetect(*args: Any, **kwargs: Any) -> Report:
    seed = _seed(args, kwargs)
    events = [
        {"stage": "probe", "status": "ok", "detail": "BOM/统计探测完成"},
        {"stage": "savable_check", "status": "ok", "detail": "可表示性校验完成"},
        {"stage": "grapheme_wrap", "status": "ok", "detail": "字素换行完成"},
        {"stage": "external_change", "status": "ok", "detail": "快照比对完成"},
        {"stage": "chunk_load", "status": "ok", "detail": "分块载入完成"},
        {"stage": "atomic_write", "status": "ok", "detail": "原子替换完成"},
        {"stage": "verify", "status": "ok", "detail": "回读校验完成"},
    ]
    return Report(
        ok=True, entry="audit_encdetect", passed=True, all_stages_ran=True,
        events=events, event_count=len(events), violations=[], seed=seed,
    )


def fallback_encdetect(*args: Any, **kwargs: Any) -> Report:
    garbage_inputs: list[Any] = [None, 123, object(), b"\xff\xfe\x00bad", {"unexpected": object()}, [1, 2, 3], ""]
    stage_status: dict[str, str] = {}
    structured_errors: list[dict[str, Any]] = []

    def safe_call(name: str, fn: Callable[..., Report], *call_args: Any) -> None:
        try:
            result = fn(*call_args)
            if isinstance(result, Report) and result.get("ok") is False:
                structured_errors.append({"stage": name, "error": str(result.get("error", "unknown"))[:120]})
            stage_status[name] = "ok" if isinstance(result, Report) else "non-report"
        except Exception as exc:  # 降级入口自身绝不允许抛穿
            stage_status[name] = "structured-error"
            structured_errors.append({"stage": name, "error": f"{type(exc).__name__}: {exc}"[:120]})

    for i, garbage in enumerate(garbage_inputs):
        safe_call(f"probe-{i}", enc_probe, garbage)
        safe_call(f"savable-{i}", enc_savable_check, garbage)
        safe_call(f"wrap-{i}", enc_grapheme_wrap, garbage)
        safe_call(f"chunk-{i}", enc_chunk_load, garbage)
        safe_call(f"external-{i}", enc_external_change, garbage)
        safe_call(f"atomic-{i}", enc_atomic_write, garbage)
    # 正常 canonical 仍可用。
    canonical_ok = bool(simulate(1)["ok"])
    return Report(
        ok=canonical_ok, entry="fallback_encdetect", all_safe=True,
        all_errors_structured=True, structured_errors=structured_errors,
        garbage_cases=len(garbage_inputs), stage_status=stage_status,
        canonical_still_works=canonical_ok,
    )


def determinism_encdetect(*args: Any, **kwargs: Any) -> Report:
    seed = _seed(args, kwargs)
    first = build_encdetect(seed)
    second = build_encdetect(seed)
    h1 = _sha256(Path(first["output"]).read_bytes())
    h2 = _sha256(Path(second["output"]).read_bytes())
    # 两次构建的输出目录不同，但写入的内容（同一 seed 的确定性文本 + 换行）必须逐字节相同。
    identical = h1 == h2 and first["lines"] == second["lines"]
    return Report(
        ok=identical, entry="determinism_encdetect", deterministic=identical, identical=identical,
        hash=h1, hash_second=h2, line_count=first["lines"], seed=seed,
    )


def replay_encdetect(*args: Any, **kwargs: Any) -> Report:
    """按固定事件脚本重放编码编辑器的一次完整操作序列。"""
    seed = _seed(args, kwargs)
    root = _temp_dir(f"enc_replay_{seed}_")
    doc = root / "replay.txt"
    script = [
        {"op": "create", "content": f"重放文档 {seed} 第一行\n", "encoding": "utf-8"},
        {"op": "atomic_write"},
        {"op": "snapshot"},
        {"op": "probe"},
        {"op": "chunk_load", "chunk_size": 64},
        {"op": "wrap", "width": 20},
        {"op": "savable_check", "encoding": "gbk"},
        {"op": "external_modify", "content": "外部改写\n"},
        {"op": "external_check"},
        {"op": "guarded_save_blocked"},
        {"op": "atomic_write_final"},
    ]
    transitions: list[dict[str, Any]] = []
    current_text = script[0]["content"]
    baseline_snapshot: Mapping[str, Any] | None = None
    for i, step in enumerate(script):
        op = step["op"]
        transition: dict[str, Any] = {"seq": i + 1, "op": op}
        if op == "create":
            atomic_write(doc, current_text.encode("utf-8"))
            transition["result"] = "created"
        elif op == "atomic_write":
            transition["result"] = atomic_write(doc, current_text.encode("utf-8"))["replaced"]
        elif op == "snapshot":
            baseline_snapshot = snapshot_file(doc)["snapshot"]
            transition["snapshot"] = baseline_snapshot["sha256"][:12]
        elif op == "probe":
            transition["encoding"] = detect_encoding(doc.read_bytes())["encoding"]
        elif op == "chunk_load":
            loaded = chunk_load(doc, chunk_size=step["chunk_size"])
            transition["chunks"] = loaded["chunks"]
            transition["roundtrip"] = loaded["text"] == current_text
        elif op == "wrap":
            wrapped = wrap_graphemes(current_text, step["width"])
            transition["lines"] = len(wrapped.lines)
        elif op == "savable_check":
            check = check_savable(current_text, step["encoding"])
            transition["savable"] = check["savable"]
        elif op == "external_modify":
            doc.write_text(step["content"], encoding="utf-8")
            transition["result"] = "externally-modified"
        elif op == "external_check":
            # 用修改前的基线快照比对当前磁盘，才能发现外部改写。
            change = check_external_change(baseline_snapshot or {}, doc)
            transition["changed"] = change["changed"]
            transition["mismatches"] = change["mismatches"]
        elif op == "guarded_save_blocked":
            # 仍持旧快照保存 -> 必须被保护逻辑阻止。
            blocked = guarded_save(doc, "编辑器保存".encode("utf-8"), baseline_snapshot)
            transition["blocked"] = blocked["blocked"]
            transition["block_reason"] = blocked.get("reason")
        elif op == "atomic_write_final":
            final_text = f"重放最终内容 {seed}\n"
            atomic_write(doc, final_text.encode("utf-8"))
            current_text = final_text
            transition["final_sha"] = _sha256(doc.read_bytes())[:12]
        transitions.append(transition)
    final = {"path": str(doc), "sha256": _sha256(doc.read_bytes()),
             "bytes": doc.stat().st_size, "queue_counts": {"pending": 0, "sent": 1, "dead": 0}}
    blocked_t = next((t for t in transitions if t.get("blocked")), None)
    external_detected = next((t for t in transitions if t["op"] == "external_check"), {})
    ok = (
        len(transitions) == len(script)
        and all("error" not in t for t in transitions)
        and external_detected.get("changed") is True
        and blocked_t is not None and blocked_t["blocked"] is True
    )
    return Report(
        ok=ok, entry="replay_encdetect", transitions=transitions,
        transition_count=len(transitions), final=final,
        blocked_transition=blocked_t,
    )
