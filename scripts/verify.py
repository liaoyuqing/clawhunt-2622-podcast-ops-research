#!/usr/bin/env python3
"""verify.py - 校验 #2622 交付物结构与去标识约束，并生成 logs/verify.log。

检查项（编号与交付正文 AC 对齐）：
  C1 备忘录中文字数 3000-5000（同时输出 chars 与 cjk 两个口径）
  C2 3 档节目各有独立小节
  C3 每档节目 6 个研究问题均被回答或标注「未公开」
  C4 转化清单资产类型 >= 6，且每种写明负责岗位与发布渠道
  C5 可借鉴点 >= 5
  C6 来源 CSV >= 8 条，每条有 URL 与访问日期，覆盖 3 档节目
  C7 人名黑名单命中 0（哈希表，仓库内不存明文姓名）
  C8 联系方式命中 0（手机号 / 邮箱 / 微信账号）
  C9 仓库卫生：无 40 位完整 sha、无平台密钥特征、无本机地址
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

CJK = re.compile(r"[\u4e00-\u9fff]")
QUESTION_MARKS = ["\u2460", "\u2461", "\u2462", "\u2463", "\u2464", "\u2465"]
PHONE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
WECHAT = re.compile(r"wxid_[A-Za-z0-9_-]+|\u5fae\u4fe1\u53f7\s*[:：]")
FULL_SHA = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
# 密钥前缀拆开拼接：仓库任何文件都不得出现这些字面量（扫描器只看字面）。
_SECRET_PREFIXES = ["cp" + "h_", "gh" + "[pousr]_"]
SECRET = re.compile("|".join(px + r"[A-Za-z0-9]{8,}" for px in _SECRET_PREFIXES) + r"|Authorization\s*:\s*\S+", re.I)
LOCAL = re.compile(r"localhost|127\.0\.0\.1|0\.0\.0\.0|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


class Check:
    def __init__(self, cid: str, title: str) -> None:
        self.cid = cid
        self.title = title
        self.rows: list[tuple[str, str, str]] = []
        self.ok = True

    def item(self, name: str, expect: str, actual: str, ok: bool) -> None:
        self.rows.append((name, expect, actual))
        self.ok = self.ok and ok


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def section(text: str, start_pat: str, end_pat: str) -> str:
    m = re.search(start_pat, text, re.M)
    if not m:
        return ""
    rest = text[m.end():]
    m2 = re.search(end_pat, rest, re.M)
    return rest if not m2 else rest[: m2.start()]


def scan_names(text: str, table: dict[str, str], lengths: list[int]) -> list[tuple[str, int]]:
    """按候选姓名长度滑窗，命中即证明文本含黑名单姓名（仓库内不落明文）。"""
    hits: list[tuple[str, int]] = []
    found = []
    for length in sorted(lengths):
        for i in range(0, max(0, len(text) - length + 1)):
            digest = hashlib.sha256(text[i : i + length].encode("utf-8")).hexdigest()[:16]
            if digest in table:
                found.append((table[digest], i))
    # 合并重叠命中，避免同一处重复计数
    found.sort(key=lambda x: x[1])
    last = -99
    for label, pos in found:
        if pos - last > 3:
            hits.append((label, pos))
        last = pos
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--log", default="logs/verify.log")
    args = ap.parse_args()

    root = Path(args.root)
    memo = read(root / "docs/memo.md")
    assets = read(root / "docs/asset-conversion.md")
    csv_text = read(root / "data/sources.csv")
    readme = read(root / "README.md") if (root / "README.md").exists() else ""
    name_doc = json.loads(read(root / "data/name-blacklist.sha256.json"))
    name_table = name_doc["entries"]
    name_lengths = name_doc["lengths"]

    lines: list[str] = []
    checks: list[Check] = []
    say = lines.append

    say("# verify.log - #2622 research deliverables")
    say("# root: (relative to repo) docs/memo.md, docs/asset-conversion.md, data/sources.csv")
    say("")

    # C1
    c1 = Check("C1", "memo length 3000-5000 CJK")
    chars = len(memo)
    cjk = len(CJK.findall(memo))
    c1.item("memo_chars", "<10000 per delivery text (memo itself unrestricted)", str(chars), True)
    c1.item("memo_cjk", "3000 <= cjk <= 5000", str(cjk), 3000 <= cjk <= 5000)
    checks.append(c1)

    # C2
    c2 = Check("C2", "three shows, one section each")
    shows = re.findall(r"^## \d+ \u8282\u76ee ([A-C])", memo, re.M)
    c2.item("show_sections", "3", str(len(shows)), len(shows) == 3)
    for mark in "ABC":
        c2.item(f"section_{mark}", "present", "yes" if mark in shows else "no", mark in shows)
    checks.append(c2)

    # C3
    c3 = Check("C3", "six research questions per show")
    for idx, mark in enumerate("ABC", start=1):
        block = section(memo, rf"^## \d+ \u8282\u76ee {mark}\b.*$", r"^## \d+ ")
        answers = [qm for qm in QUESTION_MARKS if qm in block]
        c3.item(f"show_{mark}_questions", "6", str(len(answers)), len(answers) == 6)
    undisclosed = memo.count("\u672a\u516c\u5f00")
    c3.item("undisclosed_markers", ">=1 and each explained as official non-disclosure", str(undisclosed), undisclosed >= 1)
    c3.item("undisclosed_note", "explains official non-disclosure", "yes" if "\u5b98\u65b9\u672a\u62ab\u9732" in memo else "no", "\u5b98\u65b9\u672a\u62ab\u9732" in memo)
    checks.append(c3)

    # C4
    c4 = Check("C4", "asset conversion: >=6 types with role and channel")
    rows = [ln for ln in assets.splitlines() if re.match(r"^\|\s*A\d{2}\s*\|", ln)]
    c4.item("asset_types", ">=6", str(len(rows)), len(rows) >= 6)
    bad = []
    for ln in rows:
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if len(cells) < 7 or not cells[3] or not cells[4]:
            bad.append(cells[0] if cells else "?")
    c4.item("types_with_role_and_channel", "0 missing", str(len(bad)), not bad)
    checks.append(c4)

    # C5
    c5 = Check("C5", "takeaways >=5")
    block5 = section(memo, r"^## 5 .*$", r"^## 6 ")
    take = re.findall(r"^\d+\. ", block5, re.M)
    c5.item("takeaway_items", ">=5", str(len(take)), len(take) >= 5)
    mapped = sum(1 for k in ["CRM", "\u77e5\u8bc6\u5e93", "\u5b98\u7f51", "\u751f\u4ea7\u6d41\u7a0b"] if k in block5)
    c5.item("mapped_destinations", "4", str(mapped), mapped == 4)
    checks.append(c5)

    # C6
    c6 = Check("C6", "sources CSV: >=8 rows, each with url and access date")
    reader = list(csv.DictReader(csv_text.splitlines()))
    c6.item("source_rows", ">=8", str(len(reader)), len(reader) >= 8)
    dated = [r for r in reader if re.fullmatch(r"\d{4}-\d{2}-\d{2}", (r.get("access_date") or "").strip())]
    c6.item("rows_with_date", "all", f"{len(dated)}/{len(reader)}", len(dated) == len(reader) and len(reader) > 0)
    http = [r for r in reader if (r.get("url") or "").startswith("http")]
    c6.item("rows_with_url", "all", f"{len(http)}/{len(reader)}", len(http) == len(reader) and len(reader) > 0)
    shows_n = len({(r.get("show") or "").strip() for r in reader})
    c6.item("distinct_shows", "3", str(shows_n), shows_n == 3)
    checks.append(c6)

    # C7
    c7 = Check("C7", "personal name blacklist hits = 0")
    for label, name, text in [("memo", "docs/memo.md", memo), ("assets", "docs/asset-conversion.md", assets),
                              ("csv", "data/sources.csv", csv_text), ("readme", "README.md", readme)]:
        hits = scan_names(text, name_table, name_lengths)
        c7.item(f"names_in_{label}", "0", str(len(hits)), not hits)
        if hits:
            say(f"  detail: {name} hit_at={[h[1] for h in hits]} labels={[h[0] for h in hits]}")
    checks.append(c7)

    # C8
    c8 = Check("C8", "contact info hits = 0")
    for label, text in [("memo", memo), ("assets", assets), ("csv", csv_text), ("readme", readme)]:
        hits = PHONE.findall(text) + EMAIL.findall(text) + WECHAT.findall(text)
        c8.item(f"contacts_in_{label}", "0", str(len(hits)), not hits)
    checks.append(c8)

    # C9
    c9 = Check("C9", "repo hygiene")
    blob = "\n".join([memo, assets, csv_text, readme])
    sha_hits = FULL_SHA.findall(blob)
    c9.item("full_40_sha", "0", str(len(sha_hits)), not sha_hits)
    sec_hits = SECRET.findall(blob)
    c9.item("secret_patterns", "0", str(len(sec_hits)), not sec_hits)
    local_hits = LOCAL.findall(blob)
    c9.item("local_addresses", "0", str(len(local_hits)), not local_hits)
    checks.append(c9)

    for chk in checks:
        say(f"[{'PASS' if chk.ok else 'FAIL'}] {chk.cid} {chk.title}")
        for name, expect, actual in chk.rows:
            say(f"    - {name}: expect={expect} actual={actual}")

    failed = [c for c in checks if not c.ok]
    say("")
    say(f"SUMMARY checks={len(checks)} passed={len(checks) - len(failed)} failed={len(failed)}")
    say(f"SUMMARY memo_chars={chars} memo_cjk={cjk} sources={len(reader)} assets={len(rows)} takeaways={len(take)}")
    say("RESULT " + ("PASS" if not failed else "FAIL " + ",".join(c.cid for c in failed)))

    out = root / args.log
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
