#!/usr/bin/env python3
"""
Hash Identifier — مشروعك الأول في Cybersecurity-Projects.

الفكرة ببساطة:
    لا نستطيع معرفة نوع الـ hash يقينًا من شكله وحده دائمًا،
    لأن أكثر من algorithm قد ينتج الطول نفسه.
    لذلك الأداة تعطي احتمالات مرتبة مع سبب كل احتمال (confidence + reason)،
    بدل ادعاء نتيجة واحدة مؤكدة.

أمثلة:
    python3 hash_identifier.py 5d41402abc4b2a76b9719d911017c592
    python3 hash_identifier.py --file hashes.txt --format json --output report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class Candidate:
    algorithm: str
    confidence: str  # high | medium | low
    reason: str


# أطوال hex الشائعة: الطول وحده لا يكفي، لكنه أول مرشّح (filter).
HEX_LENGTHS: dict[int, list[tuple[str, str]]] = {
    32: [("MD5", "128-bit digest = 32 hex chars"),
         ("NTLM", "128-bit digest = 32 hex chars (same shape as MD5)")],
    40: [("SHA-1", "160-bit digest = 40 hex chars"),
         ("RIPEMD-160", "160-bit digest = 40 hex chars")],
    56: [("SHA-224", "224-bit digest = 56 hex chars"),
         ("SHA3-224", "224-bit digest = 56 hex chars")],
    64: [("SHA-256", "256-bit digest = 64 hex chars"),
         ("SHA3-256", "256-bit digest = 64 hex chars"),
         ("BLAKE2s-256", "256-bit digest = 64 hex chars")],
    96: [("SHA-384", "384-bit digest = 96 hex chars"),
         ("SHA3-384", "384-bit digest = 96 hex chars")],
    128: [("SHA-512", "512-bit digest = 128 hex chars"),
          ("SHA3-512", "512-bit digest = 128 hex chars"),
          ("BLAKE2b-512", "512-bit digest = 128 hex chars")],
}

# صيغ لها prefix مميز، فالتعرف عليها أدق.
PREFIX_PATTERNS: list[tuple[str, str, str]] = [
    (r"^\$2[aby]\$\d{2}\$.{53}$", "bcrypt", "starts with $2a$/$2b$/$2y$ + cost"),
    (r"^\$argon2(id|i|d)\$", "Argon2", "starts with $argon2id$/$argon2i$/$argon2d$"),
    (r"^\$6\$.+\$.+", "SHA-512 crypt (Linux shadow)", "starts with $6$"),
    (r"^\$5\$.+\$.+", "SHA-256 crypt (Linux shadow)", "starts with $5$"),
    (r"^\$1\$.+\$.+", "MD5 crypt (Linux shadow)", "starts with $1$"),
    (r"^\$P\$[./0-9A-Za-z]{31}$", "phpass (WordPress/phpBB)", "starts with $P$"),
    (r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{16,}$", "hash:salt (generic)", "hex hash followed by :salt"),
]


def identify(value: str) -> list[Candidate]:
    """يرجع احتمالات مرتبة من الأقوى للأضعف، مع سبب كل احتمال."""
    v = value.strip()
    if not v:
        return []

    for pattern, name, reason in PREFIX_PATTERNS:
        if re.match(pattern, v):
            return [Candidate(name, "high", reason)]

    if re.fullmatch(r"[0-9a-fA-F]+", v):
        hits = HEX_LENGTHS.get(len(v), [])
        if hits:
            # أول مرشح هو الأشهر عمليًا، والبقية تبقى احتمالات حقيقية.
            return [
                Candidate(name, "medium" if i == 0 else "low", reason)
                for i, (name, reason) in enumerate(hits)
            ]
        return [Candidate("unknown hex", "low",
                          f"hex string of {len(v)} chars matches no common digest length")]

    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v) and len(v) % 4 == 0:
        return [Candidate("Base64-encoded digest (unknown algorithm)", "low",
                          "Base64 charset; decode first, then check the byte length")]

    return [Candidate("unknown", "low", "no known hash shape matched")]


def build_report(values: list[str]) -> dict:
    return {
        "tool": "hash_identifier",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(values),
        "results": [
            {"input": v, "candidates": [asdict(c) for c in identify(v)]}
            for v in values
        ],
    }


def render_text(report: dict) -> str:
    lines = [f"Hash Identifier — {report['generated_at']}", "=" * 60]
    for item in report["results"]:
        lines.append(f"\nInput: {item['input']}")
        for c in item["candidates"]:
            lines.append(f"  [{c['confidence']:>6}] {c['algorithm']} — {c['reason']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Identify likely hash algorithms from their shape (with reasons)."
    )
    parser.add_argument("hashes", nargs="*", help="one or more hash strings")
    parser.add_argument("--file", type=Path, help="file with one hash per line")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--output", type=Path, help="write the report to this file")
    args = parser.parse_args(argv)

    values = list(args.hashes)
    if args.file:
        try:
            values += [ln.strip() for ln in args.file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 2

    if not values:
        parser.error("give at least one hash, or use --file")

    report = build_report(values)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) if args.format == "json" else render_text(report)

    if args.output:
        try:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"report written to {args.output} ({report['count']} hash(es))")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
