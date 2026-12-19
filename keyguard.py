#!/usr/bin/env python3
"""KeyGuard - offline secret scanner for folders and repos.

Run it before you commit, zip, or share a project. KeyGuard finds API keys,
tokens, and private keys, prints a redacted report (never the full secret),
and exits non-zero so CI and pre-commit hooks can block the leak.
One file, zero dependencies, nothing leaves your machine.
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import json
import re
import sys
import time
from pathlib import Path

VERSION = "0.1.0"

# Same Pro signing key family as Safe Router / CostCap: one pack license.
LICENSE_PUBLIC_MODULUS_HEX = "8804DF9D4F57AC972F6CA7E3C27B7261D38178B6B99BB73E221114583E983D5C56855CA87E02B1C511A83E016D941DA458214BE95EE043400019EE4C7EEB0A4C931C966ADF8216CA81CC6B9015303AC6E75BF81E5F6FB7C723C8747C04748F2985C0A3878C132CE0BE3CA5244160EE626A9F0E967D4BC3931251D1BA8C35A0F2661390A236FCF5358D55E4DDE255DE84DEC654D330BBEB2FBB47D80A39DAA8EAC549FF890F31FBC07E1C2CF70C349C9630598C32E265E91B799C32B2713167590430093F665402C361FB1A309073F5DEE57EE2454BBDA490F2AFD03D5904F2136331C830F08747F3BED0D2F60581F2EF733845EC9C382ECD00104053E506E727"
LICENSE_PUBLIC_EXPONENT = 65537
SUPPORT_URL = "https://github.com/meromeropi11-CPU/keyguard"

RULES: list[tuple[str, re.Pattern]] = [
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("generic-secret", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token)"
        r"\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]")),
]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             "dist", "build", ".next", "target"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
                 ".zip", ".gz", ".tar", ".exe", ".dll", ".so", ".dylib",
                 ".mp3", ".mp4", ".woff", ".woff2", ".pyc"}
PLACEHOLDERS = ("example", "placeholder", "your-", "your_", "xxxx", "changeme",
                "dummy", "sample", "test-key", "sk-test", "<", "${", "os.environ",
                "process.env", "getenv")
MAX_FILE_BYTES = 1_000_000


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_license(key: str) -> dict | None:
    try:
        payload_b64, signature_b64 = key.strip().split(".", 1)
        payload = _b64url_decode(payload_b64)
        signature = int.from_bytes(_b64url_decode(signature_b64), "big")
        modulus = int(LICENSE_PUBLIC_MODULUS_HEX, 16)
        if signature >= modulus:
            return None
        encoded = pow(signature, LICENSE_PUBLIC_EXPONENT, modulus).to_bytes(
            (modulus.bit_length() + 7) // 8, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420")
        expected_tail = digest_info + hashlib.sha256(payload).digest()
        if not encoded.startswith(b"\x00\x01") or not encoded.endswith(expected_tail):
            return None
        padding = encoded[2:-len(expected_tail)]
        if not padding.endswith(b"\x00") or set(padding[:-1]) != {0xFF}:
            return None
        data = json.loads(payload)
        if data.get("plan") != "pro":
            return None
        if data.get("exp") is not None and data["exp"] < time.time():
            return None
        return data
    except Exception:
        return None


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return secret[:2] + "***"
    return f"{secret[:4]}...{secret[-2:]} ({len(secret)} chars)"


def load_ignore(root: Path) -> list[str]:
    path = root / ".keyguardignore"
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(errors="ignore").splitlines()
            if line.strip() and not line.startswith("#")]


def is_ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat.rstrip("/") + "/*")
               for pat in patterns)


def scan_file(path: Path, rules) -> list[dict]:
    findings = []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        text = path.read_text(errors="strict")
    except (OSError, UnicodeDecodeError):
        return findings
    for lineno, line in enumerate(text.splitlines(), 1):
        if "keyguard:allow" in line:
            continue
        lowered = line.lower()
        for name, pattern in rules:
            for match in pattern.finditer(line):
                secret = match.group(1) if match.groups() else match.group(0)
                if any(marker in lowered for marker in PLACEHOLDERS):
                    continue
                findings.append({
                    "file": str(path), "line": lineno, "rule": name,
                    "preview": redact(secret),
                })
    return findings


def scan(root: Path, rules) -> list[dict]:
    ignore = load_ignore(root)
    findings = []
    if root.is_file():
        return scan_file(root, rules)
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() in SKIP_SUFFIXES:
            continue
        rel = str(path.relative_to(root))
        if is_ignored(rel, ignore):
            continue
        for finding in scan_file(path, rules):
            finding["file"] = rel
            findings.append(finding)
    return findings


def load_custom_rules(path: Path):
    data = json.loads(path.read_text())
    return [(str(item["name"]), re.compile(item["pattern"])) for item in data]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="KeyGuard secret scanner")
    parser.add_argument("path", nargs="?", default=".", type=Path)
    parser.add_argument("--json", action="store_true", help="JSON report")
    parser.add_argument("--rules", type=Path,
                        help="Pro: extra rules JSON [{name, pattern}]")
    parser.add_argument("--license", default="",
                        help="Pro license key (or set KEYGUARD_LICENSE)")
    args = parser.parse_args(argv)

    rules = list(RULES)
    if args.rules:
        import os
        key = args.license or os.environ.get("KEYGUARD_LICENSE", "")
        if verify_license(key) is None:
            print("Custom rules are a Pro feature ($19 launch / $29, one-time).",
                  file=sys.stderr)
            print(f"Details: {SUPPORT_URL}", file=sys.stderr)
            return 2
        rules.extend(load_custom_rules(args.rules))

    if not args.path.exists():
        print(f"not found: {args.path}", file=sys.stderr)
        return 2
    findings = scan(args.path, rules)
    if args.json:
        print(json.dumps({"version": VERSION, "findings": findings}, indent=2))
    elif findings:
        for item in findings:
            print(f"{item['file']}:{item['line']}  [{item['rule']}]  {item['preview']}")
        print(f"\n{len(findings)} potential secret(s) found. "
              "Rotate them if they were ever shared.")
    else:
        print("No secrets found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
