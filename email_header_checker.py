"""Email Header Checker — educational, defender-focused.

Reads email headers YOU paste and explains, in plain English and
Bengali, where the message travelled (Received chain), whether the
sender addresses agree (From / Reply-To / Return-Path), and what the
SPF, DKIM and DMARC checks said. It only reads the pasted text —
nothing is uploaded, fetched or sent anywhere.

Usage:
    python3 email_header_checker.py headers.txt
    python3 email_header_checker.py            # paste, then Ctrl-D
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field


@dataclass
class Finding:
    level: str      # high | medium | low | good
    en: str
    bn: str


@dataclass
class Report:
    headers: dict[str, list[str]]
    received_count: int
    auth: dict[str, str]           # spf / dkim / dmarc -> result word
    score: int                     # 0 looks fine .. 100 very suspicious
    verdict_en: str
    verdict_bn: str
    findings: list[Finding] = field(default_factory=list)


def parse_headers(raw: str) -> dict[str, list[str]]:
    """Parse 'Name: value' lines, joining folded continuation lines."""
    headers: dict[str, list[str]] = {}
    current = None
    for line in raw.splitlines():
        if not line.strip():
            if headers:
                break               # blank line = headers ended, body begins
            continue
        if line[:1] in (" ", "\t") and current:
            headers[current][-1] += " " + line.strip()
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$", line)
        if match:
            current = match.group(1).lower()
            headers.setdefault(current, []).append(match.group(2).strip())
        else:
            current = None
    return headers


def _domain_of(value: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", value or "")
    return match.group(1).lower().rstrip(".") if match else ""


def _first(headers: dict[str, list[str]], name: str) -> str:
    values = headers.get(name, [])
    return values[0] if values else ""


def check_headers(raw: str) -> Report:
    headers = parse_headers(raw)
    findings: list[Finding] = []
    score = 0

    if not headers:
        return Report(headers, 0, {}, 0,
                      "No headers found — paste the full header block.",
                      "কোনো header পাওয়া যায়নি — পুরো header অংশটা paste করুন।")

    # --- Received chain: each server that handled the mail adds one ---
    received = headers.get("received", [])
    if received:
        findings.append(Finding("low",
            f"Received chain has {len(received)} hop(s) — read bottom-up: "
            "the last line is where the mail started.",
            f"Received chain-এ {len(received)}টি ধাপ আছে — নিচ থেকে উপরে পড়ুন: "
            "সবার নিচের লাইনটাই mail শুরুর জায়গা।"))
    else:
        score += 15
        findings.append(Finding("medium",
            "No Received lines — real delivered mail always has them.",
            "Received লাইন নেই — আসল delivered mail-এ সবসময় থাকে।"))

    # --- Sender address agreement ---
    from_domain = _domain_of(_first(headers, "from"))
    reply_domain = _domain_of(_first(headers, "reply-to"))
    return_domain = _domain_of(_first(headers, "return-path"))

    if not from_domain:
        score += 20
        findings.append(Finding("high",
            "No usable From address found.",
            "ব্যবহারযোগ্য From ঠিকানা পাওয়া যায়নি।"))
    if reply_domain and from_domain and reply_domain != from_domain:
        score += 30
        findings.append(Finding("high",
            f"Reply-To domain ({reply_domain}) differs from From "
            f"({from_domain}) — replies would go somewhere else.",
            f"Reply-To domain ({reply_domain}) আর From ({from_domain}) "
            "আলাদা — reply অন্য জায়গায় যাবে।"))
    # A real message has exactly one From header (RFC 5322). Two or more
    # is a classic spoofing trick: mail apps show one, filters check another.
    if len(headers.get("from", [])) > 1:
        score += 30
        findings.append(Finding("high",
            f"More than one From header ({len(headers['from'])}) — real "
            "mail has exactly one; this is a spoofing trick.",
            f"একাধিক From header ({len(headers['from'])}টি) — আসল mail-এ "
            "ঠিক একটাই থাকে; এটা spoofing-এর কৌশল।"))

    # Punycode (xn--) domains hide look-alike letters from other alphabets,
    # e.g. a fake bank domain that only LOOKS like the real one.
    for label, domain in (("From", from_domain), ("Reply-To", reply_domain),
                          ("Return-Path", return_domain)):
        if "xn--" in domain:
            score += 20
            findings.append(Finding("medium",
                f"{label} domain ({domain}) is punycode (xn--) — it may "
                "hide look-alike letters imitating a real domain.",
                f"{label} domain ({domain}) punycode (xn--) — আসল domain-এর "
                "মতো দেখতে নকল অক্ষর লুকানো থাকতে পারে।"))

    if return_domain and from_domain and return_domain != from_domain:
        score += 15
        findings.append(Finding("medium",
            f"Return-Path domain ({return_domain}) differs from From "
            f"({from_domain}) — common for newsletters, odd for a person.",
            f"Return-Path domain ({return_domain}) আর From ({from_domain}) "
            "আলাদা — newsletter-এ স্বাভাবিক, ব্যক্তিগত mail-এ অদ্ভুত।"))

    # --- SPF / DKIM / DMARC from Authentication-Results ---
    auth_text = " ".join(headers.get("authentication-results", [])).lower()
    auth: dict[str, str] = {}
    for name in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{name}\s*=\s*(\w+)", auth_text)
        if match:
            auth[name] = match.group(1)

    explain = {
        "spf": ("SPF checks the sending server is allowed for that domain.",
                "SPF যাচাই করে sending server ওই domain-এর অনুমোদিত কিনা।"),
        "dkim": ("DKIM checks the message carries a valid domain signature.",
                 "DKIM যাচাই করে message-এ domain-এর বৈধ signature আছে কিনা।"),
        "dmarc": ("DMARC checks the domain owner's policy for failed mail.",
                  "DMARC যাচাই করে ব্যর্থ mail নিয়ে domain মালিকের নীতি।"),
    }
    if not auth:
        score += 15
        findings.append(Finding("medium",
            "No Authentication-Results — SPF/DKIM/DMARC results are missing.",
            "Authentication-Results নেই — SPF/DKIM/DMARC ফলাফল পাওয়া যায়নি।"))
    for name, result in auth.items():
        en, bn = explain[name]
        if result == "pass":
            findings.append(Finding("good", f"{name.upper()}: pass. {en}",
                                    f"{name.upper()}: pass। {bn}"))
        elif result in ("fail", "softfail", "hardfail"):
            score += 25
            findings.append(Finding("high",
                f"{name.upper()}: {result}. {en} A fail is a strong warning sign.",
                f"{name.upper()}: {result}। {bn} Fail হওয়া বড় সতর্ক সংকেত।"))
        else:
            score += 8
            findings.append(Finding("medium",
                f"{name.upper()}: {result}. {en}",
                f"{name.upper()}: {result}। {bn}"))

    # --- Small extras ---
    if not _first(headers, "message-id"):
        score += 8
        findings.append(Finding("medium",
            "No Message-ID — normal mail software almost always adds one.",
            "Message-ID নেই — সাধারণ mail software প্রায় সবসময় যোগ করে।"))
    if not _first(headers, "date"):
        score += 5
        findings.append(Finding("low",
            "No Date header found.", "Date header পাওয়া যায়নি।"))

    score = max(0, min(100, score))
    if score >= 50:
        verdict_en = "Suspicious — do not click links or reply until verified another way."
        verdict_bn = "সন্দেহজনক — অন্য উপায়ে যাচাই না করে link-এ click বা reply করবেন না।"
    elif score >= 20:
        verdict_en = "Some warning signs — check carefully before trusting it."
        verdict_bn = "কিছু সতর্ক সংকেত আছে — বিশ্বাস করার আগে ভালো করে যাচাই করুন।"
    else:
        verdict_en = "No strong warning signs in these headers."
        verdict_bn = "এই header-গুলোতে বড় কোনো সতর্ক সংকেত নেই।"
    return Report(headers, len(received), auth, score,
                  verdict_en, verdict_bn, findings)


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        with open(argv[1], encoding="utf-8", errors="ignore") as f:
            raw = f.read()
    else:
        print("Paste the email headers, then press Ctrl-D:")
        raw = sys.stdin.read()
    r = check_headers(raw)
    print(f"\nSuspicion score : {r.score}/100")
    print(f"Verdict         : {r.verdict_en}")
    print(f"রায়             : {r.verdict_bn}")
    print(f"Received hops   : {r.received_count}")
    if r.auth:
        print("Authentication  : " +
              ", ".join(f"{k.upper()}={v}" for k, v in r.auth.items()))
    for f in r.findings:
        print(f"  [{f.level}] {f.en}")
        print(f"         {f.bn}")
    print("\nNote: this only reads the headers you pasted — "
          "it cannot prove who really sent the mail.")
    print("নোট: এটা শুধু আপনার paste করা header পড়ে — "
          "আসল প্রেরক কে, তা প্রমাণ করতে পারে না।")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
