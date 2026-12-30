# 📧 Email Header Checker

A small educational tool that reads **email headers you paste** and explains
them in plain **English and Bengali**: where the mail travelled, whether the
sender addresses agree, and what the SPF / DKIM / DMARC checks said. Built to
help people spot spoofed mail and defend their own inboxes.

Everything runs **locally**. It only reads the text you paste — nothing is
uploaded, fetched or sent anywhere.

> ⚠️ Headers can be faked, and this tool **cannot prove who really sent a
> mail**. It shows warning signs so you can verify another way before
> clicking links or replying.

## What it checks

- **Received chain** — each server that handled the mail (read bottom-up:
  the last line is where it started)
- **From vs Reply-To mismatch** — replies secretly going somewhere else
- **Return-Path mismatch** — normal for newsletters, odd for a person
- **SPF** — was the sending server allowed for that domain?
- **DKIM** — does the message carry a valid domain signature?
- **DMARC** — what does the domain owner's policy say about failed mail?
- **More than one From header** — real mail has exactly one; extra ones
  are a spoofing trick
- **Punycode (`xn--`) domains** — may hide look-alike letters imitating
  a real domain
- Missing **Message-ID** / **Date**, and a simple suspicion score

## How to get headers

In Gmail: open the mail → ⋮ menu → **Show original**. In Outlook: open the
mail → … → **View message source**. Copy the header block and paste it here.

## Two ways to use it

### 1. Browser demo (no install)

Open `index.html`, paste the headers, read the verdict. Works on phone and
computer, fully offline.

### 2. Python CLI

```bash
python3 email_header_checker.py headers.txt   # from a saved file
python3 email_header_checker.py               # paste, then Ctrl-D
```

Example output (shortened):

```text
Suspicion score : 75/100
Verdict         : Suspicious — do not click links or reply until verified another way.
রায়             : সন্দেহজনক — অন্য উপায়ে যাচাই না করে link-এ click বা reply করবেন না।
  [high] Reply-To domain (totally-different.example) differs from From ...
  [high] SPF: fail. ... A fail is a strong warning sign.
```

## Tests

```bash
python3 -m unittest test_email_header_checker -v
```

## What I learned

- The **display name** ("Bank Support") means nothing — domains and
  authentication results are what matter.
- **SPF, DKIM and DMARC** each answer a different question; together they
  make spoofing much harder.
- The **Received chain is read bottom-up** to find where a mail really
  started.

## Safety note

This is a **defensive learning tool**. It only reads headers you paste.
Never click links or send money based on an email alone — verify through
an official app, website or phone number you already trust.
