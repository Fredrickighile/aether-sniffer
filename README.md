# Aether Sniffer

**Find exposed secrets and unapproved AI calls in your code before it ships.**

<!-- Demo video: add the link here once it is uploaded -->

[![Release](https://img.shields.io/github/v/release/Fredrickighile/aether-sniffer?color=1D9E75)](https://github.com/Fredrickighile/aether-sniffer/releases)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)
[![CI](https://github.com/Fredrickighile/aether-sniffer/actions/workflows/aether-sniffer.yml/badge.svg)](https://github.com/Fredrickighile/aether-sniffer/actions)

---

## The problem

Two kinds of mistakes put company data at risk straight from a codebase:

1. **Hardcoded secrets.** An API key, token or database password gets committed to a repository. Anyone who can read the code, or a leaked copy of it, can use it.
2. **Shadow AI.** A developer connects an application to an outside AI service (OpenAI, Anthropic and others) without anyone approving it. Prompts and data now leave the organization's control.

Shadow AI is not hypothetical. IBM's 2025 Cost of a Data Breach report found that one in five organizations surveyed had a breach linked to it, and that organizations with high levels of shadow AI paid about USD 670,000 more per breach than those with little or none.

In Canada, organizations remain accountable under privacy law such as PIPEDA for personal information they pass to third parties, so an unreviewed call to an outside AI service can become a compliance question. Aether Sniffer does not decide compliance. It surfaces the call so a person can review it.

Aether Sniffer checks for both problems in one local scan, and it is built to fail loudly: if a scan cannot finish, it never reports your code as clean.

---

## See it work

```
$ aether-sniffer scan ./my-project

 CRITICAL  Exposed AWS Access Key ID
   Location:   my-project/app.py
   Match:      AKIA...MPLE
   Confidence: 60%
   Fix:        Immediately deactivate in the AWS IAM console. Check CloudTrail
               for unauthorized activity in the last 90 days.

 CRITICAL  Shadow AI: OpenAI endpoint detected
   Location:   my-project/app.py
   Match:      OpenAI API endpoint
   Confidence: 90%
```

(Abridged. The real output is an interactive terminal view; `--output json` and `--output pdf` are also available.)

---

## Quick start

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Fredrickighile/aether-sniffer/main/scripts/install.ps1 | iex
```

**Linux / macOS:**

```bash
curl -sSL https://raw.githubusercontent.com/Fredrickighile/aether-sniffer/main/scripts/install.sh | sh
```

Open a new terminal, then:

```bash
aether-sniffer --version
aether-sniffer scan /path/to/project
```

The Windows installer verifies the download's SHA-256 checksum and installs to your user folder (no admin rights). Tested on Windows 11 and Kali Linux (amd64). macOS binaries are built by the release pipeline but have not been tested.

**Build from source** (Go 1.26.3 or newer):

```bash
git clone https://github.com/Fredrickighile/aether-sniffer.git
cd aether-sniffer && go build -o aether-sniffer .
```

---

## Use it in CI

The exit code is the contract:

| Code | Meaning |
| ---- | ------- |
| 0 | Scan completed, no CRITICAL findings |
| 1 | At least one CRITICAL finding |
| 2 | Scan did not complete (timeout or scanner error). Results are not trustworthy |

```yaml
name: Aether Sniffer
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install
        run: curl -sSL https://raw.githubusercontent.com/Fredrickighile/aether-sniffer/main/scripts/install.sh | sh
      - name: Scan
        run: aether-sniffer scan . --output json
```

The step fails on exit code 1 or 2. To stop a merge, mark the check as required in your branch protection rules.

The default scan timeout is 30 seconds (maximum 5 minutes). For large projects: `AETHER_TIMEOUT=2m aether-sniffer scan .`

---

## How it works

```
aether-sniffer scan <path>
        |
        v
 orchestrator  (one shared timeout and rate limiter)
   |-- secrets scanner ----> regex patterns -> entropy filter -> redaction
   '-- Shadow AI scanner --> AI-provider endpoint patterns
        |
        v
 one result per scanner (findings + error status)
        |-- a scanner failed, timed out or never ran -> "incomplete": exit 2, no sync
        |-- any CRITICAL finding                       -> exit 1
        '-- otherwise                                  -> exit 0
```

**Design decisions**

- **Local first.** Scanning runs on your machine. Source code is never uploaded.
- **Redaction.** Secrets are never stored in full. Only the first and last four characters are shown (`AKIA...MPLE`), enough to find and rotate the key.
- **Fail closed.** Early versions treated a timed-out scan as a pass. Now any timeout, scanner error or missing scanner result exits with code 2, and incomplete results are never synced as "complete".
- **Entropy filtering, and its limit.** Shannon entropy removes low-randomness matches. It is applied to the whole match, including fixed prefixes, so it is a weak filter for structured keys. AWS's documented example key still scores 60% confidence.
- **Concurrency.** The two scanners run in parallel under one timeout and one rate limiter. Each scanner walks the file tree sequentially.

---

## Optional dashboard

```bash
aether-sniffer login
aether-sniffer scan /path/to/project --sync
```

Sync is opt-in. It sends finding metadata only (file paths, titles, descriptions, severity, redacted previews), never source code. API keys are stored as bcrypt hashes. The hosted dashboard runs on a free tier and can take up to a minute to wake up, so the CLI waits up to 90 seconds.

---

## Limitations

- Detection is pattern-based (regex plus entropy). It can miss secrets in unusual formats and can raise false positives.
- Shadow AI detection finds hardcoded endpoint URLs, not AI libraries loaded through SDK imports.
- It scans the working tree, not git history.
- Cloud auditing (`aether-sniffer cloud`, AWS/Azure/GCP) is implemented but experimental and untested against live accounts.
- macOS builds are untested.

---

## Roadmap

- [ ] Detect AI SDK imports, not just endpoint URLs
- [ ] Scan git history
- [ ] Verify cloud auditors against live accounts
- [ ] Checksum verification in the Linux/macOS installer
- [ ] Test macOS binaries

---

## Contributing and license

Pull requests are welcome. Apache 2.0, see [LICENSE](LICENSE).

*Built with Go, Bubble Tea and Lip Gloss. 2026 Fred Ighile.*
