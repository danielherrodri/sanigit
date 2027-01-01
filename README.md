# Sanigit

**Offline Git secret scanner in one Python file. It checks your working tree, `HEAD` and the full Git history in a single pass, and never prints, stores or exports the secret itself.**

[![CI and Release](https://img.shields.io/github/actions/workflow/status/danielherrodri/sanigit/release.yml?branch=main&label=CI%20and%20release)](https://github.com/danielherrodri/sanigit/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/sanigit)](https://pypi.org/project/sanigit/)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)](https://github.com/danielherrodri/sanigit/blob/main/pyproject.toml)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-10B981)](https://github.com/danielherrodri/sanigit/blob/main/sanigit.py)
[![100% offline](https://img.shields.io/badge/runtime-100%25%20offline-0EA5E9)](#why-sanigit)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366F1)](https://github.com/danielherrodri/sanigit/blob/main/LICENSE)

[Español](https://github.com/danielherrodri/sanigit/blob/main/README.es.md)

![Sanigit demo: it finds a GitHub token that was committed and then deleted (still in history) and an AWS secret key in a file that was never committed, shows a fingerprint instead of the value, and exits with code 1.](docs/demo.svg)

<sub>Recorded from [`demo/run.sh`](https://github.com/danielherrodri/sanigit/blob/main/demo/run.sh), which builds a throwaway repo with randomly generated fake secrets. Run it yourself (needs `git` and `python3`, no network):
`git clone https://github.com/danielherrodri/sanigit && bash sanigit/demo/run.sh`</sub>

> **Heads-up: the CLI speaks Spanish for now.** Flags, messages and JSON keys are in Spanish (`--umbral high` means "threshold high", `CRÍTICA` means "critical", `historial` means "history"). Everything you need is translated below.

## Why Sanigit

- **A deleted secret is still a leaked secret.** Sanigit scans three layers in one run: files on disk (including untracked ones), the committed `HEAD`, and every commit in `git rev-list --all`. Each finding says where it lives: on disk only, in `HEAD`, or in history, with the first commit, author and date.
- **Zero-leak output by default.** The secret value is never printed, saved or exported. You get the file, line, commit and a 12-character fingerprint (`PBKDF2-HMAC-SHA256`, 100,000 iterations, a fresh random salt per run) to spot the same secret in several places within one report. `--sin-huella` drops even that. Credentials inside URLs are redacted too.
- **One file, standard library only.** `sanigit.py` needs Python 3.8+ and the `git` binary. Copy it into an air-gapped box, a minimal container or a locked-down CI runner, verify its SHA-256, and run it.
- **Knows modern app stacks.** It tells a Supabase `anon` JWT from a `service_role` one, flags permissive `CREATE POLICY ... USING (true)` RLS policies, secret-looking values in public frontend variables (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`), AI keys in browser code, credentials in AI-agent and MCP config files, and source maps left in `dist/`, `.next/` or `build/` even when Git ignores them.
- **Looks inside archives.** ZIP and TAR (plain, gzip, bzip2, xz) are read in memory and findings are reported as `archive.zip!/path`.
- **Hardened Git calls.** Hooks, `fsmonitor`, custom SSH commands, object replacement, pagers and network access are all disabled for the Git subprocesses it runs; dangerous `GIT_*` variables are stripped.
- **Fails closed.** A file too large to read (`--max-mb`) still fails the run unless you pass `--permitir-omitidos`, so nobody can hide a key in a big file.

## Sanigit vs. Gitleaks

Gitleaks is excellent and much bigger. Here is an honest comparison:

| | Sanigit v1.1 | Gitleaks v8 |
| --- | --- | --- |
| **Secret value in output** | Never (ephemeral fingerprint, or none with `--sin-huella`). | Printed unless you pass `--redact`. |
| **Git scope in one run** | Disk + `HEAD` + full history, plus ignored build output (`dist/`, `.next/`, `build/`…). | `gitleaks git` and `gitleaks dir` are separate modes. |
| **App-aware checks** | Supabase roles, RLS policies, public frontend variables, AI/MCP configs, Mercado Pago. | General regex + entropy rules. |
| **Archives** | ZIP/TAR inspected in memory by default. | Archive scanning off by default. |
| **Distribution** | One Python file, no dependencies. | Single Go binary, Docker, Homebrew, official GitHub Action. |
| **Rule catalog and speed** | 39 content rules + 18 path rules, single-threaded Python. | 160+ providers, concurrent Go, much faster on huge monorepos. |
| **Formats** | Text, JSON, CSV. | Many, including SARIF and JUnit. |

**Pick Sanigit** if you want zero-leak output by default, app-stack checks and a single auditable file. **Pick Gitleaks** (or run both in CI) if you need the widest provider catalog, top speed on very large repos, custom `.toml` rules or SARIF.

## Install

Requirements: Python 3.8+ and `git` on your `PATH` (Linux, macOS or Windows).

```bash
# Run once without installing
uvx sanigit .

# Or install as a CLI
pipx install sanigit
sanigit .
```

Single file, verified against the release checksum:

```bash
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/sanigit.py
curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/SHA256SUMS.txt
grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -
python3 sanigit.py .
```

The target can also be a Git URL (`https://`, `ssh://`, `git@host:org/repo.git`); Sanigit audits a temporary bare clone and deletes it afterwards.

## Use it in a pre-commit hook

```bash
sanigit . --instalar-hooks pre-commit   # or pre-push, or ambos (both)
```

It keeps any hook you already have. Or write `.git/hooks/pre-commit` yourself:

```sh
#!/usr/bin/env sh
exec sanigit . --staged --umbral high
```

`--staged` checks only what is about to be committed, and catches a secret you added with `git add` even if you deleted it from disk afterwards.

## Use it in GitHub Actions

```yaml
name: Secret audit
on:
  pull_request:
  push:
    branches: ["main"]
permissions:
  contents: read
jobs:
  sanigit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # full history, so old commits are audited too
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Download and verify Sanigit v1.1.1
        run: |
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/sanigit.py
          curl -fsSLO https://github.com/danielherrodri/sanigit/releases/download/v1.1.1/SHA256SUMS.txt
          grep "  sanigit.py$" SHA256SUMS.txt | sha256sum -c -
      - name: Fail on high or critical findings
        run: python3 -B sanigit.py . --umbral high
```

## Adopting it in a repo with known issues

```bash
sanigit . --escribir-baseline sanigit-baseline.json   # record what is there today
sanigit . --baseline sanigit-baseline.json            # from now on, fail only on new secrets
```

The baseline never contains a secret value, but it holds its own salt, so keep it internal: a short, guessable password could be brute-forced offline from it. A single line can be silenced with a `sanigit:ignore` comment.

## CLI reference (flags translated)

| Flag | Meaning |
| --- | --- |
| `objetivo` | Target: a local folder or a Git URL. |
| `--solo-actual` | Current version only (disk + `HEAD`), skip history. |
| `--staged` | Only the index (`git add`), for pre-commit hooks. |
| `--umbral {low,medium,high,critical}` | Minimum severity shown, exported and causing exit code 1 (default `low`). |
| `--json PATH` / `--csv PATH` | Write a new JSON or CSV report; `-` writes to stdout and moves the human summary to stderr. Refuses to overwrite an existing file. |
| `--max-mb N` | Largest file read inside (default 5). Bigger files are still checked by name and fail the run. |
| `--permitir-omitidos` | Don't fail because of files over `--max-mb`; just report them. |
| `--excluir PATTERN` | Skip paths matching a `fnmatch` pattern, `.gitignore`-style. Repeatable. |
| `--sin-huella` | Don't print fingerprints. |
| `--baseline FILE` / `--escribir-baseline FILE` | Ignore known findings / record them. |
| `--instalar-hooks {pre-commit,pre-push,ambos}` | Install Git hooks without overwriting existing ones. |
| `--version`, `-h` | Version, help. |

Severity labels in the output: `CRÍTICA` critical, `ALTA` high, `MEDIA` medium, `BAJA` low.

## Exit codes

| Code | Meaning |
| :---: | --- |
| `0` | No findings at or above `--umbral`. |
| `1` | At least one finding at or above `--umbral`, or a file was too large to read inside. |
| `2` | Usage error (bad arguments, missing folder, invalid baseline). |
| `3` | Git or system failure (no `git`, corrupt repo, ownership error, clone failed, report file already exists). |

## What it detects

Keys and tokens for AWS, GitHub, GitLab, OpenAI, Anthropic, Groq, Hugging Face, Google (API, OAuth, service accounts), Stripe, Mercado Pago, Supabase, Polar, Slack, Telegram, SendGrid, Twilio, Mailgun, npm, PyPI, JFrog, DigitalOcean, Shopify and Azure Storage; private keys; passwords in database URIs; JWTs; high-entropy `PASSWORD` / `SECRET` / `TOKEN` / `API_KEY` assignments; and sensitive files such as `.env`, `.pem`, `.p12`, SSH identities, SQLite and Access databases, browser profiles, AI-agent credentials and public source maps. The full rule matrix, with severities, is in the [Spanish README](https://github.com/danielherrodri/sanigit/blob/main/README.es.md#matriz-real-de-detección).

## Known limits

- The CLI, its messages and its JSON keys are in Spanish only for now.
- Single-threaded Python: noticeably slower than Gitleaks on very large monorepos.
- 57 focused rules, not hundreds of providers. An unknown token format with low entropy can slip through.
- No SARIF output yet.
- Archives: 256 entries and 20 MiB uncompressed per container, no nested archives; 7z files are flagged by name only.
- It reports; it never edits your code or rewrites history. Rotate any secret that reached `HEAD` or history, even after you delete it.

## Development

```bash
python3 -B -m unittest -v           # tests build real temporary Git repos with synthetic secrets
python3 -B sanigit.py . --solo-actual
```

Releases are automated on merges to `main`; see [README.es.md](https://github.com/danielherrodri/sanigit/blob/main/README.es.md#publicar-una-nueva-versión).

## License

[MIT](https://github.com/danielherrodri/sanigit/blob/main/LICENSE)
