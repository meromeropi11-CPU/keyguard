# KeyGuard

Offline secret scanner for folders and repos. One Python file, zero
dependencies, nothing leaves your machine.

Run it before you commit, zip, or share a project. KeyGuard finds API keys,
tokens, and private keys, prints a **redacted** report (never the full
secret), and exits non-zero so CI and pre-commit hooks can block the leak.

## Usage

Requires Python 3.10+. Nothing to install.

```bash
python keyguard.py .            # scan current folder
python keyguard.py path/to/repo --json
echo $?                         # 1 = secrets found, 0 = clean
```

Detects OpenAI / Anthropic / GitHub / AWS / Google / Slack / Stripe keys,
private key blocks, JWTs, and generic `api_key = "..."` assignments.
Placeholders (`your-key-here`, `example`, env lookups) are ignored.
Suppress a line with `# keyguard:allow`, or paths via `.keyguardignore`.

Pre-commit hook:

```bash
#!/bin/sh
python keyguard.py . || exit 1
```

## Pricing

Free core (MIT) includes all built-in rules.

| Plan | Price | Includes |
|---|---|---|
| Free | $0 | Built-in secret rules, JSON report, CI exit codes |
| **Pro** | **$19 launch** (first 50), then $29, one-time | Custom rules, priority support |
| Dev Safety Pack | $49 | Pro for Safe Router + CostCap + KeyGuard |

Payment via PayPal with instant license delivery. Licenses verify offline;
KeyGuard never phones home.

## Tests

```bash
python -m unittest -v test_keyguard
```

## License

MIT. See [LICENSE](LICENSE).
