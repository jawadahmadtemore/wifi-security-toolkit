# Contributing

Thank you for improving WiFi Security Toolkit.

## Rules

- Defensive and authorized-use features only.
- Do not add password guessing/cracking, deauthentication, evil-twin, credential harvesting, unauthorized access/interception, malware, or persistence.
- Preserve existing modules and backward-compatible CLI flags where practical.
- Clearly report unsupported platform features as `[NOT SUPPORTED ON THIS PLATFORM]`.
- Never commit secrets, API keys, personal network data, reports, databases, logs, or backups.
- Do not include personal email addresses, tokens, or private network data in documentation or examples.

## Development

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q
.venv/bin/python -m unittest discover -s tests -v
bash -n install.sh uninstall.sh update.sh
```

Add tests for new behavior. Mock network services; basic tests must not require a real WiFi adapter, root, or internet.

## Pull requests

Explain the problem, changes, platform impact, security impact, and exact tests run. Update README and CHANGELOG when user-facing behavior changes.
