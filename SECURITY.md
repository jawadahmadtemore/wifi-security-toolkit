# Security Policy

## Supported version

Security fixes are provided for the latest release on the main branch.

## Reporting a vulnerability

Please do not publish exploit details, credentials, private network data, or personal information in a public issue. Contact the repository owner privately through GitHub and include:

- Affected version and platform
- Reproduction steps using only systems you own or are authorized to test
- Impact and suggested mitigation
- Relevant logs with secrets and personal network identifiers removed

## Project security boundaries

This project is defensive. It must not implement WiFi password guessing/cracking, credential harvesting, deauthentication, evil-twin attacks, unauthorized access, unauthorized interception, malware, or persistence.

Active LAN/router/monitor device checks require explicit authorization and private-scope validation. API keys must come from environment variables and must never be stored, logged, or committed.

## Credential auditor boundary

The WiFi Credential Security Auditor analyzes candidate password lists
locally only; list entries are never tested against a network. At most one
user-provided password may be tested per run through a normal operating
system connection attempt, after explicit authorization confirmation and
SSID re-entry, subject to a persisted cooldown (minimum 60 seconds).
Passwords and candidate values are never stored, logged, or reported.
