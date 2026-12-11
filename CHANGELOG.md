# Changelog

## v1.1.0

- Fixed Android/Termux gateway detection with route parsing, Android properties, and a clearly labelled inferred private-subnet fallback.
- Added DNS note when Android hides DNS server addresses.
- Fixed Termux installer package handling; removed the unavailable `iputils` package and installs packages separately.
- Hid inactive Android/system interfaces in Network Analyzer.
- WiFi Scanner retries once and shows current connection details when Android returns an empty scan cache.
- Added Pashto, Dari, and English menus (`L` in the menu or `--language ps|fa|en`).
- Added selected-network detailed audit without password guessing or connection attempts.
- Added signal history and channel recommendation.
- Added device vendor/randomized-MAC detection, known-device saving, and new-device checks.
- Added manual router IP entry and `--router-ip`.
- Added strong password generator.
- Added own-WiFi QR payload and optional QR image when the `qrcode` package is available.
- Added ping/DNS/approximate download speed test.
- Added scan-history saving and comparison.
- Reports now include Markdown, JSON, HTML, and PDF, plus channel recommendation and device vendor data.

## v1.0.0

- Initial defensive WiFi Security Toolkit for Termux, Kali, Ubuntu, and Debian.
