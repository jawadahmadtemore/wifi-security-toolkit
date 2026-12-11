"""Small Pashto/Dari/English interface translations.

Technical findings remain in English where exact router/security terms are
important, while menus and main headings are localized.
"""

from __future__ import annotations

import json
from pathlib import Path

from .common import CONFIG_DIR


SETTINGS_PATH = CONFIG_DIR / "settings.json"
LANGUAGES = {"en": "English", "ps": "پښتو", "fa": "دری"}

TEXT = {
    "en": {
        "main_menu": "Main Menu",
        "scanner": "WiFi Scanner",
        "network": "Network Analyzer",
        "audit": "WiFi Security Audit",
        "devices": "Connected Devices",
        "router": "Router Security Checker",
        "password": "Password Strength Checker",
        "diagnostics": "Network Diagnostics",
        "report": "Generate Security Report",
        "system": "System Information",
        "selected": "Select WiFi / Detailed Audit",
        "signal": "Signal History",
        "channel": "Channel Recommendation",
        "generator": "Strong Password Generator",
        "qr": "My WiFi QR Code",
        "speed": "Speed / Ping / DNS Test",
        "history": "Scan History / New Device Check",
        "language": "Language / ژبه / زبان",
        "exit": "Exit",
        "select": "Select an option",
        "authorized": "Authorized use only: assess networks you own or have explicit permission to test.",
        "no_attack": "No password cracking, deauthentication, handshake capture, or packet injection.",
    },
    "ps": {
        "main_menu": "اصلي مینو",
        "scanner": "WiFi سکینر",
        "network": "د شبکې تحلیل",
        "audit": "د WiFi امنیت کتنه",
        "devices": "وصل وسایل",
        "router": "د Router امنیت کتنه",
        "password": "د پاسورډ قوت کتنه",
        "diagnostics": "د شبکې ستونزې کتنه",
        "report": "امنیتي راپور جوړول",
        "system": "د سیسټم معلومات",
        "selected": "WiFi ټاکل / تفصیلي کتنه",
        "signal": "د Signal تاریخچه",
        "channel": "د ښه Channel وړاندیز",
        "generator": "قوي پاسورډ جوړوونکی",
        "qr": "زما د WiFi QR کوډ",
        "speed": "Speed / Ping / DNS ازموینه",
        "history": "د Scan تاریخچه / نوی وسیله کتنه",
        "language": "ژبه / Language / زبان",
        "exit": "وتل",
        "select": "یو انتخاب وټاکه",
        "authorized": "یوازې خپله یا په اجازه لرونکې شبکه وازمایه.",
        "no_attack": "د پاسورډ ماتول، برید، handshake او packet injection نشته.",
    },
    "fa": {
        "main_menu": "منوی اصلی",
        "scanner": "اسکنر WiFi",
        "network": "تحلیل شبکه",
        "audit": "بررسی امنیت WiFi",
        "devices": "دستگاه‌های متصل",
        "router": "بررسی امنیت روتر",
        "password": "بررسی قدرت رمز عبور",
        "diagnostics": "عیب‌یابی شبکه",
        "report": "ساخت گزارش امنیتی",
        "system": "اطلاعات سیستم",
        "selected": "انتخاب WiFi / بررسی تفصیلی",
        "signal": "تاریخچه سیگنال",
        "channel": "پیشنهاد کانال بهتر",
        "generator": "سازنده رمز عبور قوی",
        "qr": "کد QR وای‌فای من",
        "speed": "آزمایش سرعت / Ping / DNS",
        "history": "تاریخچه اسکن / بررسی دستگاه جدید",
        "language": "زبان / ژبه / Language",
        "exit": "خروج",
        "select": "یک گزینه را انتخاب کنید",
        "authorized": "فقط شبکه خود یا شبکه دارای اجازه را بررسی کنید.",
        "no_attack": "شکستن رمز، حمله، handshake و packet injection وجود ندارد.",
    },
}


def load_settings() -> dict:
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def get_language() -> str:
    language = str(load_settings().get("language", "ps")).lower()
    return language if language in TEXT else "ps"


def set_language(language: str) -> str:
    language = language.lower()
    if language not in TEXT:
        raise ValueError("Language must be en, ps, or fa")
    settings = load_settings()
    settings["language"] = language
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_PATH.write_text(json.dumps(settings, ensure_ascii=False, indent=2), encoding="utf-8")
    return language


def t(key: str, language: str | None = None) -> str:
    language = language or get_language()
    return TEXT.get(language, TEXT["en"]).get(key, TEXT["en"].get(key, key))
