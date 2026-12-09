#!/usr/bin/env python3
"""
panelbot.py — Admin-only OTP forwarder with 4-format panel support.
Depends on: all_formats.py (same directory).

Env:
  BOT_TOKEN     required
  ADMIN_IDS     comma-separated (default 8740727706,7883288439)
  PERSISTENT_DIR default ./data/
  PREMIUM_EMOJI default 1
"""

import os
import re
import json
import time
import signal
import sqlite3
import hashlib
import threading
import logging
import traceback
from datetime import datetime, timedelta
from collections import deque
from urllib.parse import urlparse
from typing import Optional, List, Dict, Any

import requests
import telebot
from telebot import types

try:
    import websocket
    WS_OK = True
except ImportError:
    WS_OK = False

from all_formats import (
    solve_math_captcha,
    origin_from_url,
    resolve_signin_url,
    detect_api_style,
    build_api_panel_config,
    build_login_panel_config,
    build_socket_panel_config,
    api_auth_headers,
    api_request_params,
    wizard_start,
)

# ═══════════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════════

BOT_TOKEN = os.getenv("8800642380:AAEmexMTgiobuCFdINVLcRb07tdEr9H9CPg")
if not BOT_TOKEN:
    raise SystemExit("BOT_TOKEN env var required")

ADMIN_IDS = set(
    int(x.strip())
    for x in (os.getenv("ADMIN_IDS") or "8921746989").split(",")
    if x.strip().isdigit()
)

PERSISTENT_DIR = os.getenv("PERSISTENT_DIR", "./data/")
os.makedirs(PERSISTENT_DIR, exist_ok=True)
DB_PATH = os.path.join(PERSISTENT_DIR, "panels.db")
LOG_PATH = os.path.join(PERSISTENT_DIR, "panelbot.log")

PREMIUM_EMOJI_OK = os.getenv("PREMIUM_EMOJI", "1") == "1"

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_PATH, encoding="utf-8"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("panelbot")

bot = telebot.TeleBot(BOT_TOKEN)

# ═══════════════════════════════════════════════════════════
#  GLOBAL LOCKS / STATE
# ═══════════════════════════════════════════════════════════

_db_lock = threading.RLock()
_threads_lock = threading.RLock()
_states_lock = threading.RLock()

_panel_threads: Dict[str, threading.Thread] = {}
_panel_pollers: Dict[str, "PollerBase"] = {}
_panel_restarts: Dict[str, deque] = {}
_panel_logs: Dict[str, deque] = {}
_states: Dict[int, Any] = {}
_shutdown = threading.Event()

# ═══════════════════════════════════════════════════════════
#  DB
# ═══════════════════════════════════════════════════════════

def _conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=5000")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def init_db():
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("CREATE TABLE IF NOT EXISTS admins (user_id INTEGER PRIMARY KEY)")
        cur.execute("""CREATE TABLE IF NOT EXISTS groups (
            chat_id TEXT PRIMARY KEY, title TEXT, enabled INTEGER DEFAULT 1,
            prefix TEXT DEFAULT '', suffix TEXT DEFAULT '',
            hide_message INTEGER DEFAULT -1, hide_app_name INTEGER DEFAULT -1,
            hide_otp INTEGER DEFAULT -1, hide_time INTEGER DEFAULT -1,
            hide_number INTEGER DEFAULT -1, mask_style TEXT DEFAULT '',
            copy_button INTEGER DEFAULT -1, autodelete INTEGER DEFAULT -1,
            silent INTEGER DEFAULT 0, rate_limit INTEGER DEFAULT 20,
            service_filter TEXT DEFAULT '', added_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
        cur.execute("""CREATE TABLE IF NOT EXISTS panels (
            id TEXT PRIMARY KEY, name TEXT, fmt TEXT, config TEXT,
            enabled INTEGER DEFAULT 1, poll_interval INTEGER DEFAULT 0,
            service_override TEXT DEFAULT '', number_prefix TEXT DEFAULT '',
            keyword_block TEXT DEFAULT '', group_ids TEXT DEFAULT '[]',
            restarts INTEGER DEFAULT 0,
            added_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
        cur.execute("CREATE TABLE IF NOT EXISTS seen (hash TEXT PRIMARY KEY, ts TEXT DEFAULT CURRENT_TIMESTAMP)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_seen_ts ON seen(ts)")
        cur.execute("""CREATE TABLE IF NOT EXISTS panel_stats (
            panel_id TEXT PRIMARY KEY, otp_count INTEGER DEFAULT 0,
            error_count INTEGER DEFAULT 0, last_otp TEXT, last_error TEXT,
            last_fetch TEXT, last_fetch_ok TEXT
        )""")
        cur.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
        for uid in ADMIN_IDS:
            cur.execute("INSERT OR IGNORE INTO admins (user_id) VALUES (?)", (uid,))
        defaults = {
            "hide_app_name": "0", "hide_message": "0", "hide_otp": "0",
            "hide_time": "0", "hide_number": "0", "mask_style": "default",
            "group_link": "", "copy_button": "1", "autodelete_seconds": "100",
            "header_name": "Anonmatrixx", "maintenance": "0",
            "global_rate_limit": "25",
        }
        for k, v in defaults.items():
            cur.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
        c.commit()
        c.close()
    logger.info("DB ready at %s", DB_PATH)


def get_setting(key, default=None):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("SELECT value FROM settings WHERE key=?", (key,))
        row = cur.fetchone()
        c.close()
    return row[0] if row else default


def set_setting(key, value):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("REPLACE INTO settings (key, value) VALUES (?, ?)", (key, str(value)))
        c.commit()
        c.close()


def all_settings() -> Dict[str, str]:
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("SELECT key, value FROM settings")
        rows = cur.fetchall()
        c.close()
    return dict(rows)


def is_admin(uid: int) -> bool:
    if uid in ADMIN_IDS:
        return True
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("SELECT 1 FROM admins WHERE user_id=?", (uid,))
        row = cur.fetchone()
        c.close()
    return bool(row)


def add_admin(uid: int):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("INSERT OR IGNORE INTO admins (user_id) VALUES (?)", (uid,))
        c.commit()
        c.close()


def del_admin(uid: int):
    if uid in ADMIN_IDS and uid != min(ADMIN_IDS):
        return False
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("DELETE FROM admins WHERE user_id=?", (uid,))
        n = cur.rowcount
        c.commit()
        c.close()
    return n > 0


# ═══════════════════════════════════════════════════════════
#  GROUP CRUD
# ═══════════════════════════════════════════════════════════

def add_group(chat_id, title):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("INSERT OR IGNORE INTO groups (chat_id, title, enabled) VALUES (?, ?, 1)", (str(chat_id), title))
        c.commit()
        c.close()


def delete_group(chat_id):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("DELETE FROM groups WHERE chat_id=?", (str(chat_id),))
        n = cur.rowcount
        c.commit()
        c.close()
    return n > 0


def list_groups():
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("""SELECT chat_id, title, enabled, prefix, suffix, hide_message,
                       hide_app_name, hide_otp, hide_time, hide_number, mask_style,
                       copy_button, autodelete, silent, rate_limit, service_filter
                       FROM groups ORDER BY added_at""")
        rows = cur.fetchall()
        c.close()
    return rows


def get_group(chat_id):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("""SELECT chat_id, title, enabled, prefix, suffix, hide_message,
                       hide_app_name, hide_otp, hide_time, hide_number, mask_style,
                       copy_button, autodelete, silent, rate_limit, service_filter
                       FROM groups WHERE chat_id=?""", (str(chat_id),))
        row = cur.fetchone()
        c.close()
    if not row:
        return None
    keys = ["chat_id","title","enabled","prefix","suffix","hide_message","hide_app_name",
            "hide_otp","hide_time","hide_number","mask_style","copy_button","autodelete",
            "silent","rate_limit","service_filter"]
    return dict(zip(keys, row))


def update_group(chat_id, **kw):
    if not kw:
        return
    allowed = {"title","enabled","prefix","suffix","hide_message","hide_app_name",
               "hide_otp","hide_time","hide_number","mask_style","copy_button",
               "autodelete","silent","rate_limit","service_filter"}
    fields = [f"{k}=?" for k in kw if k in allowed]
    values = [kw[k] for k in kw if k in allowed]
    if not fields:
        return
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute(f"UPDATE groups SET {','.join(fields)} WHERE chat_id=?", (*values, str(chat_id)))
        c.commit()
        c.close()


def toggle_group(chat_id):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("UPDATE groups SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE chat_id=?", (str(chat_id),))
        cur.execute("SELECT enabled FROM groups WHERE chat_id=?", (str(chat_id),))
        row = cur.fetchone()
        c.commit()
        c.close()
    return row[0] if row else None


def enabled_groups():
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("SELECT chat_id FROM groups WHERE enabled=1")
        rows = [r[0] for r in cur.fetchall()]
        c.close()
    return rows


# ═══════════════════════════════════════════════════════════
#  PANEL CRUD
# ═══════════════════════════════════════════════════════════

def save_panel(pid, name, fmt, config):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("""INSERT OR REPLACE INTO panels
            (id, name, fmt, config, enabled, poll_interval, service_override,
             number_prefix, keyword_block, group_ids, restarts)
            VALUES (?, ?, ?, ?, 1, 0, '', '', '', '[]', 0)""",
            (pid, name, fmt, json.dumps(config)))
        cur.execute("INSERT OR IGNORE INTO panel_stats (panel_id) VALUES (?)", (pid,))
        c.commit()
        c.close()


def list_panels():
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("""SELECT p.id, p.name, p.fmt, p.enabled, p.poll_interval,
                       p.service_override, p.number_prefix, p.keyword_block,
                       p.group_ids, p.restarts,
                       COALESCE(s.otp_count,0), s.last_otp, COALESCE(s.error_count,0),
                       s.last_error, s.last_fetch, s.last_fetch_ok
                       FROM panels p LEFT JOIN panel_stats s ON s.panel_id=p.id
                       ORDER BY p.added_at DESC""")
        rows = cur.fetchall()
        c.close()
    keys = ["id","name","fmt","enabled","poll_interval","service_override",
            "number_prefix","keyword_block","group_ids","restarts",
            "otp_count","last_otp","error_count","last_error","last_fetch","last_fetch_ok"]
    return [dict(zip(keys, r)) for r in rows]


def get_panel(pid):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("""SELECT id, name, fmt, config, enabled, poll_interval,
                       service_override, number_prefix, keyword_block, group_ids, restarts
                       FROM panels WHERE id=?""", (pid,))
        row = cur.fetchone()
        c.close()
    if not row:
        return None
    keys = ["id","name","fmt","config","enabled","poll_interval","service_override",
            "number_prefix","keyword_block","group_ids","restarts"]
    d = dict(zip(keys, row))
    d["config"] = json.loads(d["config"])
    d["group_ids"] = json.loads(d["group_ids"])
    return d


def update_panel(pid, **kw):
    allowed = {"name","enabled","poll_interval","service_override","number_prefix",
               "keyword_block","restarts"}
    fields, values = [], []
    for k, v in kw.items():
        if k in allowed:
            fields.append(f"{k}=?")
            values.append(v)
        elif k == "group_ids":
            fields.append("group_ids=?")
            values.append(json.dumps(v))
    if not fields:
        return
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute(f"UPDATE panels SET {','.join(fields)} WHERE id=?", (*values, pid))
        c.commit()
        c.close()


def delete_panel(pid):
    stop_panel(pid)
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("DELETE FROM panels WHERE id=?", (pid,))
        cur.execute("DELETE FROM panel_stats WHERE panel_id=?", (pid,))
        n = cur.rowcount
        c.commit()
        c.close()
    return n > 0


def toggle_panel(pid):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("UPDATE panels SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE id=?", (pid,))
        cur.execute("SELECT enabled FROM panels WHERE id=?", (pid,))
        row = cur.fetchone()
        c.commit()
        c.close()
    if not row:
        return None
    if row[0]:
        start_panel(pid)
    else:
        stop_panel(pid)
    return row[0]


def update_panel_stats(pid, **kw):
    allowed = {"otp_count","error_count","last_otp","last_error","last_fetch","last_fetch_ok"}
    fields, values = [], []
    for k, v in kw.items():
        if k in allowed:
            fields.append(f"{k}=?")
            values.append(v)
    if not fields:
        return
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("INSERT OR IGNORE INTO panel_stats (panel_id) VALUES (?)", (pid,))
        cur.execute(f"UPDATE panel_stats SET {','.join(fields)} WHERE panel_id=?", (*values, pid))
        c.commit()
        c.close()


def inc_panel_otp(pid):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("INSERT OR IGNORE INTO panel_stats (panel_id) VALUES (?)", (pid,))
        cur.execute("UPDATE panel_stats SET otp_count = otp_count + 1, last_otp=? WHERE panel_id=?",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), pid))
        c.commit()
        c.close()


# ═══════════════════════════════════════════════════════════
#  SEEN (dedup) + PRUNE
# ═══════════════════════════════════════════════════════════

def otp_seen(h):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("SELECT 1 FROM seen WHERE hash=?", (h,))
        row = cur.fetchone()
        c.close()
    return bool(row)


def mark_seen(h):
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("INSERT OR IGNORE INTO seen (hash) VALUES (?)", (h,))
        c.commit()
        c.close()


def prune_seen(days=7):
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with _db_lock:
        c = _conn()
        cur = c.cursor()
        cur.execute("DELETE FROM seen WHERE ts < ?", (cutoff,))
        n = cur.rowcount
        c.commit()
        c.close()
    if n:
        logger.info(f"pruned {n} seen hashes")


# ═══════════════════════════════════════════════════════════
#  PARSING: country / service / OTP / mask
# ═══════════════════════════════════════════════════════════

COUNTRY_CODES = {
    "1": ("USA/Canada","US"),"7": ("Russia","RU"),"20": ("Egypt","EG"),
    "27": ("South Africa","ZA"),"30": ("Greece","GR"),"31": ("Netherlands","NL"),
    "32": ("Belgium","BE"),"33": ("France","FR"),"34": ("Spain","ES"),
    "36": ("Hungary","HU"),"39": ("Italy","IT"),"40": ("Romania","RO"),
    "41": ("Switzerland","CH"),"43": ("Austria","AT"),"44": ("United Kingdom","GB"),
    "45": ("Denmark","DK"),"46": ("Sweden","SE"),"47": ("Norway","NO"),
    "48": ("Poland","PL"),"49": ("Germany","DE"),"51": ("Peru","PE"),
    "52": ("Mexico","MX"),"53": ("Cuba","CU"),"54": ("Argentina","AR"),
    "55": ("Brazil","BR"),"56": ("Chile","CL"),"57": ("Colombia","CO"),
    "58": ("Venezuela","VE"),"60": ("Malaysia","MY"),"61": ("Australia","AU"),
    "62": ("Indonesia","ID"),"63": ("Philippines","PH"),"64": ("New Zealand","NZ"),
    "65": ("Singapore","SG"),"66": ("Thailand","TH"),"81": ("Japan","JP"),
    "82": ("South Korea","KR"),"84": ("Vietnam","VN"),"86": ("China","CN"),
    "90": ("Turkey","TR"),"91": ("India","IN"),"92": ("Pakistan","PK"),
    "93": ("Afghanistan","AF"),"94": ("Sri Lanka","LK"),"95": ("Myanmar","MM"),
    "98": ("Iran","IR"),"212": ("Morocco","MA"),"213": ("Algeria","DZ"),
    "216": ("Tunisia","TN"),"218": ("Libya","LY"),"220": ("Gambia","GM"),
    "221": ("Senegal","SN"),"222": ("Mauritania","MR"),"223": ("Mali","ML"),
    "224": ("Guinea","GN"),"225": ("Ivory Coast","CI"),"226": ("Burkina Faso","BF"),
    "227": ("Niger","NE"),"228": ("Togo","TG"),"229": ("Benin","BJ"),
    "230": ("Mauritius","MU"),"231": ("Liberia","LR"),"232": ("Sierra Leone","SL"),
    "233": ("Ghana","GH"),"234": ("Nigeria","NG"),"235": ("Chad","TD"),
    "236": ("Central African Rep","CF"),"237": ("Cameroon","CM"),"238": ("Cape Verde","CV"),
    "239": ("Sao Tome","ST"),"240": ("Equatorial Guinea","GQ"),"241": ("Gabon","GA"),
    "242": ("Congo","CG"),"243": ("DR Congo","CD"),"244": ("Angola","AO"),
    "245": ("Guinea-Bissau","GW"),"248": ("Seychelles","SC"),"249": ("Sudan","SD"),
    "250": ("Rwanda","RW"),"251": ("Ethiopia","ET"),"252": ("Somalia","SO"),
    "253": ("Djibouti","DJ"),"254": ("Kenya","KE"),"255": ("Tanzania","TZ"),
    "256": ("Uganda","UG"),"257": ("Burundi","BI"),"258": ("Mozambique","MZ"),
    "260": ("Zambia","ZM"),"261": ("Madagascar","MG"),"262": ("Reunion","RE"),
    "263": ("Zimbabwe","ZW"),"264": ("Namibia","NA"),"265": ("Malawi","MW"),
    "266": ("Lesotho","LS"),"267": ("Botswana","BW"),"268": ("Eswatini","SZ"),
    "269": ("Comoros","KM"),"350": ("Gibraltar","GI"),"351": ("Portugal","PT"),
    "352": ("Luxembourg","LU"),"353": ("Ireland","IE"),"354": ("Iceland","IS"),
    "355": ("Albania","AL"),"356": ("Malta","MT"),"357": ("Cyprus","CY"),
    "358": ("Finland","FI"),"359": ("Bulgaria","BG"),"370": ("Lithuania","LT"),
    "371": ("Latvia","LV"),"372": ("Estonia","EE"),"373": ("Moldova","MD"),
    "374": ("Armenia","AM"),"375": ("Belarus","BY"),"376": ("Andorra","AD"),
    "377": ("Monaco","MC"),"378": ("San Marino","SM"),"380": ("Ukraine","UA"),
    "381": ("Serbia","RS"),"382": ("Montenegro","ME"),"383": ("Kosovo","XK"),
    "385": ("Croatia","HR"),"386": ("Slovenia","SI"),"387": ("Bosnia","BA"),
    "389": ("North Macedonia","MK"),"420": ("Czech Republic","CZ"),
    "421": ("Slovakia","SK"),"423": ("Liechtenstein","LI"),"501": ("Belize","BZ"),
    "502": ("Guatemala","GT"),"503": ("El Salvador","SV"),"504": ("Honduras","HN"),
    "505": ("Nicaragua","NI"),"506": ("Costa Rica","CR"),"507": ("Panama","PA"),
    "509": ("Haiti","HT"),"591": ("Bolivia","BO"),"592": ("Guyana","GY"),
    "593": ("Ecuador","EC"),"595": ("Paraguay","PY"),"597": ("Suriname","SR"),
    "598": ("Uruguay","UY"),"670": ("Timor-Leste","TL"),"673": ("Brunei","BN"),
    "674": ("Nauru","NR"),"675": ("Papua New Guinea","PG"),"676": ("Tonga","TO"),
    "677": ("Solomon Islands","SB"),"678": ("Vanuatu","VU"),"679": ("Fiji","FJ"),
    "680": ("Palau","PW"),"685": ("Samoa","WS"),"686": ("Kiribati","KI"),
    "687": ("New Caledonia","NC"),"688": ("Tuvalu","TV"),"689": ("French Polynesia","PF"),
    "691": ("Micronesia","FM"),"692": ("Marshall Islands","MH"),
    "850": ("North Korea","KP"),"852": ("Hong Kong","HK"),"853": ("Macau","MO"),
    "855": ("Cambodia","KH"),"856": ("Laos","LA"),"960": ("Maldives","MV"),
    "961": ("Lebanon","LB"),"962": ("Jordan","JO"),"963": ("Syria","SY"),
    "964": ("Iraq","IQ"),"965": ("Kuwait","KW"),"966": ("Saudi Arabia","SA"),
    "967": ("Yemen","YE"),"968": ("Oman","OM"),"970": ("Palestine","PS"),
    "971": ("UAE","AE"),"972": ("Israel","IL"),"973": ("Bahrain","BH"),
    "974": ("Qatar","QA"),"975": ("Bhutan","BT"),"976": ("Mongolia","MN"),
    "977": ("Nepal","NP"),"992": ("Tajikistan","TJ"),"993": ("Turkmenistan","TM"),
    "994": ("Azerbaijan","AZ"),"995": ("Georgia","GE"),"996": ("Kyrgyzstan","KG"),
    "998": ("Uzbekistan","UZ"),
}

SERVICE_KEYWORDS = {
    "WHATSAPP": ["whatsapp","واتساب","wa code","wa verification"],
    "FACEBOOK": ["facebook","فيسبوك","fb code"],
    "INSTAGRAM": ["instagram","انستقرام","ig code"],
    "TELEGRAM": ["telegram","تيليجرام","tg code"],
    "TWITTER": ["twitter","x.com","تويتر"],
    "TIKTOK": ["tiktok","تيك توك"],
    "GOOGLE": ["google","gmail","جوجل","google code"],
    "MICROSOFT": ["microsoft","outlook","hotmail"],
    "APPLE": ["apple","icloud","apple id"],
    "DISCORD": ["discord","ديسكورد"],
    "VIBER": ["viber","فايبر"],
    "LINE": ["line code","line verification","لاين"],
    "SNAPCHAT": ["snapchat","سناب"],
    "AMAZON": ["amazon","امازون"],
    "NETFLIX": ["netflix","نتفلكس"],
    "SPOTIFY": ["spotify","سبوتيفاي"],
    "PAYPAL": ["paypal","باي بال"],
    "UBER": ["uber","اوبر"],
    "BOLT": ["bolt","bolt code","bolt verification"],
    "CAREEM": ["careem"],
    "TALABAT": ["talabat"],
    "NOON": ["noon"],
    "NAMSHI": ["namshi"],
    "STCPAY": ["stcpay","stc pay"],
    "STC": ["stc code"],
}

FLAGS = {iso: "".join(chr(0x1F1E6 + ord(c) - 65) for c in iso) for _, iso in COUNTRY_CODES.values()}


def country_from_number(num: str):
    digits = re.sub(r"\D", "", num or "")
    best = None
    for code in COUNTRY_CODES:
        if digits.startswith(code) and (best is None or len(code) > len(best)):
            best = code
    if best:
        name, iso = COUNTRY_CODES[best]
        return name, iso, FLAGS.get(iso, "🌍")
    return "Unknown", "UN", "🌍"


_OTP_KEYWORDS = (
    r"code|otp|pin|passcode|verification(?:\s+code)?|verify|"
    r"رمز|كود|کد|कोड|কোড|код|пароль|contraseña|código|codice|kode"
)

_DASH6 = re.compile(r"(?<!\d)(\d{3})[- ](\d{3})(?!\d)")
_DASH3 = re.compile(r"(?<!\d)(\d{2})[- ](\d{2})[- ](\d{2})(?!\d)")
_DIGIT_RUN = re.compile(r"(?<!\d)\d{4,8}(?!\d)")
_DATE_RE = re.compile(r"(19|20)\d{2}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/](19|20)\d{2}")
_TIME_RE = re.compile(r"\b\d{1,2}:\d{2}(:\d{2})?\b")
_MONEY_RE = re.compile(r"[$€£¥]\s?\d+(\.\d+)?")


def _is_noise(text: str) -> bool:
    return bool(_DATE_RE.search(text) or _TIME_RE.search(text) or _MONEY_RE.search(text))


def extract_otp(text: str) -> Optional[str]:
    if not text:
        return None
    t = re.sub(r"[\u200B-\u200D\uFEFF]", "", str(text))
    m = _DASH3.search(t)
    if m:
        return m.group(1) + m.group(2) + m.group(3)
    m = _DASH6.search(t)
    if m:
        return m.group(1) + m.group(2)
    m = re.search(rf"(?:{_OTP_KEYWORDS})\s*(?:is|:|-|=)?\s*(\d{{4,8}})", t, re.I)
    if m:
        return m.group(1)
    m = re.search(r"<#>\s*(\d{4,8})", t)
    if m:
        return m.group(1)
    m = re.search(r"G-(\d{6})", t)
    if m:
        return m.group(1)
    for cand in _DIGIT_RUN.findall(t):
        if not _is_noise(t):
            return cand
    return None


def detect_service(text: str) -> str:
    t = (text or "").lower()
    for svc in sorted(SERVICE_KEYWORDS, key=lambda s: -max(len(k) for k in SERVICE_KEYWORDS[s])):
        for kw in SERVICE_KEYWORDS[svc]:
            if re.search(rf"(?<![a-z]){re.escape(kw.lower())}(?![a-z])", t):
                return svc
    return "SMS"


def mask_number(num: str, style: str = None) -> str:
    n = re.sub(r"\D", "", num or "")
    style = style or get_setting("mask_style", "default")
    if style == "none":
        return n
    if style == "aggressive":
        if len(n) <= 6:
            return n
        return n[:2] + "*" * (len(n) - 4) + n[-2:]
    if len(n) <= 8:
        return n
    return n[:5] + "**" + n[-5:]


def make_dedup_hash(number, otp, message) -> str:
    raw = f"{(number or '').strip()}|{(otp or '').strip()}|{(message or '')[:40]}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


logger.info("PART 1 loaded: config, DB, parsing")
# ═══════════════════════════════════════════════════════════
#  PART 2: FORWARDER
# ═══════════════════════════════════════════════════════════

# Rate-limit buckets: chat_id -> deque of send timestamps
_rate_buckets: Dict[str, deque] = {}
_rate_lock = threading.RLock()


def _rate_ok(chat_id: str, limit_per_min: int) -> bool:
    if limit_per_min <= 0:
        return True
    now = time.time()
    with _rate_lock:
        bucket = _rate_buckets.setdefault(chat_id, deque())
        while bucket and now - bucket[0] > 60:
            bucket.popleft()
        if len(bucket) >= limit_per_min:
            return False
        bucket.append(now)
        return True


def _tg_send(chat_id, text, reply_markup=None, silent=False) -> Optional[types.Message]:
    """Send with retry on 429 and transient 5xx."""
    for attempt in range(4):
        try:
            return bot.send_message(
                chat_id, text, parse_mode="HTML",
                reply_markup=reply_markup,
                disable_notification=silent,
                disable_web_page_preview=True,
            )
        except telebot.apihelper.ApiTelegramException as e:
            code = getattr(e, "error_code", 0) or 0
            if code == 429:
                retry = 3
                try:
                    retry = int(e.result_json.get("parameters", {}).get("retry_after", 3))
                except Exception:
                    pass
                logger.warning(f"[rate] 429 on {chat_id}, sleeping {retry}s")
                time.sleep(retry + 1)
                continue
            if code in (500, 502, 503, 504):
                time.sleep(2 + attempt * 2)
                continue
            logger.error(f"[send] {chat_id} err {code}: {e}")
            return None
        except Exception as e:
            logger.error(f"[send] {chat_id} exception: {e}")
            time.sleep(2 + attempt * 2)
    return None


def _schedule_delete(chat_id, message_id, seconds):
    def _del():
        time.sleep(max(1, int(seconds)))
        try:
            bot.delete_message(chat_id, message_id)
        except Exception:
            pass
    threading.Thread(target=_del, daemon=True).start()


def _effective_group_setting(group: dict, key: str, default):
    """Per-group override; -1 / '' means inherit global."""
    v = group.get(key)
    if isinstance(v, int):
        if v == -1:
            return default
        return v
    if isinstance(v, str):
        if v == "":
            return default
        return v
    return default


def format_otp_message(
    number: str,
    otp: Optional[str],
    message: str,
    timestamp: Optional[str],
    service_hint: Optional[str] = None,
    panel_service_override: Optional[str] = None,
    group: Optional[dict] = None,
) -> str:
    country, iso, flag = country_from_number(number)
    detected = panel_service_override or service_hint or detect_service(message)

    # effective settings (per-group override wins)
    def eff(key, default):
        return _effective_group_setting(group or {}, key, default)

    hide_app = bool(int(eff("hide_app_name", get_setting("hide_app_name", "0"))))
    hide_msg = bool(int(eff("hide_message", get_setting("hide_message", "0"))))
    hide_otp = bool(int(eff("hide_otp", get_setting("hide_otp", "0"))))
    hide_time = bool(int(eff("hide_time", get_setting("hide_time", "0"))))
    hide_num = bool(int(eff("hide_number", get_setting("hide_number", "0"))))
    mask_style = eff("mask_style", get_setting("mask_style", "default"))

    header = get_setting("header_name", "Anonmatrixx")
    prefix = (group or {}).get("prefix") or ""
    suffix = (group or {}).get("suffix") or ""

    msg_clean = re.sub(r"\s+", " ", (message or "")).strip()
    msg_clean = re.sub(r"(?i)don'?t\s+share\s+this\s+code.*$", "", msg_clean).strip()
    msg_clean = re.sub(r"(?i)never\s+share\s+this\s+code.*$", "", msg_clean).strip()

    lines = []
    if prefix:
        lines.append(prefix)
    lines.append(header)
    lines.append("━━━━━━━━━━━━━━━")

    if hide_app:
        lines.append(f"{flag} 🟢")
    else:
        lines.append(f"{flag} {detected} 🟢")

    if not hide_num:
        lines.append(f"📱 {mask_number(number, mask_style)}")

    if not hide_otp and otp:
        disp = f"{otp[:3]}-{otp[3:]}" if len(otp) == 6 else otp
        lines.append(f"🔑 OTP: {disp}")

    if not hide_msg and msg_clean:
        lines.append(f"📩 Message: {msg_clean[:200]}")

    if not hide_time:
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"⏰ {ts}")

    lines.append("━━━━━━━━━━━━━━━")
    if suffix:
        lines.append(suffix)
    return "\n".join(lines)


def _group_should_receive(group: dict, service: str) -> bool:
    flt = (group.get("service_filter") or "").strip().upper()
    if not flt:
        return True
    allowed = {x.strip() for x in flt.split(",") if x.strip()}
    return service.upper() in allowed


def _panel_should_forward(panel: dict, number: str, message: str) -> bool:
    np_ = (panel.get("number_prefix") or "").strip()
    if np_:
        if not re.sub(r"\D", "", number).startswith(re.sub(r"\D", "", np_)):
            return False
    kb = (panel.get("keyword_block") or "").strip()
    if kb:
        msg_low = (message or "").lower()
        for kw in (x.strip().lower() for x in kb.split(",") if x.strip()):
            if kw in msg_low:
                return False
    return True


def forward_otp(
    number: str,
    otp: Optional[str],
    message: str,
    timestamp: Optional[str],
    service_hint: Optional[str] = None,
    panel_id: Optional[str] = None,
    panel_name: Optional[str] = None,
    panel_service_override: Optional[str] = None,
):
    if get_setting("maintenance", "0") == "1":
        return

    if not panel_id:
        panel_id = "_"
    dedup = make_dedup_hash(number, otp, message)
    if otp_seen(dedup):
        return

    # Build the list of target groups
    groups: List[dict] = []
    if panel_id != "_":
        panel = get_panel(panel_id)
        if panel and panel.get("group_ids"):
            for gid in panel["group_ids"]:
                g = get_group(gid)
                if g and g["enabled"]:
                    groups.append(g)
        if not panel or not panel.get("group_ids"):
            for gid in enabled_groups():
                g = get_group(gid)
                if g:
                    groups.append(g)
    else:
        for gid in enabled_groups():
            g = get_group(gid)
            if g:
                groups.append(g)

    if not groups:
        mark_seen(dedup)
        return

    service_final = (panel_service_override or service_hint or detect_service(message)).upper()

    if panel_id != "_":
        panel = get_panel(panel_id)
        if panel and not _panel_should_forward(panel, number, message):
            mark_seen(dedup)
            return

    # Render once per group (per-group overrides change output)
    forwarded_any = False
    for g in groups:
        if not _group_should_receive(g, service_final):
            continue

        global_rl = int(get_setting("global_rate_limit", "25") or 25)
        group_rl = g.get("rate_limit") or global_rl
        if not _rate_ok(g["chat_id"], int(group_rl)):
            logger.warning(f"[rate] throttled {g['chat_id']}, dropping OTP")
            continue

        text = format_otp_message(
            number, otp, message, timestamp,
            service_hint=service_hint,
            panel_service_override=panel_service_override,
            group=g,
        )

        copy_on = _effective_group_setting(g, "copy_button", int(get_setting("copy_button", "1"))) == 1
        link = get_setting("group_link", "") or ""
        kb = types.InlineKeyboardMarkup(row_width=2)
        btn_row = []
        if copy_on and otp:
            btn_row.append(types.InlineKeyboardButton("📋 Copy OTP", callback_data=f"copy|{otp}"))
        if link:
            btn_row.append(types.InlineKeyboardButton("🔗 Bot Link", url=link))
        if btn_row:
            kb.add(*btn_row)

        silent = bool(g.get("silent"))
        sent = _tg_send(g["chat_id"], text, reply_markup=kb if btn_row else None, silent=silent)
        if sent:
            forwarded_any = True
            autodel = _effective_group_setting(g, "autodelete", int(get_setting("autodelete_seconds", "300") or 0))
            if autodel and autodel > 0:
                _schedule_delete(g["chat_id"], sent.message_id, int(autodel))

    if forwarded_any:
        mark_seen(dedup)
        if panel_id != "_":
            inc_panel_otp(panel_id)
        logger.info(f"[forward] otp={otp} number={number} service={service_final} -> {len(groups)} grp")
    else:
        mark_seen(dedup)


# ═══════════════════════════════════════════════════════════
#  TEST BROADCAST
# ═══════════════════════════════════════════════════════════

def broadcast_test_message(admin_chat_id: int):
    text = format_otp_message(
        "20123456789", "123456",
        "<#> Test message to verify your group is connected and formatting is correct.",
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        service_hint="TEST",
    )
    groups = enabled_groups()
    if not groups:
        bot.send_message(admin_chat_id, "No enabled groups.")
        return
    sent = 0
    for gid in groups:
        g = get_group(gid)
        t = format_otp_message(
            "20123456789", "123456",
            "<#> Test message to verify your group is connected and formatting is correct.",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            service_hint="TEST", group=g,
        )
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("📋 Copy OTP", callback_data="copy|123456"))
        if _tg_send(gid, t, reply_markup=kb):
            sent += 1
    bot.send_message(admin_chat_id, f"✅ Sent test to {sent}/{len(groups)} groups.")


# ═══════════════════════════════════════════════════════════
#  COPY CALLBACK
# ═══════════════════════════════════════════════════════════

def cb_copy(call):
    otp = call.data.split("|", 1)[1] if "|" in call.data else ""
    bot.answer_callback_query(call.id, f"OTP: {otp}", show_alert=False)


logger.info("PART 2 loaded: forwarder, rate limit, retry, formatter")
# ═══════════════════════════════════════════════════════════
#  PART 3: POLLERS
# ═══════════════════════════════════════════════════════════

def _panel_log_append(pid: str, kind: str, text: str):
    buf = _panel_logs.setdefault(pid, deque(maxlen=30))
    buf.appendleft((datetime.now().strftime("%Y-%m-%d %H:%M:%S"), kind, text[:200]))


class PollerBase:
    def __init__(self, pid, config, panel):
        self.pid = pid
        self.config = config
        self.panel = panel
        self.stop_flag = threading.Event()
        self.name = config.get("name", pid)
        self.last_err = None

    def fetch(self) -> List[dict]:
        return []

    def run(self):
        base_interval = self.panel.get("poll_interval") or self.config.get("poll_interval", 4)
        logger.info(f"[{self.pid}] poller started (interval={base_interval}s)")
        _panel_log_append(self.pid, "info", f"poller started ({base_interval}s)")
        while not self.stop_flag.is_set() and not _shutdown.is_set():
            started = time.time()
            try:
                items = self.fetch()
                update_panel_stats(self.pid, last_fetch=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                   last_fetch_ok="1")
                for it in items:
                    if self.stop_flag.is_set():
                        break
                    try:
                        forward_otp(
                            number=it.get("number", "N/A"),
                            otp=it.get("otp"),
                            message=it.get("message", ""),
                            timestamp=it.get("timestamp"),
                            panel_id=self.pid,
                            panel_name=self.name,
                            panel_service_override=self.panel.get("service_override") or None,
                        )
                    except Exception as fe:
                        logger.error(f"[{self.pid}] forward error: {fe}")
                if items:
                    _panel_log_append(self.pid, "ok", f"{len(items)} item(s)")
                self.last_err = None
            except Exception as e:
                self.last_err = str(e)
                update_panel_stats(
                    self.pid,
                    error_count=(self._err_count() + 1),
                    last_error=str(e)[:200],
                )
                _panel_log_append(self.pid, "err", str(e))
                logger.error(f"[{self.pid}] fetch error: {e}")
                logger.debug(traceback.format_exc())
            elapsed = time.time() - started
            wait = max(1.0, float(base_interval) - elapsed)
            self.stop_flag.wait(wait)

    def _err_count(self) -> int:
        with _db_lock:
            c = _conn()
            cur = c.cursor()
            cur.execute("SELECT error_count FROM panel_stats WHERE panel_id=?", (self.pid,))
            row = cur.fetchone()
            c.close()
        return int(row[0]) if row else 0

    def stop(self):
        self.stop_flag.set()


# ─────────────────────────────────────────────────────────
#  LOGIN POLLER (captcha + nocaptcha)
# ─────────────────────────────────────────────────────────

class LoginPoller(PollerBase):
    def __init__(self, pid, config, panel):
        super().__init__(pid, config, panel)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json, text/javascript, */*",
        })
        self.no_captcha = config.get("no_captcha", False)
        self._logged_in = False
        self._sesskey_cache = ""

    def _login(self) -> bool:
        login_url = self.config["login_url"]
        try:
            r = self.session.get(login_url, timeout=30)
        except Exception as e:
            raise RuntimeError(f"GET login failed: {e}")
        signin = resolve_signin_url(login_url, r.text)
        data = {"username": self.config["username"], "password": self.config["password"]}
        if not self.no_captcha:
            ans = solve_math_captcha(r.text)
            # Most INTS panels accept any of these; send all so unknown forms work
            for field in ("capt", "captcha", "answer", "ans", "code"):
                data.setdefault(field, ans)
        try:
            r2 = self.session.post(signin, data=data, timeout=30, allow_redirects=True)
        except Exception as e:
            raise RuntimeError(f"POST signin failed: {e}")
        ok = ("login" not in r2.url.lower()) and ("signin" not in r2.url.lower())
        _panel_log_append(self.pid, "ok" if ok else "err", f"login {'OK' if ok else 'FAIL'} -> {r2.url[:60]}")
        if not ok:
            logger.warning(f"[{self.pid}] login failed, final url {r2.url[:80]}")
        return ok

    def _sesskey(self) -> str:
        if self._sesskey_cache:
            return self._sesskey_cache
        base = self.config.get("base_url") or origin_from_url(self.config["login_url"])
        sms_path = self.config.get("sms_path", "/ints/agent/SMSCDRStats")
        try:
            r = self.session.get(base + sms_path, timeout=30)
            for pat in (
                r"data_smscdr\.php\?[^\"']*sesskey=([a-f0-9]{32})",
                r"sesskey=([a-f0-9]{32})",
                r'"sesskey"\s*:\s*"([a-f0-9]{32})"',
            ):
                m = re.search(pat, r.text)
                if m:
                    self._sesskey_cache = m.group(1)
                    return self._sesskey_cache
        except Exception as e:
            logger.debug(f"[{self.pid}] sesskey error: {e}")
        for cookie in self.session.cookies:
            if cookie.name.lower() in ("phpsessid", "session_id", "sid", "sessid"):
                self._sesskey_cache = cookie.value
                return self._sesskey_cache
        return ""

    def fetch(self):
        if not self._logged_in or not self._sesskey_cache:
            if not self._login():
                self._logged_in = False
                self._sesskey_cache = ""
                return []
            self._logged_in = True
            self._sesskey_cache = self._sesskey()

        base = self.config.get("base_url") or origin_from_url(self.config["login_url"])
        ajax = self.config.get("ajax_path", "/ints/agent/res/data_smscdr.php")
        today = datetime.now().strftime("%Y-%m-%d")
        params = {
            "draw": "1", "start": "0", "length": "100",
            "fdate1": f"{today} 00:00:00", "fdate2": f"{today} 23:59:59",
            "sesskey": self._sesskey_cache,
        }
        r = self.session.get(base + ajax, params=params, timeout=30)
        if "login" in r.url.lower() or r.status_code == 401 or r.status_code == 403:
            self._logged_in = False
            self._sesskey_cache = ""
            raise RuntimeError("session expired")
        if r.status_code != 200:
            raise RuntimeError(f"ajax HTTP {r.status_code}")
        try:
            data = r.json()
        except Exception:
            raise RuntimeError("ajax returned non-JSON")
        rows = data.get("data") or data.get("aaData") or []
        out = []
        for rec in rows:
            it = self._extract(rec)
            if it:
                out.append(it)
        return out

    def _extract(self, rec):
        if not isinstance(rec, list) or len(rec) < 5:
            return None
        if isinstance(rec[0], str) and rec[0].startswith("$"):
            return None
        date_val = str(rec[0] or "")
        num_val = re.sub(r"\D", "", str(rec[2] or ""))
        if len(num_val) < 7 or len(num_val) > 16:
            return None
        sms_val = ""
        for cell in rec[4:]:
            s = str(cell or "").strip()
            if not s:
                continue
            if re.match(r"^[\u20ac$\u00a3\u00a5]", s):
                continue
            if re.fullmatch(r"[\d.,\s]+", s):
                continue
            if len(s) >= 4:
                sms_val = s
                break
        otp = extract_otp(sms_val)
        ts = date_val if re.match(r"\d{4}-\d{2}-\d{2}", date_val) else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return {"number": num_val, "otp": otp, "message": sms_val[:500], "timestamp": ts}


# ─────────────────────────────────────────────────────────
#  API POLLER
# ─────────────────────────────────────────────────────────

class ApiPoller(PollerBase):
    NUM_FIELDS = ("number","num","phone","msisdn","sender","to","recipient","mobile","phone_number","to_number")
    MSG_FIELDS = ("message","msg","sms","content","text","body","sms_text","message_text","msg_text")
    TIME_FIELDS = ("date","time","timestamp","created_at","datetime","created","sent_at")

    def __init__(self, pid, config, panel):
        super().__init__(pid, config, panel)
        self.session = requests.Session()
        self.style = config.get("api_style") or detect_api_style(config.get("api_url", ""))
        self.headers = api_auth_headers(self.style, config.get("api_token", ""))
        self.params = api_request_params(self.style, config.get("api_token", ""))
        self.api_url = config.get("api_url", "")

    def fetch(self):
        if not self.api_url:
            return []
        try:
            r = self.session.get(self.api_url, headers=self.headers, params=self.params, timeout=20)
        except Exception as e:
            raise RuntimeError(f"api fetch: {e}")
        if r.status_code == 401 or r.status_code == 403:
            raise RuntimeError(f"api auth {r.status_code}")
        if r.status_code != 200:
            raise RuntimeError(f"api HTTP {r.status_code}")
        try:
            data = r.json()
        except Exception:
            raise RuntimeError("api not JSON")
        return self._walk(data)

    def _walk(self, node) -> List[dict]:
        out = []
        if isinstance(node, list):
            for x in node:
                out.extend(self._walk(x))
        elif isinstance(node, dict):
            it = self._from_dict(node)
            if it:
                out.append(it)
            else:
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        out.extend(self._walk(v))
        return out

    def _from_dict(self, d: dict) -> Optional[dict]:
        low = {str(k).lower(): v for k, v in d.items()}
        num = None
        for k in self.NUM_FIELDS:
            if k in low and low[k] is not None:
                cand = re.sub(r"\D", "", str(low[k]))
                if 7 <= len(cand) <= 16:
                    num = cand
                    break
        if not num:
            return None
        msg = None
        for k in self.MSG_FIELDS:
            if k in low and low[k] is not None:
                v = str(low[k])
                if len(v) > 3:
                    msg = v
                    break
        if not msg:
            return None
        ts = None
        for k in self.TIME_FIELDS:
            if k in low and low[k]:
                ts = str(low[k])
                if re.match(r"\d{4}-\d{2}-\d{2}", ts):
                    break
                ts = None
        if not ts:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return {"number": num, "otp": extract_otp(msg), "message": msg[:500], "timestamp": ts}


# ─────────────────────────────────────────────────────────
#  SOCKET POLLER
# ─────────────────────────────────────────────────────────

class SocketPoller(PollerBase):
    def __init__(self, pid, config, panel):
        super().__init__(pid, config, panel)
        self.ws = None

    def run(self):
        if not WS_OK:
            logger.error(f"[{self.pid}] websocket-client not installed, socket poller disabled")
            _panel_log_append(self.pid, "err", "websocket-client missing")
            return
        url = self.config.get("ws_url", "")
        while not self.stop_flag.is_set() and not _shutdown.is_set():
            try:
                self.ws = websocket.create_connection(url, timeout=30)
                update_panel_stats(self.pid, last_fetch_ok="1",
                                   last_fetch=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                _panel_log_append(self.pid, "ok", "socket connected")
                logger.info(f"[{self.pid}] socket connected")
                while not self.stop_flag.is_set() and not _shutdown.is_set():
                    raw = self.ws.recv()
                    if raw:
                        self._handle(raw)
            except Exception as e:
                update_panel_stats(self.pid, last_fetch_ok="0",
                                   last_error=str(e)[:200],
                                   error_count=self._err_count() + 1)
                _panel_log_append(self.pid, "err", f"socket: {e}")
                logger.error(f"[{self.pid}] socket error: {e}")
            finally:
                try:
                    if self.ws:
                        self.ws.close()
                except Exception:
                    pass
                self.ws = None
            self.stop_flag.wait(5)

    def _handle(self, raw):
        data = None
        try:
            data = json.loads(raw)
        except Exception:
            pass

        if isinstance(data, dict):
            num = None
            msg = None
            low = {str(k).lower(): v for k, v in data.items()}
            for k in ApiPoller.NUM_FIELDS:
                if k in low and low[k] is not None:
                    cand = re.sub(r"\D", "", str(low[k]))
                    if 7 <= len(cand) <= 16:
                        num = cand
                        break
            for k in ApiPoller.MSG_FIELDS:
                if k in low and low[k] is not None:
                    v = str(low[k])
                    if len(v) > 3:
                        msg = v
                        break
            if num and msg:
                forward_otp(
                    number=num, otp=extract_otp(msg), message=msg,
                    timestamp=None, panel_id=self.pid, panel_name=self.name,
                    panel_service_override=self.panel.get("service_override") or None,
                )
                return
        elif isinstance(data, list):
            for x in data:
                if isinstance(x, (dict, list)):
                    self._handle(json.dumps(x))
            return

        text = str(raw)
        num_m = re.search(r"\+?\d{8,16}", text)
        if num_m:
            num = re.sub(r"\D", "", num_m.group(0))
            forward_otp(
                number=num, otp=extract_otp(text), message=text,
                timestamp=None, panel_id=self.pid, panel_name=self.name,
                panel_service_override=self.panel.get("service_override") or None,
            )


# ─────────────────────────────────────────────────────────
#  PANEL LIFECYCLE
# ─────────────────────────────────────────────────────────

def start_panel(pid: str):
    panel = get_panel(pid)
    if not panel or not panel["enabled"]:
        return
    with _threads_lock:
        if pid in _panel_threads and _panel_threads[pid].is_alive():
            return
    fmt = panel["fmt"]
    cfg = panel["config"]
    if fmt in ("captcha", "nocaptcha"):
        poller = LoginPoller(pid, cfg, panel)
    elif fmt == "api":
        poller = ApiPoller(pid, cfg, panel)
    elif fmt == "socket":
        poller = SocketPoller(pid, cfg, panel)
    else:
        logger.error(f"[start_panel] unknown fmt {fmt} for {pid}")
        return
    t = threading.Thread(target=poller.run, name=f"panel-{pid}", daemon=True)
    with _threads_lock:
        _panel_threads[pid] = t
        _panel_pollers[pid] = poller
    t.start()
    logger.info(f"[start_panel] {pid} ({fmt})")


def stop_panel(pid: str):
    with _threads_lock:
        poller = _panel_pollers.pop(pid, None)
        t = _panel_threads.pop(pid, None)
    if poller:
        poller.stop()
        logger.info(f"[stop_panel] {pid}")


def stop_all_panels():
    with _threads_lock:
        ids = list(_panel_pollers.keys())
    for pid in ids:
        stop_panel(pid)


def start_all_panels():
    for p in list_panels():
        if p["enabled"]:
            start_panel(p["id"])


# ═══════════════════════════════════════════════════════════
#  HEALTH CHECK
# ═══════════════════════════════════════════════════════════

def health_check_loop():
    while not _shutdown.is_set():
        time.sleep(20)
        try:
            for p in list_panels():
                pid = p["id"]
                if not p["enabled"]:
                    continue
                with _threads_lock:
                    t = _panel_threads.get(pid)
                if t and t.is_alive():
                    continue
                # panel disabled itself due to too many restarts?
                if p["restarts"] >= 10:
                    logger.warning(f"[health] {pid} exceeded restart cap, disabling")
                    update_panel(pid, enabled=0)
                    _panel_log_append(pid, "err", "disabled after 10 restarts")
                    continue
                bucket = _panel_restarts.setdefault(pid, deque())
                now = time.time()
                while bucket and now - bucket[0] > 3600:
                    bucket.popleft()
                if len(bucket) >= 10:
                    logger.warning(f"[health] {pid} restart rate too high, disabling")
                    update_panel(pid, enabled=0)
                    _panel_log_append(pid, "err", "disabled (rate)")
                    continue
                bucket.append(now)
                update_panel(pid, restarts=(p["restarts"] + 1))
                logger.info(f"[health] respawning {pid} (restart #{p['restarts']+1})")
                _panel_log_append(pid, "info", f"respawn #{p['restarts']+1}")
                start_panel(pid)
        except Exception as e:
            logger.error(f"[health] loop error: {e}")


logger.info("PART 3 loaded: pollers, health check")
# ═══════════════════════════════════════════════════════════
#  PART 4: ADMIN UI, WIZARDS, MAIN
# ═══════════════════════════════════════════════════════════

def set_state(chat_id, state):
    with _states_lock:
        _states[chat_id] = state


def get_state(chat_id):
    with _states_lock:
        return _states.get(chat_id)


def clear_state(chat_id):
    with _states_lock:
        _states.pop(chat_id, None)


def admin_only(func):
    def wrapper(message, *a, **kw):
        if not is_admin(message.from_user.id):
            return
        return func(message, *a, **kw)
    return wrapper


def admin_cb(func):
    def wrapper(call, *a, **kw):
        if not is_admin(call.from_user.id):
            bot.answer_callback_query(call.id, "Not authorized.", show_alert=True)
            return
        return func(call, *a, **kw)
    return wrapper


# ═══════════════════════════════════════════════════════════
#  KEYBOARDS
# ═══════════════════════════════════════════════════════════

def main_menu():
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        types.InlineKeyboardButton("📡 Panels", callback_data="menu_panels"),
        types.InlineKeyboardButton("👥 Groups", callback_data="menu_groups"),
    )
    kb.add(
        types.InlineKeyboardButton("⚙️ Settings", callback_data="menu_settings"),
        types.InlineKeyboardButton("📊 Status", callback_data="menu_status"),
    )
    return kb


def panels_menu():
    kb = types.InlineKeyboardMarkup(row_width=1)
    for p in list_panels():
        icon = "🟢" if p["enabled"] else "🔴"
        stats = f"{p['otp_count']} OTP" + (f" · err {p['error_count']}" if p["error_count"] else "")
        kb.add(types.InlineKeyboardButton(f"{icon} {p['name']} [{p['fmt']}] · {stats}",
                                          callback_data=f"panel_view|{p['id']}"))
    kb.add(types.InlineKeyboardButton("➕ Add Panel", callback_data="panel_add"))
    kb.add(types.InlineKeyboardButton("🔁 Reload All", callback_data="panel_reload_all"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_main"))
    return kb


def panel_view_kb(pid, enabled):
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(types.InlineKeyboardButton("🔴 Disable" if enabled else "🟢 Enable",
                                      callback_data=f"panel_toggle|{pid}"))
    kb.add(types.InlineKeyboardButton("⚡ Fetch Now", callback_data=f"panel_fetch|{pid}"))
    kb.add(types.InlineKeyboardButton("📜 Log", callback_data=f"panel_log|{pid}"))
    kb.add(types.InlineKeyboardButton("🎯 Filter", callback_data=f"panel_filter|{pid}"))
    kb.add(types.InlineKeyboardButton("🗑 Delete", callback_data=f"panel_del|{pid}"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_panels"))
    return kb


def panel_filter_kb(pid):
    p = get_panel(pid)
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton(f"Poll: {p.get('poll_interval') or 'default'}s",
                                      callback_data=f"filter_poll|{pid}"))
    kb.add(types.InlineKeyboardButton(f"Service: {p.get('service_override') or 'auto'}",
                                      callback_data=f"filter_svc|{pid}"))
    kb.add(types.InlineKeyboardButton(f"Prefix: {p.get('number_prefix') or 'none'}",
                                      callback_data=f"filter_prefix|{pid}"))
    kb.add(types.InlineKeyboardButton(f"Block: {p.get('keyword_block') or 'none'}",
                                      callback_data=f"filter_block|{pid}"))
    grp = ", ".join(p.get("group_ids") or []) or "all enabled"
    kb.add(types.InlineKeyboardButton(f"Groups: {grp}", callback_data=f"filter_groups|{pid}"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data=f"panel_view|{pid}"))
    return kb


def groups_menu():
    kb = types.InlineKeyboardMarkup(row_width=1)
    for g in list_groups():
        gd = get_group(g[0])
        icon = "🟢" if gd["enabled"] else "🔴"
        kb.add(types.InlineKeyboardButton(f"{icon} {gd['title'] or gd['chat_id']}",
                                          callback_data=f"grp_view|{gd['chat_id']}"))
    kb.add(types.InlineKeyboardButton("➕ Add Group", callback_data="grp_add"))
    kb.add(types.InlineKeyboardButton("📢 Test Broadcast", callback_data="grp_test"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_main"))
    return kb


def group_view_kb(cid):
    g = get_group(cid)
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(types.InlineKeyboardButton("🔄 Toggle", callback_data=f"grp_toggle|{cid}"))
    kb.add(types.InlineKeyboardButton("🗑 Delete", callback_data=f"grp_del|{cid}"))
    kb.add(types.InlineKeyboardButton("✏️ Prefix", callback_data=f"grp_prefix|{cid}"))
    kb.add(types.InlineKeyboardButton("✏️ Suffix", callback_data=f"grp_suffix|{cid}"))
    kb.add(types.InlineKeyboardButton("🙈 Hide Msg", callback_data=f"grp_hidemsg|{cid}"))
    kb.add(types.InlineKeyboardButton("🙈 Hide App", callback_data=f"grp_hideapp|{cid}"))
    kb.add(types.InlineKeyboardButton("🔕 Silent", callback_data=f"grp_silent|{cid}"))
    kb.add(types.InlineKeyboardButton("⏱ Auto-del", callback_data=f"grp_autodel|{cid}"))
    kb.add(types.InlineKeyboardButton("🎯 Service Filter", callback_data=f"grp_svcfilter|{cid}"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_groups"))
    return kb


def group_view_text(cid):
    g = get_group(cid)
    return (
        f"<b>Group:</b> {g['title'] or g['chat_id']}\n"
        f"<code>{g['chat_id']}</code>\n"
        f"Enabled: {'✅' if g['enabled'] else '❌'}\n"
        f"Prefix: {g['prefix'] or '—'}\n"
        f"Suffix: {g['suffix'] or '—'}\n"
        f"Hide Message: {'✅' if g['hide_message'] == 1 else ('❌' if g['hide_message'] == 0 else 'inherit')}\n"
        f"Hide App: {'✅' if g['hide_app_name'] == 1 else ('❌' if g['hide_app_name'] == 0 else 'inherit')}\n"
        f"Silent: {'✅' if g['silent'] else '❌'}\n"
        f"Auto-delete: {g['autodelete'] if g['autodelete'] != -1 else 'inherit'}\n"
        f"Service filter: {g['service_filter'] or '—'}\n"
    )


def settings_menu():
    s = all_settings()
    def row(label, key):
        on = s.get(key) == "1"
        return types.InlineKeyboardButton(f"{'✅' if on else '❌'} {label}",
                                          callback_data=f"set_toggle|{key}")
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(row("Hide App Name", "hide_app_name"))
    kb.add(row("Hide Message", "hide_message"))
    kb.add(row("Hide OTP", "hide_otp"))
    kb.add(row("Hide Time", "hide_time"))
    kb.add(row("Hide Number", "hide_number"))
    kb.add(row("Copy OTP Button", "copy_button"))
    kb.add(row("Maintenance Mode", "maintenance"))
    kb.add(types.InlineKeyboardButton(f"Mask style: {s.get('mask_style', 'default')}",
                                      callback_data="set_mask"))
    kb.add(types.InlineKeyboardButton(f"Autodelete: {s.get('autodelete_seconds', '300')}s",
                                      callback_data="set_autodel"))
    kb.add(types.InlineKeyboardButton(f"Bot link: {s.get('group_link') or 'none'}",
                                      callback_data="set_link"))
    kb.add(types.InlineKeyboardButton(f"Header: {s.get('header_name', 'Anonmatrixx')}",
                                      callback_data="set_header"))
    kb.add(types.InlineKeyboardButton(f"Global rate: {s.get('global_rate_limit', '25')}/min",
                                      callback_data="set_rate"))
    kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_main"))
    return kb


# ═══════════════════════════════════════════════════════════
#  COMMANDS
# ═══════════════════════════════════════════════════════════

@bot.message_handler(commands=["start"])
@admin_only
def cmd_start(message):
    bot.send_message(message.chat.id, "👋 <b>Panel Bot Admin</b>", reply_markup=main_menu(), parse_mode="HTML")


@bot.message_handler(commands=["id"])
def cmd_id(message):
    bot.reply_to(message, f"Your ID: <code>{message.from_user.id}</code>", parse_mode="HTML")


@bot.message_handler(commands=["addgroup"])
@admin_only
def cmd_addgroup(message):
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(message, "Usage: /addgroup <chat_id or @username>")
        return
    target = parts[1].strip()
    try:
        chat = bot.get_chat(target)
        add_group(chat.id, chat.title or target)
        bot.reply_to(message, f"✅ Added {chat.title or target} ({chat.id})")
    except Exception as e:
        bot.reply_to(message, f"❌ Could not resolve: {e}")


@bot.message_handler(commands=["delgroup"])
@admin_only
def cmd_delgroup(message):
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        bot.reply_to(message, "Usage: /delgroup <chat_id>")
        return
    ok = delete_group(parts[1].strip())
    bot.reply_to(message, "✅ Deleted" if ok else "❌ Not found")


@bot.message_handler(commands=["groups"])
@admin_only
def cmd_groups(message):
    bot.send_message(message.chat.id, "👥 <b>Groups</b>", reply_markup=groups_menu(), parse_mode="HTML")


@bot.message_handler(commands=["panels"])
@admin_only
def cmd_panels(message):
    bot.send_message(message.chat.id, "📡 <b>Panels</b>", reply_markup=panels_menu(), parse_mode="HTML")


@bot.message_handler(commands=["settings"])
@admin_only
def cmd_settings(message):
    bot.send_message(message.chat.id, "⚙️ <b>Settings</b>", reply_markup=settings_menu(), parse_mode="HTML")


@bot.message_handler(commands=["addadmin"])
@admin_only
def cmd_addadmin(message):
    if message.from_user.id != min(ADMIN_IDS):
        bot.reply_to(message, "Only the owner can add admins.")
        return
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2 or not parts[1].strip().isdigit():
        bot.reply_to(message, "Usage: /addadmin <user_id>")
        return
    add_admin(int(parts[1].strip()))
    bot.reply_to(message, "✅ Admin added")


@bot.message_handler(commands=["deladmin"])
@admin_only
def cmd_deladmin(message):
    if message.from_user.id != min(ADMIN_IDS):
        bot.reply_to(message, "Only the owner can remove admins.")
        return
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2 or not parts[1].strip().isdigit():
        bot.reply_to(message, "Usage: /deladmin <user_id>")
        return
    ok = del_admin(int(parts[1].strip()))
    bot.reply_to(message, "✅ Removed" if ok else "❌ Cannot remove owner or not found")


# ═══════════════════════════════════════════════════════════
#  CALLBACK ROUTER
# ═══════════════════════════════════════════════════════════

@bot.callback_query_handler(func=lambda c: c.data.startswith("copy|"))
def cb_copy_router(call):
    cb_copy(call)


@bot.callback_query_handler(func=lambda c: True)
@admin_cb
def cb_router(call):
    data = call.data
    chat = call.message.chat.id
    mid = call.message.message_id

    try:
        if data == "menu_main":
            bot.edit_message_text("👋 <b>Panel Bot Admin</b>", chat, mid, parse_mode="HTML", reply_markup=main_menu())
        elif data == "menu_panels":
            bot.edit_message_text("📡 <b>Panels</b>", chat, mid, parse_mode="HTML", reply_markup=panels_menu())
        elif data == "menu_groups":
            bot.edit_message_text("👥 <b>Groups</b>", chat, mid, parse_mode="HTML", reply_markup=groups_menu())
        elif data == "menu_settings":
            bot.edit_message_text("⚙️ <b>Settings</b>", chat, mid, parse_mode="HTML", reply_markup=settings_menu())
        elif data == "menu_status":
            panels = list_panels()
            groups = list_groups()
            on_p = sum(1 for p in panels if p["enabled"])
            on_g = sum(1 for g in groups if g[2])
            total_otp = sum(p["otp_count"] for p in panels)
            txt = (f"📊 <b>Status</b>\n\n"
                   f"Panels: {len(panels)} total, {on_p} on\n"
                   f"Groups: {len(groups)} total, {on_g} on\n"
                   f"OTPs forwarded: {total_otp}\n"
                   f"Maintenance: {'ON' if get_setting('maintenance', '0') == '1' else 'off'}")
            bot.edit_message_text(txt, chat, mid, parse_mode="HTML", reply_markup=main_menu())

        elif data.startswith("panel_view|"):
            pid = data.split("|", 1)[1]
            p = get_panel(pid)
            if not p:
                bot.answer_callback_query(call.id, "Not found", show_alert=True)
                return
            stats_rows = list_panels()
            st = next((x for x in stats_rows if x["id"] == pid), {})
            txt = (f"<b>{p['name']}</b>\n"
                   f"Format: {p['fmt']}\n"
                   f"Enabled: {'✅' if p['enabled'] else '❌'}\n"
                   f"OTPs: {st.get('otp_count', 0)} · Errors: {st.get('error_count', 0)}\n"
                   f"Last OTP: {st.get('last_otp') or '—'}\n"
                   f"Last err: {st.get('last_error') or '—'}\n")
            bot.edit_message_text(txt, chat, mid, parse_mode="HTML", reply_markup=panel_view_kb(pid, p["enabled"]))

        elif data.startswith("panel_toggle|"):
            pid = data.split("|", 1)[1]
            toggle_panel(pid)
            bot.edit_message_text("📡 <b>Panels</b>", chat, mid, parse_mode="HTML", reply_markup=panels_menu())

        elif data.startswith("panel_del|"):
            pid = data.split("|", 1)[1]
            delete_panel(pid)
            bot.edit_message_text("📡 <b>Panels</b>", chat, mid, parse_mode="HTML", reply_markup=panels_menu())

        elif data == "panel_add":
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.add(types.InlineKeyboardButton("Auto Captcha", callback_data="wizard|captcha"))
            kb.add(types.InlineKeyboardButton("No Captcha", callback_data="wizard|nocaptcha"))
            kb.add(types.InlineKeyboardButton("API Panel", callback_data="wizard|api"))
            kb.add(types.InlineKeyboardButton("Live Socket", callback_data="wizard|socket"))
            kb.add(types.InlineKeyboardButton("◀️ Back", callback_data="menu_panels"))
            bot.edit_message_text("➕ <b>Choose format</b>", chat, mid, parse_mode="HTML", reply_markup=kb)

        elif data == "panel_reload_all":
            stop_all_panels()
            time.sleep(1)
            start_all_panels()
            bot.answer_callback_query(call.id, "Reloaded", show_alert=False)
            bot.edit_message_text("📡 <b>Panels</b>", chat, mid, parse_mode="HTML", reply_markup=panels_menu())

        elif data.startswith("panel_fetch|"):
            pid = data.split("|", 1)[1]
            p = get_panel(pid)
            if not p:
                bot.answer_callback_query(call.id, "Not found", show_alert=True)
                return
            bot.answer_callback_query(call.id, "Fetching once…", show_alert=False)
            result_holder = {}
            def _one():
                try:
                    fmt = p["fmt"]
                    cfg = p["config"]
                    if fmt in ("captcha", "nocaptcha"):
                        poller = LoginPoller(pid, cfg, p)
                    elif fmt == "api":
                        poller = ApiPoller(pid, cfg, p)
                    else:
                        result_holder["items"] = [{"_note": "socket panels can't be dry-run"}]
                        return
                    result_holder["items"] = poller.fetch()[:5]
                except Exception as e:
                    result_holder["error"] = str(e)
            th = threading.Thread(target=_one, daemon=True)
            th.start()
            th.join(timeout=30)
            if "error" in result_holder:
                bot.send_message(chat, f"❌ Fetch error: {result_holder['error']}")
            else:
                items = result_holder.get("items", [])
                if not items:
                    bot.send_message(chat, "Fetched 0 items.")
                else:
                    lines = [f"⚡ <b>Dry run</b> — {len(items)} item(s):"]
                    for it in items:
                        if "_note" in it:
                            lines.append(it["_note"])
                        else:
                            lines.append(f"📱 {it.get('number')} · 🔑 {it.get('otp')} · {it.get('message', '')[:80]}")
                    bot.send_message(chat, "\n".join(lines), parse_mode="HTML")

        elif data.startswith("panel_log|"):
            pid = data.split("|", 1)[1]
            buf = _panel_logs.get(pid) or deque()
            if not buf:
                bot.send_message(chat, "No log entries yet.")
            else:
                lines = [f"📜 <b>Log — {pid}</b>"]
                for ts, kind, txt in list(buf)[:20]:
                    lines.append(f"[{ts}] {kind}: {txt}")
                bot.send_message(chat, "\n".join(lines), parse_mode="HTML")

        elif data.startswith("panel_filter|"):
            pid = data.split("|", 1)[1]
            bot.edit_message_text(f"🎯 <b>Filters — {pid}</b>", chat, mid,
                                  parse_mode="HTML", reply_markup=panel_filter_kb(pid))

        elif data.startswith("filter_poll|"):
            pid = data.split("|", 1)[1]
            set_state(chat, {"kind": "filter_poll", "pid": pid})
            bot.edit_message_text("Send poll interval in seconds (0 = default):", chat, mid)
        elif data.startswith("filter_svc|"):
            pid = data.split("|", 1)[1]
            set_state(chat, {"kind": "filter_svc", "pid": pid})
            bot.edit_message_text("Send service override (e.g. BOLT) or 'auto' to clear:", chat, mid)
        elif data.startswith("filter_prefix|"):
            pid = data.split("|", 1)[1]
            set_state(chat, {"kind": "filter_prefix", "pid": pid})
            bot.edit_message_text("Send number prefix (e.g. 20) or 'none' to clear:", chat, mid)
        elif data.startswith("filter_block|"):
            pid = data.split("|", 1)[1]
            set_state(chat, {"kind": "filter_block", "pid": pid})
            bot.edit_message_text("Send comma-separated keywords to block or 'none' to clear:", chat, mid)
        elif data.startswith("filter_groups|"):
            pid = data.split("|", 1)[1]
            p = get_panel(pid)
            all_g = list_groups()
            kb = types.InlineKeyboardMarkup(row_width=1)
            for g in all_g:
                gd = get_group(g[0])
                selected = gd["chat_id"] in (p.get("group_ids") or [])
                kb.add(types.InlineKeyboardButton(
                    f"{'✅' if selected else '⬜'} {gd['title'] or gd['chat_id']}",
                    callback_data=f"filter_grptoggle|{pid}|{gd['chat_id']}"))
            kb.add(types.InlineKeyboardButton("◀️ Back", callback_data=f"panel_filter|{pid}"))
            bot.edit_message_text("Choose groups for this panel (empty = all enabled):", chat, mid,
                                  reply_markup=kb)

        elif data.startswith("filter_grptoggle|"):
            parts = data.split("|")
            pid, gid = parts[1], parts[2]
            p = get_panel(pid)
            ids = set(p.get("group_ids") or [])
            if gid in ids:
                ids.remove(gid)
            else:
                ids.add(gid)
            update_panel(pid, group_ids=list(ids))
            p = get_panel(pid)
            all_g = list_groups()
            kb = types.InlineKeyboardMarkup(row_width=1)
            for g in all_g:
                gd = get_group(g[0])
                selected = gd["chat_id"] in (p.get("group_ids") or [])
                kb.add(types.InlineKeyboardButton(
                    f"{'✅' if selected else '⬜'} {gd['title'] or gd['chat_id']}",
                    callback_data=f"filter_grptoggle|{pid}|{gd['chat_id']}"))
            kb.add(types.InlineKeyboardButton("◀️ Back", callback_data=f"panel_filter|{pid}"))
            bot.edit_message_text("Choose groups for this panel (empty = all enabled):", chat, mid,
                                  reply_markup=kb)

        elif data == "grp_add":
            set_state(chat, {"kind": "grp_add"})
            bot.edit_message_text("Send the chat ID or @username of the group.", chat, mid)

        elif data == "grp_test":
            broadcast_test_message(chat)

        elif data.startswith("grp_view|"):
            cid = data.split("|", 1)[1]
            bot.edit_message_text(group_view_text(cid), chat, mid,
                                  parse_mode="HTML", reply_markup=group_view_kb(cid))

        elif data.startswith("grp_toggle|"):
            cid = data.split("|", 1)[1]
            toggle_group(cid)
            bot.edit_message_text(group_view_text(cid), chat, mid,
                                  parse_mode="HTML", reply_markup=group_view_kb(cid))

        elif data.startswith("grp_del|"):
            cid = data.split("|", 1)[1]
            delete_group(cid)
            bot.edit_message_text("👥 <b>Groups</b>", chat, mid, parse_mode="HTML", reply_markup=groups_menu())

        elif data.startswith("grp_prefix|"):
            cid = data.split("|", 1)[1]
            set_state(chat, {"kind": "grp_prefix", "cid": cid})
            bot.edit_message_text("Send new prefix or 'none':", chat, mid)
        elif data.startswith("grp_suffix|"):
            cid = data.split("|", 1)[1]
            set_state(chat, {"kind": "grp_suffix", "cid": cid})
            bot.edit_message_text("Send new suffix or 'none':", chat, mid)
        elif data.startswith("grp_autodel|"):
            cid = data.split("|", 1)[1]
            set_state(chat, {"kind": "grp_autodel", "cid": cid})
            bot.edit_message_text("Seconds to auto-delete (-1 = inherit, 0 = never):", chat, mid)
        elif data.startswith("grp_svcfilter|"):
            cid = data.split("|", 1)[1]
            set_state(chat, {"kind": "grp_svcfilter", "cid": cid})
            bot.edit_message_text("Comma-separated service names (BOLT,WHATSAPP) or 'none':", chat, mid)

        elif data.startswith("grp_hidemsg|"):
            cid = data.split("|", 1)[1]
            cur = get_group(cid)["hide_message"]
            new = 1 if cur != 1 else 0
            update_group(cid, hide_message=new)
            bot.edit_message_text(group_view_text(cid), chat, mid, parse_mode="HTML", reply_markup=group_view_kb(cid))
        elif data.startswith("grp_hideapp|"):
            cid = data.split("|", 1)[1]
            cur = get_group(cid)["hide_app_name"]
            new = 1 if cur != 1 else 0
            update_group(cid, hide_app_name=new)
            bot.edit_message_text(group_view_text(cid), chat, mid, parse_mode="HTML", reply_markup=group_view_kb(cid))
        elif data.startswith("grp_silent|"):
            cid = data.split("|", 1)[1]
            cur = get_group(cid)["silent"]
            update_group(cid, silent=0 if cur else 1)
            bot.edit_message_text(group_view_text(cid), chat, mid, parse_mode="HTML", reply_markup=group_view_kb(cid))

        elif data.startswith("set_toggle|"):
            key = data.split("|", 1)[1]
            cur = get_setting(key, "0")
            set_setting(key, "0" if cur == "1" else "1")
            bot.edit_message_text("⚙️ <b>Settings</b>", chat, mid, parse_mode="HTML", reply_markup=settings_menu())
        elif data == "set_mask":
            cycle = {"default": "aggressive", "aggressive": "none", "none": "default"}
            cur = get_setting("mask_style", "default")
            set_setting("mask_style", cycle.get(cur, "default"))
            bot.edit_message_text("⚙️ <b>Settings</b>", chat, mid, parse_mode="HTML", reply_markup=settings_menu())
        elif data == "set_autodel":
            set_state(chat, {"kind": "set_autodel"})
            bot.edit_message_text("Send seconds (0 = never):", chat, mid)
        elif data == "set_link":
            set_state(chat, {"kind": "set_link"})
            bot.edit_message_text("Send bot link URL or 'none':", chat, mid)
        elif data == "set_header":
            set_state(chat, {"kind": "set_header"})
            bot.edit_message_text("Send header text:", chat, mid)
        elif data == "set_rate":
            set_state(chat, {"kind": "set_rate"})
            bot.edit_message_text("Global rate limit (messages / min per group):", chat, mid)

        elif data.startswith("wizard|"):
            fmt = data.split("|", 1)[1]
            next_step, prompt = wizard_start(fmt)
            set_state(chat, {"kind": fmt, "step": next_step, "data": {}})
            bot.edit_message_text(prompt, chat, mid, parse_mode="HTML")

        else:
            bot.answer_callback_query(call.id)
    except Exception as e:
        logger.error(f"[cb] {data}: {e}")
        logger.debug(traceback.format_exc())
        bot.answer_callback_query(call.id, "Error", show_alert=True)


# ═══════════════════════════════════════════════════════════
#  TEXT-INPUT HANDLER
# ═══════════════════════════════════════════════════════════

@bot.message_handler(func=lambda m: is_admin(m.from_user.id) and get_state(m.chat.id) is not None,
                     content_types=["text"])
def wizard_input(message):
    st = get_state(message.chat.id)
    if not st:
        return
    chat = message.chat.id
    kind = st.get("kind")
    step = st.get("step")
    d = st.get("data", {})
    txt = (message.text or "").strip()

    def back_to_menus():
        clear_state(chat)
        bot.send_message(chat, "✅", reply_markup=main_menu())

    try:
        # ── PANEL WIZARDS ─────────────────────────
        if kind in ("captcha", "nocaptcha"):
            if step == "login_url":
                d["login_url"] = txt
                set_state(chat, {"kind": kind, "step": "username", "data": d})
                bot.send_message(chat, "Username:")
            elif step == "username":
                d["username"] = txt
                set_state(chat, {"kind": kind, "step": "password", "data": d})
                bot.send_message(chat, "Password:")
            elif step == "password":
                d["password"] = txt
                pid, cfg = build_login_panel_config(
                    name=d.get("username") or "panel",
                    login_url=d["login_url"],
                    username=d["username"],
                    password=d["password"],
                    no_captcha=(kind == "nocaptcha"),
                )
                save_panel(pid, cfg.get("name", pid), kind, cfg)
                start_panel(pid)
                clear_state(chat)
                bot.send_message(chat, f"✅ Panel saved: <b>{cfg.get('name')}</b> ({kind})", parse_mode="HTML")
            return

        if kind == "api":
            if step == "api_name":
                d["name"] = txt
                set_state(chat, {"kind": kind, "step": "api_url", "data": d})
                bot.send_message(chat, "API URL:")
            elif step == "api_url":
                d["api_url"] = txt
                set_state(chat, {"kind": kind, "step": "api_token", "data": d})
                bot.send_message(chat, "API token:")
            elif step == "api_token":
                d["api_token"] = txt
                pid, cfg = build_api_panel_config(d["name"], d["api_url"], d["api_token"])
                save_panel(pid, cfg.get("name", pid), "api", cfg)
                start_panel(pid)
                clear_state(chat)
                bot.send_message(chat, f"✅ API panel saved: <b>{cfg.get('name')}</b> style={cfg.get('api_style')}", parse_mode="HTML")
            return

        if kind == "socket":
            if step == "sock_name":
                d["name"] = txt
                set_state(chat, {"kind": kind, "step": "sock_url", "data": d})
                bot.send_message(chat, "WebSocket URL (wss://...):")
            elif step == "sock_url":
                d["ws_url"] = txt
                pid, cfg = build_socket_panel_config(d["name"], d["ws_url"])
                save_panel(pid, cfg.get("name", pid), "socket", cfg)
                start_panel(pid)
                clear_state(chat)
                bot.send_message(chat, f"✅ Socket panel saved: <b>{cfg.get('name')}</b>", parse_mode="HTML")
            return

        # ── GROUP ─────────────────────────────────
        if kind == "grp_add":
            try:
                ch = bot.get_chat(txt)
                add_group(ch.id, ch.title or txt)
                bot.send_message(chat, f"✅ Added {ch.title or txt} ({ch.id})")
            except Exception as e:
                bot.send_message(chat, f"❌ {e}")
            clear_state(chat)
            return

        if kind == "grp_prefix":
            update_group(st["cid"], prefix="" if txt.lower() == "none" else txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Prefix saved")
            return
        if kind == "grp_suffix":
            update_group(st["cid"], suffix="" if txt.lower() == "none" else txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Suffix saved")
            return
        if kind == "grp_autodel":
            try:
                update_group(st["cid"], autodelete=int(txt))
                clear_state(chat)
                bot.send_message(chat, "✅ Saved")
            except ValueError:
                bot.send_message(chat, "❌ Must be integer")
            return
        if kind == "grp_svcfilter":
            update_group(st["cid"], service_filter="" if txt.lower() == "none" else txt.upper())
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return

        # ── PANEL FILTERS ─────────────────────────
        if kind == "filter_poll":
            try:
                update_panel(st["pid"], poll_interval=int(txt))
                clear_state(chat)
                bot.send_message(chat, "✅ Saved")
            except ValueError:
                bot.send_message(chat, "❌ Must be integer")
            return
        if kind == "filter_svc":
            update_panel(st["pid"], service_override="" if txt.lower() == "auto" else txt.upper())
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return
        if kind == "filter_prefix":
            update_panel(st["pid"], number_prefix="" if txt.lower() == "none" else txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return
        if kind == "filter_block":
            update_panel(st["pid"], keyword_block="" if txt.lower() == "none" else txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return

        # ── GLOBAL SETTINGS ───────────────────────
        if kind == "set_autodel":
            try:
                set_setting("autodelete_seconds", str(int(txt)))
                clear_state(chat)
                bot.send_message(chat, "✅ Saved")
            except ValueError:
                bot.send_message(chat, "❌ Must be integer")
            return
        if kind == "set_link":
            set_setting("group_link", "" if txt.lower() == "none" else txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return
        if kind == "set_header":
            set_setting("header_name", txt)
            clear_state(chat)
            bot.send_message(chat, "✅ Saved")
            return
        if kind == "set_rate":
            try:
                set_setting("global_rate_limit", str(int(txt)))
                clear_state(chat)
                bot.send_message(chat, "✅ Saved")
            except ValueError:
                bot.send_message(chat, "❌ Must be integer")
            return
    except Exception as e:
        clear_state(chat)
        logger.error(f"[wizard] {e}")
        logger.debug(traceback.format_exc())
        bot.send_message(chat, f"❌ Error: {e}")


# ═══════════════════════════════════════════════════════════
#  STARTUP / SHUTDOWN
# ═══════════════════════════════════════════════════════════

def _graceful_shutdown(signum, frame):
    logger.info(f"signal {signum}, shutting down…")
    _shutdown.set()
    stop_all_panels()
    try:
        bot.stop_polling()
    except Exception:
        pass


def _prune_loop():
    while not _shutdown.is_set():
        time.sleep(3600)
        try:
            prune_seen(7)
        except Exception as e:
            logger.error(f"prune error: {e}")


def main():
    init_db()
    signal.signal(signal.SIGINT, _graceful_shutdown)
    signal.signal(signal.SIGTERM, _graceful_shutdown)

    logger.info(f"starting bot · admins={sorted(ADMIN_IDS)}")
    logger.info(f"loaded {len(list_panels())} panels, {len(list_groups())} groups")

    start_all_panels()
    threading.Thread(target=health_check_loop, daemon=True).start()
    threading.Thread(target=_prune_loop, daemon=True).start()

    try:
        bot.infinity_polling(timeout=30, long_polling_timeout=25)
    except Exception as e:
        logger.error(f"polling crashed: {e}")
        logger.debug(traceback.format_exc())
        _shutdown.set()
        stop_all_panels()


if __name__ == "__main__":
    main()
