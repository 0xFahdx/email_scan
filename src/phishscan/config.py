"""Settings and API keys.

Where keys are read from (first found wins, environment variables override all):
  1. --config PATH
  2. ./config.json                (current folder)
  3. <project>/config.json        (next to phishscan.py)
  4. user folder: %APPDATA%\\phishscan\\config.json (Windows) or ~/.config/phishscan/config.json
Environment variables: VT_API_KEY, ABUSEIPDB_API_KEY, MXTOOLBOX_API_KEY
"""

import json
import os

from .console import c, log

CONFIG_NAME = "config.json"
CACHE_NAME = ".phishscan_cache.json"
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(os.path.dirname(PACKAGE_DIR))   # <root>/src/phishscan -> <root>

DEFAULT_CONFIG = {
    "virustotal_api_key": "",
    "abuseipdb_api_key": "",
    "mxtoolbox_api_key": "",
    "vt_requests_per_minute": 4,
    "vt_max_lookups_per_email": 8,
    "cache_hours": 24,
}

ENV_VARS = {
    "virustotal_api_key": ("VT_API_KEY", "VIRUSTOTAL_API_KEY"),
    "abuseipdb_api_key": ("ABUSEIPDB_API_KEY",),
    "mxtoolbox_api_key": ("MXTOOLBOX_API_KEY",),
}


def _is_checkout():
    return os.path.isfile(os.path.join(PROJECT_ROOT, "phishscan.py"))


def user_dir():
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "phishscan")


def home_dir():
    """Folder for config.json and the lookup cache."""
    if _is_checkout() and os.access(PROJECT_ROOT, os.W_OK):
        return PROJECT_ROOT
    d = user_dir()
    os.makedirs(d, exist_ok=True)
    return d


def config_path(explicit=None):
    if explicit:
        return explicit
    candidates = [os.path.join(os.getcwd(), CONFIG_NAME)]
    if _is_checkout():
        candidates.append(os.path.join(PROJECT_ROOT, CONFIG_NAME))
    candidates.append(os.path.join(user_dir(), CONFIG_NAME))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return os.path.join(home_dir(), CONFIG_NAME)


def cache_path():
    return os.path.join(home_dir(), CACHE_NAME)


def _placeholder(v):
    v = str(v or "")
    return not v or set(v) <= {"*"} or "your_" in v.lower() or v.upper().startswith("PUT_")


def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            for svc in ("virustotal", "abuseipdb", "mxtoolbox"):  # accept the old nested format
                if isinstance(raw.get(svc), dict):
                    raw.setdefault(svc + "_api_key", raw[svc].get("api_key", ""))
            for k in DEFAULT_CONFIG:
                if k in raw:
                    cfg[k] = raw[k]
        except (ValueError, OSError) as ex:
            log(c("Could not read %s: %s" % (path, ex), "yellow"))
    for k, names in ENV_VARS.items():
        for n in names:
            if os.environ.get(n):
                cfg[k] = os.environ[n].strip()
    for k in ENV_VARS:
        if _placeholder(cfg[k]):
            cfg[k] = ""
    return cfg


def setup_config(path):
    log(c("PhishScan setup - API keys (press Enter to keep the current value / skip)", "bold"))
    log("Free keys:  VirusTotal  https://www.virustotal.com/gui/my-apikey")
    log("            AbuseIPDB   https://www.abuseipdb.com/account/api")
    log("            MXToolbox   https://mxtoolbox.com/user/api")
    cfg = load_config(path)
    for k, label in (("virustotal_api_key", "VirusTotal"), ("abuseipdb_api_key", "AbuseIPDB"),
                     ("mxtoolbox_api_key", "MXToolbox")):
        cur = cfg.get(k, "")
        shown = (cur[:4] + "..." + cur[-4:]) if len(cur) > 10 else (cur or "not set")
        val = input("  %s key [%s]: " % (label, shown)).strip()
        if val:
            cfg[k] = val
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    log(c("Saved to %s" % path, "green"))
    log("Keep this file private - do not commit or share it.")


def check_keys(intel):
    """Test every configured key with one cheap request. Returns True if all work."""
    ok = True
    for svc in intel.services:
        label = "  %-11s: " % svc.name
        if not svc.key:
            log(label + c("not configured", "yellow"))
            continue
        status, data = svc.check_key()
        if status == 200:
            extra = ""
            if svc.name == "MXToolbox" and isinstance(data, dict):
                extra = "  (used %s of %s lookups today)" % (data.get("DnsRequests"), data.get("DnsMax"))
            log(label + c("OK", "green") + extra)
        else:
            log(label + c("FAILED (HTTP %s) %s" % (status, str(data)[:120]), "red"))
            ok = False
    return ok
