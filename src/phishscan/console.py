"""Console output helpers (colours work on Windows 10+, Linux and macOS)."""

import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

if os.name == "nt":
    os.system("")  # turns on ANSI colours in the Windows console


_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


_COL = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35",
        "cyan": "36", "grey": "90", "bold": "1"}


def c(text, color):
    if not _USE_COLOR:
        return text
    return "\033[%sm%s\033[0m" % (_COL[color], text)


def log(msg=""):
    print(msg, flush=True)


SEV_COLOR = {"Critical": "magenta", "High": "red", "Medium": "yellow", "Low": "cyan", "Info": "grey"}


VERDICT_COLOR = {"MALICIOUS": "red", "SUSPICIOUS": "yellow", "LOW RISK": "cyan", "CLEAN": "green"}
