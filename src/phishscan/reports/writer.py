"""Write all report files for one email into its own folder."""

import csv
import datetime as dt
import json
import os
import re

from .html import html_report
from .text import text_report


def safe_name(s):
    s = re.sub(r"[^A-Za-z0-9._\-]+", "_", s).strip("._")
    return s[:60] or "email"


def write_reports(res, out_root):
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    folder = os.path.join(out_root, "%s_%s" % (safe_name(os.path.splitext(res["label"])[0]), stamp))
    n = 1
    base = folder
    while os.path.exists(folder):
        n += 1
        folder = "%s_%d" % (base, n)
    os.makedirs(folder)
    iocs = res["iocs"]

    with open(os.path.join(folder, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False, default=str)

    with open(os.path.join(folder, "indicators.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Severity", "Category", "Indicator", "Value", "Detail"])
        for it in res["indicators"]:
            w.writerow([it["severity"], it["category"], it["title"], it["value"], it["detail"]])

    with open(os.path.join(folder, "iocs.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["Type", "Value", "Defanged", "Context"])
        for i in iocs:
            w.writerow([i["type"], i["value"], i["defanged"], i["context"]])

    with open(os.path.join(folder, "headers.txt"), "w", encoding="utf-8") as f:
        f.write(res["raw_headers"])

    with open(os.path.join(folder, "report.txt"), "w", encoding="utf-8") as f:
        f.write(text_report(res))

    with open(os.path.join(folder, "report.html"), "w", encoding="utf-8") as f:
        f.write(html_report(res))
    return folder
