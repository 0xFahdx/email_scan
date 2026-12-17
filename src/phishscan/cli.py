"""Command line: argument parsing, interactive mode, batch runs."""

import argparse
import csv
import datetime as dt
import os
import pathlib
import sys
import webbrowser

from . import __version__
from .config import cache_path, check_keys, config_path, load_config, setup_config
from .console import VERDICT_COLOR, c, log
from .engine import analyze, build_iocs
from .intel import Cache, Intel
from .loader import collect_files, ext_of, load_file, looks_like_email
from .redaction import make_redactor
from .reports import print_result, write_reports


def open_file(path):
    try:
        webbrowser.open(pathlib.Path(os.path.abspath(path)).as_uri())
    except Exception as ex:
        log("Could not open the browser (%s). Open this file yourself: %s" % (ex, path))


def run(files, intel, out_root, redact=True, open_report=False):
    """Analyze every file, write the reports, print a batch summary. Returns summary rows."""
    os.makedirs(out_root, exist_ok=True)
    summary = []
    last_folder = None
    for path in files:
        try:
            emails = load_file(path)
        except Exception as ex:
            log(c("\nCould not read %s: %s" % (path, ex), "red"))
            continue
        for le in emails:
            if not looks_like_email(le):
                log(c("\nSkipped %s: it does not look like an email (no From/Received/Subject headers)" % le.label, "yellow"))
                continue
            try:
                res = analyze(le, intel)
            except Exception as ex:
                log(c("  Analysis failed for %s: %s" % (le.label, ex), "red"))
                continue
            recipients = res.pop("_recipients", [])
            if redact:
                res = make_redactor(recipients)(res)
            res["iocs"] = build_iocs(res)
            folder = write_reports(res, out_root)
            last_folder = folder
            print_result(res, folder)
            summary.append({"file": res["label"], "verdict": res["verdict"], "score": res["score"],
                            "attack_types": "; ".join(a["type"] for a in res["attack_types"]),
                            "from": res["summary"]["from"], "subject": res["summary"]["subject"],
                            "indicators": len(res["indicators"]), "report": os.path.join(folder, "report.html")})
    intel.cache.save()
    if len(summary) > 1:
        sp = os.path.join(out_root, "summary_%s.csv" % dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
        with open(sp, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
            w.writeheader()
            w.writerows(summary)
        log(c("\n" + "=" * 70, "bold"))
        log(c(" BATCH SUMMARY (%d emails)" % len(summary), "bold"))
        for s in summary:
            log("  %s %3d  %-24s %s" % (c("%-10s" % s["verdict"], VERDICT_COLOR[s["verdict"]]), s["score"],
                                       s["file"][:24], s["attack_types"]))
        log("  Summary CSV: " + sp)
    if open_report and last_folder:
        open_file(os.path.join(last_folder, "report.html"))
    return summary


def interactive(intel, out_root, redact):
    log(c("PhishScan %s - phishing email analyzer" % __version__, "bold"))
    configured = [s.name for s in intel.services if s.key]
    log("Threat intel: " + (", ".join(configured) if configured else
                            c("no API keys (run: python phishscan.py --setup)", "yellow")))
    while True:
        local = [f for f in sorted(os.listdir(".")) if ext_of(f) in ("eml", "msg")]
        if local:
            log("\nEmails in this folder:")
            for i, f in enumerate(local, 1):
                log("  %d. %s" % (i, f))
            prompt = "\nNumber, file/folder path (drag & drop works), 'a' for all, or 'q' to quit: "
        else:
            prompt = "\nPath to an .eml/.msg/.txt file or a folder (drag & drop works), or 'q' to quit: "
        try:
            ans = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if ans.lower() in ("q", "quit", "exit", ""):
            return
        if ans.lower() == "a" and local:
            files = local
        elif ans.isdigit() and local and 1 <= int(ans) <= len(local):
            files = [local[int(ans) - 1]]
        else:
            if ans.startswith("& "):          # PowerShell drag & drop adds "& '...'"
                ans = ans[2:]
            files = collect_files([ans.strip().strip('"').strip("'")])
        if not files:
            continue
        summary = run(files, intel, out_root, redact)
        if summary:
            try:
                yn = input("\nOpen the HTML report? [Y/n]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return
            if yn in ("", "y", "yes"):
                open_file(summary[-1]["report"])


def build_parser():
    ap = argparse.ArgumentParser(
        prog="phishscan",
        description="PhishScan %s - analyze suspicious emails (.eml/.msg/.txt/mbox) for phishing." % __version__,
        epilog="Examples:\n"
               "  python phishscan.py suspicious.eml\n"
               "  python phishscan.py exported_emails/ --open\n"
               "  python phishscan.py mail.eml --offline\n"
               "  python phishscan.py --setup",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="email files or folders to analyze (none = interactive mode)")
    ap.add_argument("-o", "--output", default="phishscan_results", help="output folder (default: ./phishscan_results)")
    ap.add_argument("--config", help="path to config.json")
    ap.add_argument("--offline", action="store_true", help="no API lookups - local analysis only")
    ap.add_argument("--no-mxtoolbox", action="store_true", help="skip MXToolbox (free plan = 64 lookups/day)")
    ap.add_argument("--vt-limit", type=int, help="max new VirusTotal lookups per email (default 8)")
    ap.add_argument("--no-redact", action="store_true", help="keep recipient addresses in the reports")
    ap.add_argument("--open", action="store_true", help="open the HTML report when done")
    ap.add_argument("--setup", action="store_true", help="enter and save your API keys")
    ap.add_argument("--check-keys", action="store_true", help="test the configured API keys")
    ap.add_argument("--version", action="version", version="PhishScan %s" % __version__)
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    cpath = config_path(args.config)
    if args.setup:
        setup_config(cpath)
        return 0
    cfg = load_config(cpath)
    cache = Cache(cache_path(), float(cfg.get("cache_hours", 24)))
    vt_limit = args.vt_limit if args.vt_limit is not None else int(cfg.get("vt_max_lookups_per_email", 8))
    intel = Intel(cfg, cache, offline=args.offline, use_mx=not args.no_mxtoolbox, vt_limit=vt_limit)

    if args.check_keys:
        log("Config: %s" % (cpath if os.path.isfile(cpath) else "(no file - environment variables only)"))
        return 0 if check_keys(intel) else 1

    if not args.paths:
        try:
            interactive(intel, args.output, not args.no_redact)
        finally:
            cache.save()
        return 0

    files = collect_files(args.paths)
    if not files:
        log(c("No email files found.", "red"))
        return 1
    return 0 if run(files, intel, args.output, not args.no_redact, args.open) else 1


if __name__ == "__main__":
    sys.exit(main())
