"""Coloured console summary."""

import os

from ..console import SEV_COLOR, VERDICT_COLOR, c, log
from ..utils import defang


def print_result(res, folder):
    log("")
    for it in res["indicators"]:
        if it["severity"] == "Info":
            continue
        log("  %s %s" % (c("[%-8s]" % it["severity"], SEV_COLOR[it["severity"]]), it["title"]))
        if it["value"]:
            log(c("             %s" % defang(it["value"])[:150], "grey"))
    log("")
    log("  " + c(" VERDICT: %s  (risk %d/100) " % (res["verdict"], res["score"]), VERDICT_COLOR[res["verdict"]]) +
        "  " + res["verdict_text"])
    for a in res.get("attack_types", []):
        log("  " + c("TYPE: " + a["type"], "bold") + c("  <- " + "; ".join(a["reasons"][:3]), "grey"))
    if folder:
        log("  Report    : " + c(os.path.join(folder, "report.html"), "bold"))
