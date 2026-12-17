"""Delivery path checks: origin HELO, reverse DNS, forged X-Mailer, sender clock."""

import datetime as dt
import re

from ..reference import SCRIPT_MAILERS
from ..utils import is_ip, parse_date
from .domains import brand_hits, lookalike_hits


def analyze_route(F, H):
    o = H["origin"]
    if o:
        helo = (o.get("helo") or "").lower()
        if helo and not is_ip(helo.strip("[]")) and "." in helo:
            for b in lookalike_hits(helo):
                F.add("High", "Delivery path", "Sending server introduced itself with a lookalike name (%s)" % b,
                      helo, "HELO of origin server %s" % o["ip"])
            for b in brand_hits(helo):
                F.add("Medium", "Delivery path", "Sending server HELO uses brand name '%s'" % b, helo)
    for name, rep in H["forefront"].items():
        if rep.get("PTR", "").lower() in ("infodomainnonexistent", "infonodomainnonexistent"):
            F.add("Low", "Delivery path", "Origin server has no reverse DNS (PTR)", rep.get("CIP", ""), name)
        scl = rep.get("SCL")
        if scl and scl.lstrip("-").isdigit() and int(scl) >= 5:
            F.add("Info", "Delivery path", "Microsoft marked it as spam (SCL=%s)" % scl, name)
    fp, xm = H["mailer_fingerprint"], H["x_mailer"]
    if fp in SCRIPT_MAILERS:
        if xm and re.search(r"outlook|microsoft|thunderbird|apple mail|iphone", xm, re.I):
            F.add("High", "Delivery path", "Forged X-Mailer: claims '%s' but MIME structure is %s" % (xm, fp),
                  H["boundary"])
        else:
            F.add("Low", "Delivery path", "Sent by a script/bulk mailer (%s)" % fp, H["boundary"])
    if H["nodemailer_time"]:
        d = parse_date(H["date"])
        nt = dt.datetime.fromisoformat(H["nodemailer_time"])
        if d:
            skew = (nt - d).total_seconds() / 60.0
            if abs(skew) > 10:
                F.add("Info", "Delivery path", "Sender's clock differs from Date header by %d minutes" % round(skew),
                      H["nodemailer_time"], "Nodemailer embeds the build time in the MIME boundary")
