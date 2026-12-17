"""SPF / DKIM / DMARC / compauth results."""

import collections
import re

from ..utils import reg_domain


def _auth_status(H):
    """Return dict mech -> list of (where, result)."""
    out = collections.defaultdict(list)
    for a in H["auth"]:
        where = a["header"] + (" i=%d" % a["instance"] if a["instance"] else "")
        for mech in ("spf", "dkim", "dmarc", "compauth"):
            for r in a["parsed"].get(mech, []):
                out[mech].append((where, r))
    for v in H["received_spf"]:
        m = re.match(r"\s*(\w+)", v)
        if m:
            out["spf"].append(("Received-SPF", m.group(1).lower()))
    return out


def analyze_auth(F, H):
    st = _auth_status(H)
    if not st:
        F.add("Low", "Authentication", "No SPF/DKIM/DMARC results found in headers",
              "", "The receiving server did not record authentication results (or headers were stripped)")
        return st
    def results(mech):
        return [r for _, r in st.get(mech, [])]
    def where(mech, bad):
        return "; ".join("%s=%s (%s)" % (mech, r, w) for w, r in st.get(mech, []) if r in bad)
    if any(r in ("fail", "softfail", "permerror") for r in results("spf")):
        F.add("High", "Authentication", "SPF failed - sending server not allowed for this domain",
              where("spf", ("fail", "softfail", "permerror")))
    if any(r in ("fail", "permerror") for r in results("dkim")) and "pass" not in results("dkim"):
        F.add("Medium", "Authentication", "DKIM signature failed",
              where("dkim", ("fail", "permerror")), "Can also be caused by gateways that rewrite the body")
    if any(r == "fail" for r in results("dmarc")):
        F.add("High", "Authentication", "DMARC failed", where("dmarc", ("fail",)))
    elif results("dmarc") and all(r in ("none", "bestguesspass") for r in results("dmarc")) and "pass" not in results("dmarc"):
        F.add("Medium", "Authentication", "DMARC not enforced (dmarc=none) - the From domain can be spoofed",
              where("dmarc", ("none", "bestguesspass")))
    if any(r == "fail" for r in results("compauth")):
        F.add("High", "Authentication", "Microsoft composite authentication failed (compauth=fail)",
              where("compauth", ("fail",)))
    # DKIM signed by an unrelated domain
    fd = reg_domain(H["from_domain"])
    for sig in H["dkim_signatures"]:
        if sig["d"] and fd and reg_domain(sig["d"]) != fd and "pass" not in results("dmarc"):
            F.add("Low", "Authentication", "DKIM signed by a different domain than From", sig["d"])
    return st
