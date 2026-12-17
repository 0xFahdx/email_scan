"""Threat intelligence: VirusTotal, AbuseIPDB and MXToolbox behind one object."""

from .abuseipdb import AbuseIPDB
from .http import Cache
from .mxtoolbox import MXToolbox
from .virustotal import VirusTotal


class Intel:
    """Holds the three services plus run-wide settings (offline mode, VT budget)."""

    def __init__(self, cfg, cache, offline=False, use_mx=True, vt_limit=8):
        self.cache = cache
        self.offline = offline
        self.vt_limit = vt_limit
        self.virustotal = VirusTotal(cfg.get("virustotal_api_key"), cache, offline,
                                     cfg.get("vt_requests_per_minute", 4))
        self.abuseipdb = AbuseIPDB(cfg.get("abuseipdb_api_key"), cache, offline)
        self.mxtoolbox = MXToolbox(cfg.get("mxtoolbox_api_key") if use_mx else "", cache, offline)

    @property
    def services(self):
        return [self.virustotal, self.abuseipdb, self.mxtoolbox]

    @property
    def any_configured(self):
        return any(s.key for s in self.services)


__all__ = ["Intel", "Cache", "VirusTotal", "AbuseIPDB", "MXToolbox"]
