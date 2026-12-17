"""Collects indicators found during analysis."""


class Findings:
    def __init__(self):
        self.items = []
        self._seen = set()

    def add(self, severity, category, title, value="", detail=""):
        key = (title, str(value))
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append({"severity": severity, "category": category, "title": title,
                           "value": str(value), "detail": detail})
