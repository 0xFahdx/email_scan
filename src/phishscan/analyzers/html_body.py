"""HTML body parsing: links, forms, visible text."""

import html.parser
import re


class BodyHTMLParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []         # (href, anchor_text)
        self.resources = []     # src / action / background
        self.forms = []         # {"action":..., "password": bool}
        self.text = []
        self.images = 0
        self.scripts = 0
        self.iframes = 0
        self.meta_refresh = []
        self._skip = 0
        self._a_stack = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "noscript", "title"):
            self._skip += 1
            if tag == "script":
                self.scripts += 1
                if a.get("src"):
                    self.resources.append(a["src"])
        if tag == "a":
            self._a_stack.append([a.get("href", ""), []])
        if tag == "img":
            self.images += 1
        if tag == "iframe":
            self.iframes += 1
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "password": False})
        if tag == "input" and a.get("type", "").lower() == "password":
            if self.forms:
                self.forms[-1]["password"] = True
            else:
                self.forms.append({"action": "", "password": True})
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            if m:
                self.meta_refresh.append(m.group(1).strip())
        for key in ("src", "action", "background", "data-src", "formaction"):
            if a.get(key) and tag != "script":
                self.resources.append(a[key])

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._a_stack:
            href, txt = self._a_stack.pop()
            self.links.append((href, re.sub(r"\s+", " ", "".join(txt)).strip()))
        if tag in ("p", "br", "div", "tr", "li", "h1", "h2", "h3", "td"):
            self.text.append(" ")

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        for item in self._a_stack:
            item[1].append(data)


def clean_url(u):
    u = (u or "").strip().strip("'\"")
    u = u.rstrip(".,;:!?)]}>'\"")
    if u.startswith("//"):
        u = "http:" + u
    if u.lower().startswith("www."):
        u = "http://" + u
    return u


def is_web_url(u):
    return bool(re.match(r"(?i)^https?://[^/\s]+", u or ""))
