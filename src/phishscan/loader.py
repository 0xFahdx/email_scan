"""Read emails from .eml, .msg (optional extract-msg), .txt header dumps and mbox files."""

import email
import email.message
import mailbox
import os
import re

from .console import c, log
from .utils import dh, ext_of

EMAIL_EXTS = {"eml", "msg", "txt", "mbox", "emlx"}


def looks_like_email(le):
    """False for files that have none of the basic email headers."""
    if le.msg is None:
        return False
    return any(le.msg.get(h) for h in ("From", "Received", "Subject", "Date", "Message-ID", "Return-Path"))


class LoadedEmail:
    def __init__(self, source, label, msg=None, raw_headers="", text="", html_body="", attachments=None):
        self.source = source
        self.label = label
        self.msg = msg
        self.raw_headers = raw_headers
        self.text = text
        self.html = html_body
        self.attachments = attachments or []  # dicts: name, ctype, data, inline


def _decode_part(part):
    payload = part.get_payload(decode=True)
    if payload is None:
        p = part.get_payload()
        return p if isinstance(p, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _from_message(msg, source, label):
    text_parts, html_parts, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = (part.get_content_type() or "").lower()
        disp = (part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()
        filename = dh(filename) if filename else ""
        is_att = "attachment" in disp or bool(filename)
        if ctype == "text/plain" and not is_att:
            text_parts.append(_decode_part(part))
        elif ctype == "text/html" and not is_att:
            html_parts.append(_decode_part(part))
        elif ctype == "message/rfc822":
            continue
        else:
            data = part.get_payload(decode=True) or b""
            if not data and not filename:
                continue
            atts.append({"name": filename or "(unnamed %s)" % ctype, "ctype": ctype, "data": data,
                         "inline": ("inline" in disp or bool(part.get("Content-ID"))) and "attachment" not in disp})
    # headers as raw text (as they appear in the file)
    try:
        raw = "".join("%s: %s\n" % (k, v) for k, v in msg.items())
    except Exception:
        raw = ""
    return LoadedEmail(source, label, msg, raw, "\n".join(text_parts), "\n".join(html_parts), atts)


def _strip_preamble(data):
    """Drop junk lines before the first header (e.g. '=== Email 1 Header ===')."""
    lines = data.split(b"\n")
    for i, line in enumerate(lines[:50]):
        if re.match(rb"^[A-Za-z0-9][A-Za-z0-9\-]*:\s", line) or line.startswith(b"From "):
            return b"\n".join(lines[i:])
    return data


def load_file(path):
    """Return a list of LoadedEmail (mbox files can hold many)."""
    ext = ext_of(path)
    name = os.path.basename(path)
    if ext == "msg":
        try:
            import extract_msg  # optional
        except ImportError:
            raise RuntimeError("Outlook .msg needs one extra package: pip install extract-msg  "
                               "(or save the email as .eml instead)")
        m = extract_msg.Message(path)
        try:
            hdr_text = m.headerText or ""
            msg = email.message_from_string(hdr_text) if hdr_text else email.message.Message()
            html_body = m.htmlBody or b""
            if isinstance(html_body, bytes):
                html_body = html_body.decode("utf-8", errors="replace")
            atts = []
            for a in m.attachments:
                data = getattr(a, "data", None)
                if not isinstance(data, (bytes, bytearray)):
                    continue
                atts.append({"name": a.longFilename or a.shortFilename or "(unnamed)",
                             "ctype": getattr(a, "mimetype", "") or "", "data": bytes(data), "inline": False})
            return [LoadedEmail(path, name, msg, hdr_text, m.body or "", html_body, atts)]
        finally:
            try:
                m.close()
            except Exception:
                pass

    with open(path, "rb") as f:
        data = f.read()
    if data.startswith(b"From ") and data.count(b"\nFrom ") >= 1:
        box = mailbox.mbox(path, create=False)
        out = []
        for i, msg in enumerate(box, 1):
            out.append(_from_message(msg, path, "%s #%d" % (name, i)))
        if out:
            return out
    data = _strip_preamble(data)
    msg = email.message_from_bytes(data)
    if ext == "txt" and msg.get("From") is None:
        # pasted header dumps often contain blank lines between header blocks
        lines = data.replace(b"\r\n", b"\n").split(b"\n")
        header_like = sum(1 for l in lines if re.match(rb"^[A-Za-z0-9][A-Za-z0-9\-]*:\s|^\s+\S", l))
        if header_like >= 0.8 * max(1, sum(1 for l in lines if l.strip())):
            msg = email.message_from_bytes(b"\n".join(l for l in lines if l.strip()))
    return [_from_message(msg, path, name)]


def collect_files(paths):
    files = []
    for p in paths:
        p = p.strip().strip('"').strip("'")
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if ext_of(n) in EMAIL_EXTS:
                        files.append(os.path.join(root, n))
        elif os.path.isfile(p):
            files.append(p)
        else:
            log(c("Not found: %s" % p, "red"))
    return files
