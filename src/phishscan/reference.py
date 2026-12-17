"""Reference data: brands, TLDs, keywords, file types, mailer signatures.

Edit this file to teach PhishScan new brands, keywords or abused services.
"""

import re

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEV_WEIGHT = {"Critical": 40, "High": 20, "Medium": 8, "Low": 3, "Info": 0}


# Second-level suffixes, so that "mail.example.com.br" -> "example.com.br"
MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.br", "net.br", "org.br", "gov.br", "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "co.in", "net.in", "org.in", "co.za", "org.za",
    "com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg", "com.sa", "gov.sa", "edu.sa",
    "com.mx", "gob.mx", "com.ar", "com.tr", "gov.tr", "co.nz", "com.cn", "com.hk",
    "com.sg", "co.kr", "com.tw", "co.id", "com.my", "com.pk", "com.ng", "co.il",
    "com.ua", "com.pl", "com.co", "com.pe", "com.ve", "com.vn", "com.ph", "ac.in",
    "edu.eg", "com.kw", "com.qa", "com.om", "com.bh", "com.jo", "com.lb", "co.ae",
}


SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "download", "stream",
    "science", "racing", "cricket", "party", "work", "loan", "country", "kim",
    "men", "date", "faith", "review", "zip", "mov", "icu", "cyou", "buzz", "rest",
    "sbs", "cfd", "lol", "monster", "quest", "bond", "shop", "live", "support",
    "help", "fit", "surf", "mom", "bar", "uno", "ru.com", "su",
}


URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "v.gd", "buff.ly",
    "rb.gy", "tiny.cc", "cutt.ly", "shorturl.at", "s.id", "t.ly", "rebrand.ly",
    "bl.ink", "lnkd.in", "trib.al", "shorte.st", "adf.ly", "qrco.de", "urlz.fr",
    "short.link", "snip.ly", "tr.im", "su.pr", "x.co", "u.to", "clck.ru", "bit.do",
}


# Free hosting / file sharing / form builders that phishing kits abuse a lot.
ABUSED_HOSTING = {
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "r2.dev", "glitch.me",
    "netlify.app", "vercel.app", "github.io", "gitlab.io", "blogspot.com",
    "weebly.com", "wixsite.com", "000webhostapp.com", "azurewebsites.net",
    "web.core.windows.net", "blob.core.windows.net", "appspot.com", "herokuapp.com",
    "repl.co", "replit.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    "ipfs.io", "dweb.link", "fleek.co", "surge.sh", "webflow.io", "framer.app",
    "godaddysites.com", "mystrikingly.com", "square.site", "jimdosite.com",
    "sites.google.com", "forms.gle", "typeform.com", "jotform.com", "formstack.com",
    "wufoo.com", "zohopublic.com", "notion.site", "canva.site", "linktr.ee",
    "storage.googleapis.com", "s3.amazonaws.com", "dropboxusercontent.com",
    "sharefile.com", "wetransfer.com", "mediafire.com", "1drv.ms", "box.com",
    "docs.google.com", "drive.google.com", "onedrive.live.com", "run.app", "cloudfunctions.net",
    "firebasestorage.googleapis.com", "backblazeb2.com", "digitaloceanspaces.com", "on.fleek.co",
}


FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com", "proton.me",
    "protonmail.com", "gmx.com", "gmx.de", "gmx.net", "mail.ru", "yandex.ru",
    "yandex.com", "zoho.com", "mail.com", "tutanota.com", "web.de", "inbox.com",
    "hotmail.co.uk", "yahoo.co.uk", "outlook.fr", "hotmail.fr", "yahoo.fr",
}


_MS = ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com",
       "outlook.com", "sharepoint.com", "onmicrosoft.com", "azure.com", "msn.com",
       "windows.net", "microsoft365.com", "bing.com", "skype.com", "msauth.net",
       "msftauth.net", "azureedge.net", "aka.ms", "hotmail.com", "onedrive.com",
       "office.net", "msecnd.net", "outlook.office.com", "microsoftstore.com", "xbox.com"]


_GOOGLE = ["google.com", "gmail.com", "googleusercontent.com", "gstatic.com", "googleapis.com",
           "youtube.com", "goo.gl", "googlemail.com", "g.co", "forms.gle", "withgoogle.com",
           "googletagmanager.com", "google-analytics.com", "doubleclick.net", "google.co.uk",
           "google.com.br", "google.de", "google.fr", "google.com.eg", "googleadservices.com",
           "googlesyndication.com", "ggpht.com", "ytimg.com", "youtu.be"]


_APPLE = ["apple.com", "icloud.com", "me.com", "mzstatic.com", "apple.news", "itunes.com"]


_AMAZON = ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.com.br", "amazon.fr", "amazon.in",
           "amazon.es", "amazon.it", "amazon.ca", "amazon.co.jp", "amazon.sa", "amazon.eg",
           "amazon.ae", "amazonaws.com", "amazonses.com", "media-amazon.com", "a2z.com",
           "ssl-images-amazon.com", "primevideo.com", "amazon.jobs", "aboutamazon.com", "aws.com"]


_META = ["facebook.com", "fb.com", "facebookmail.com", "fbcdn.net", "meta.com", "fb.me",
         "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net", "wa.me", "messenger.com"]


# brand keyword -> official registered domains
BRANDS = {
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-communication.com"],
    "microsoft": _MS, "office365": _MS, "outlook": _MS, "onedrive": _MS, "sharepoint": _MS,
    "hotmail": _MS, "azure": _MS,
    "google": _GOOGLE, "gmail": _GOOGLE, "youtube": _GOOGLE,
    "apple": _APPLE, "icloud": _APPLE, "itunes": _APPLE,
    "amazon": _AMAZON,
    "facebook": _META, "instagram": _META, "whatsapp": _META,
    "netflix": ["netflix.com", "nflxext.com", "nflximg.net", "nflxso.net", "netflix.net"],
    "linkedin": ["linkedin.com", "licdn.com", "lnkd.in"],
    "dhl": ["dhl.com", "dhl.de", "dhl.co.uk", "dhl.fr", "dpdhl.com", "dhl-news.com", "dhlparcel.nl"],
    "fedex": ["fedex.com"], "ups": ["ups.com"], "usps": ["usps.com", "usps.gov"],
    "aramex": ["aramex.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com", "adobesign.com", "adobelogin.com", "typekit.net", "adobe.io", "echosign.com"],
    "dropbox": ["dropbox.com", "dropboxusercontent.com", "db.tt", "dropboxmail.com"],
    "wetransfer": ["wetransfer.com", "we.tl"],
    "zoom": ["zoom.us", "zoom.com"],
    "ledger": ["ledger.com"], "metamask": ["metamask.io"], "coinbase": ["coinbase.com"],
    "binance": ["binance.com"], "trezor": ["trezor.io"], "okx": ["okx.com"],
    "wellsfargo": ["wellsfargo.com", "wf.com"], "chase": ["chase.com", "jpmorgan.com", "jpmorganchase.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"], "citibank": ["citibank.com", "citi.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk", "hsbc.com.eg"],
    "santander": ["santander.com", "santander.com.br", "santander.co.uk", "santander.es"],
    "bradesco": ["bradesco.com.br", "bradescoseguros.com.br", "bradescard.com.br", "bradesco"],
    "itau": ["itau.com.br"], "livelo": ["livelo.com.br"], "nubank": ["nubank.com.br"],
    "cloudflare": ["cloudflare.com", "cloudflare.net", "cloudflareinsights.com", "pages.dev", "workers.dev"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "spotify": ["spotify.com", "scdn.co"],
    "binance": ["binance.com"], "airbnb": ["airbnb.com"], "booking": ["booking.com"],
    "visa": ["visa.com", "visa.com.br", "visa.co.uk"], "mastercard": ["mastercard.com", "mastercard.com.br"],
    "americanexpress": ["americanexpress.com", "aexp.com"], "amex": ["americanexpress.com", "aexp.com"],
    "stcpay": ["stcpay.com.sa"], "fawry": ["fawry.com"], "vodafone": ["vodafone.com", "vodafone.com.eg", "vodafone.co.uk"],
}


WELL_KNOWN = set(FREE_MAIL) | {d for v in BRANDS.values() for d in v} | {
    "w3.org", "schema.org", "cloudflare.com", "akamaihd.net", "jquery.com", "bootstrapcdn.com",
    "jsdelivr.net", "github.com", "githubusercontent.com", "wikipedia.org", "mozilla.org",
    "twitter.com", "x.com", "mailchimp.com", "list-manage.com", "sendgrid.net",
    "mandrillapp.com", "hubspot.com", "salesforce.com", "pinterest.com", "tiktok.com",
    "wikimedia.org", "python.org", "apache.org", "gnu.org", "fonts.net",
}


ROLE_NAMES = re.compile(
    r"\b(it|admin|administrator|helpdesk|help desk|service ?desk|support|security|"
    r"payroll|hr|human resources|it department|system|postmaster|mail ?delivery|"
    r"mailer-daemon|no-?reply|webmaster|account team|billing|finance|ceo)\b", re.I)


KEYWORDS = {
    "urgency": [
        "urgent", "urgently", "immediately", "immediate action", "act now", "right away",
        "expires today", "expire", "expires", "expiring", "expiry", "within 24 hours",
        "within 48 hours", "final notice", "last chance", "final warning", "deadline",
        "asap", "suspended", "will be closed", "will be deleted", "limited time",
        "urgente", "imediatamente", "hoje", "expira", "expirando", "último aviso",
        "dringend", "sofort", "letzte", "urgence", "immédiatement", "dernier",
        "عاجل", "فورا", "فوراً", "آخر فرصة", "خلال 24 ساعة",
    ],
    "credentials": [
        "password", "passcode", "verify your", "confirm your", "validate your", "login",
        "log in", "sign in", "sign-in", "account suspended", "account locked",
        "account has been", "unusual activity", "unusual sign-in", "suspicious activity",
        "reset your", "update your", "re-authenticate", "mailbox", "storage full",
        "quota", "access expiry", "oauth", "mfa", "2fa", "one-time code", "security code",
        "senha", "verifique", "confirme", "atualize", "conta", "bloqueada", "acesso",
        "passwort", "konto", "bestätigen", "gesperrt", "mot de passe", "vérifier",
        "compte", "contraseña", "verificar", "cuenta",
        "كلمة المرور", "كلمة السر", "تحقق", "حسابك", "تأكيد", "تسجيل الدخول",
    ],
    "money": [
        "invoice", "payment", "wire transfer", "bank transfer", "refund", "gift card",
        "bitcoin", "crypto", "wallet", "prize", "winner", "you won", "lottery", "bonus",
        "free spins", "reward", "points", "cashback", "inheritance", "tax refund",
        "fatura", "pagamento", "prêmio", "pontos", "boleto", "pix", "rechnung", "zahlung",
        "gewinn", "facture", "paiement", "remboursement", "factura", "pago",
        "فاتورة", "جائزة", "تحويل", "استرداد", "دفع",
    ],
}


CRYPTO_SEED = re.compile(r"\b(recovery|seed|secret|mnemonic)\s+(phrase|words?)\b", re.I)


DANGEROUS_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
                 "wsf", "wsh", "hta", "msi", "jar", "lnk", "iso", "img", "vhd", "vhdx", "cpl",
                 "reg", "dll", "chm", "one", "xll", "appx", "msix", "msc", "url", "library-ms",
                 "search-ms", "scf", "application", "gadget", "inf", "sct", "apk"}


HTML_EXT = {"htm", "html", "shtml", "xhtml", "svg", "mht", "mhtml", "xht"}


MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xlsb", "potm", "sldm"}


OLD_OFFICE_EXT = {"doc", "xls", "ppt", "rtf", "dot", "xlt"}


ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tgz", "tar", "ace", "cab", "arj", "xz", "bz2", "z", "lzh", "uue"}


BOUNDARY_SIGNATURES = [
    (re.compile(r"^-*sinikael-\?=_"), "Nodemailer (Node.js bulk mailer)"),
    (re.compile(r"^-*--_NmP-"), "Nodemailer (Node.js bulk mailer)"),
    (re.compile(r"^b1[_=]"), "PHPMailer"),
    (re.compile(r"^_=_swift"), "SwiftMailer (PHP)"),
    (re.compile(r"^=+\d+"), "Python email library / script"),
    (re.compile(r"^-*=_Part_\d+_"), "JavaMail"),
    (re.compile(r"^0{8,}[0-9a-f]+$"), "Gmail"),
    (re.compile(r"^_\d{3}_[A-Za-z0-9]+_?$"), "Microsoft Exchange / Outlook"),
    (re.compile(r"^Apple-Mail"), "Apple Mail"),
    (re.compile(r"^-+=_NextPart_"), "Microsoft Outlook (classic)"),
]


SCRIPT_MAILERS = {"Nodemailer (Node.js bulk mailer)", "PHPMailer", "SwiftMailer (PHP)",
                  "Python email library / script", "JavaMail"}
