import re
import ipaddress
from urllib.parse import urlparse

import tldextract

# يستخدم قائمة النطاقات المدمجة بدون إنترنت
_extract = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "bank", "confirm", "password", "wallet", "paypal", "billing",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy",
}
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip"}


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_features(url):
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""
    ext = _extract(url)
    subdomain = ext.subdomain
    registered = ext.registered_domain
    lowered = url.lower()

    return {
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(parsed.path),
        "has_ip": int(_is_ip(host)),
        "dot_count": url.count("."),
        "hyphen_count": host.count("-"),
        "at_symbol": int("@" in url),
        "digit_count": sum(c.isdigit() for c in url),
        "special_char_count": sum(url.count(c) for c in "?=&%_~#"),
        "subdomain_count": len(subdomain.split(".")) if subdomain else 0,
        "uses_https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port is not None),
        "suspicious_word_count": sum(w in lowered for w in SUSPICIOUS_WORDS),
        "is_shortener": int(registered in SHORTENERS),
        "suspicious_tld": int(ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "double_slash_in_path": int("//" in parsed.path),
    }


if __name__ == "__main__":
    tests = [
        "https://www.google.com",
        "http://192.168.1.1/login/verify-account",
        "http://secure-paypal-login.example.tk/update?user=1&id=22",
    ]
    for t in tests:
        print(t)
        print(extract_features(t))
        print()