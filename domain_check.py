import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import tldextract
import whois

_extract = tldextract.TLDExtract(suffix_list_urls=())


def is_safe_host(host):
    """يرجع False لو العنوان داخلي (localhost أو شبكة خاصة)."""
    if not host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return True  # الاسم ما ينحل، فما فيه شي داخلي نتصل به
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return False
    return True


def get_domain_age_days(domain):
    """عمر النطاق بالأيام، أو None لو ما قدرنا نعرفه."""
    try:
        info = whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):  # أحياناً يرجع أكثر من تاريخ
            created = created[0]
        if created is None:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created).days
    except Exception:
        return None


def check_ssl(host, port=443, timeout=5):
    """يفحص شهادة الموقع ويرجع قاموس بالنتيجة."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        days_left = int((expires - datetime.now(timezone.utc).timestamp()) // 86400)
        return {"valid": True, "days_left": days_left, "error": None}
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "days_left": None, "error": e.verify_message}
    except Exception as e:
        return {"valid": None, "days_left": None, "error": str(e)}


def check_domain(url):
    if "://" not in url:
        url = "http://" + url
    host = urlparse(url).hostname or ""
    if not is_safe_host(host):
        return {"blocked": True}
    ext = _extract(host)
    domain = ext.top_domain_under_public_suffix if hasattr(
        ext, "top_domain_under_public_suffix"
    ) else ext.registered_domain
    return {
        "age_days": get_domain_age_days(domain) if domain else None,
        "ssl": check_ssl(host),
    }


if __name__ == "__main__":
    for u in ["https://www.google.com", "https://expired.badssl.com"]:
        print(u)
        print(check_domain(u))
        print()