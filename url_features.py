import ipaddress
from urllib.parse import urlparse


def extract_url_features(url):
    url = str(url).strip()

    parsed = urlparse(
        url if "://" in url else "//" + url
    )

    hostname = parsed.hostname or ""
    path = parsed.path or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_words = [
        "login", "verify", "update", "secure",
        "account", "password", "signin", "confirm",
        "banking", "wallet", "authenticate"
    ]

    lower_url = url.lower()

    hostname_length = len(hostname)
    subdomain_count = max(
        0, len(hostname.split(".")) - 2
    )

    try:
        has_port = int(parsed.port is not None)
    except ValueError:
        has_port = 0

    return {
        "url_length": len(url),
        "hostname_length": hostname_length,
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "ampersand_count": url.count("&"),
        "slash_count": url.count("/"),
        "digit_count": sum(c.isdigit() for c in url),
        "https": int(parsed.scheme.lower() == "https"),
        "has_ip_address": has_ip,
        "subdomain_count": subdomain_count,
        "suspicious_word_count": sum(
            word in lower_url
            for word in suspicious_words
        ),
        "has_port": has_port,
        "double_slash_in_path": int("//" in path),
        "percent_count": url.count("%"),
        "underscore_count": url.count("_"),
        "hostname_digit_count": sum(
            c.isdigit() for c in hostname
        )
    }