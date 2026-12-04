import re
import ipaddress
import tldextract


def normalize_text(text):
    """Convert defanged indicators into their normal format."""

    text = text.replace("[.]", ".")

    text = text.replace("hxxps[:]//", "https://")
    text = text.replace("hxxp[:]//", "http://")
    text = text.replace("https[:]//", "https://")
    text = text.replace("http[:]//", "http://")

    text = text.replace("hxxps://", "https://")
    text = text.replace("hxxp://", "http://")

    return text


def unique(items):
    """Remove duplicates while preserving discovery order."""
    return list(dict.fromkeys(items))


def extract_indicators(text):

    text = normalize_text(text)

    # Extract and validate IPv4 addresses
    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    candidates = re.findall(ip_pattern, text)

    ips = []

    for ip in candidates:
        try:
            address = ipaddress.IPv4Address(ip)

            if not (
                address.is_private
                or address.is_loopback
                or address.is_link_local
                or address.is_multicast
                or address.is_reserved
            ):
                ips.append(ip)

        except ValueError:
            continue

    # Extract CVE identifiers
    cve_pattern = r"\bCVE-\d{4}-\d{4,}\b"

    cves = re.findall(
        cve_pattern,
        text,
        re.IGNORECASE
    )

    # Extract MD5, SHA1 and SHA256 hashes
    hash_pattern = (
        r"\b(?:[a-fA-F0-9]{32}|"
        r"[a-fA-F0-9]{40}|"
        r"[a-fA-F0-9]{64})\b"
    )

    hashes = re.findall(hash_pattern, text)

    # Extract and clean URLs
    url_pattern = r"\bhttps?://[^\s<>\"']+"

    urls = re.findall(
        url_pattern,
        text,
        re.IGNORECASE
    )

    urls = [
        url.rstrip(".,;:!?)]}")
        for url in urls
    ]

    # Extract domains independently from URLs
    domain_pattern = (
        r"\b(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}\b"
    )

    candidates = re.findall(domain_pattern, text)

    domains = []

    for candidate in candidates:
        result = tldextract.extract(candidate)

        if result.domain and result.suffix:
            domains.append(candidate.lower())

    return {
        "ip_addresses": unique(ips),
        "cve_ids": unique(cves),
        "hashes": unique(hashes),
        "urls": unique(urls),
        "domains": unique(domains)
    }