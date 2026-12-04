
from extractor import extract_indicators


def test_ip_extraction():
    result = extract_indicators("IP: 8.8.8.8")
    assert "8.8.8.8" in result["ip_addresses"]


def test_invalid_ip():
    result = extract_indicators("IP: 999.999.999.999")
    assert result["ip_addresses"] == []


def test_cve_extraction():
    result = extract_indicators("CVE-2024-12345")
    assert "CVE-2024-12345" in result["cve_ids"]


def test_hash_extraction():
    text = "d41d8cd98f00b204e9800998ecf8427e"
    result = extract_indicators(text)
    assert text in result["hashes"]


def test_url_extraction():
    result = extract_indicators("Visit https://example.com")
    assert "https://example.com" in result["urls"]


def test_domain_extraction():
    result = extract_indicators("Visit https://example.com")
    assert "example.com" in result["domains"]


def test_duplicate_removal():
    result = extract_indicators("8.8.8.8 8.8.8.8")
    assert result["ip_addresses"] == ["8.8.8.8"]


def test_multiple_indicators():
    text = "8.8.8.8 CVE-2024-12345 https://example.com"
    result = extract_indicators(text)

    assert "8.8.8.8" in result["ip_addresses"]
    assert "CVE-2024-12345" in result["cve_ids"]
    assert "https://example.com" in result["urls"]
