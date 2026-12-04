
import requests
import socket
import ipaddress
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup


def validate_url(url):

    parsed = urlparse(url)

    # Check URL format
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed.hostname:
        raise ValueError("Invalid website URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    # Restrict ports
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port number.")

    allowed_ports = {
        "http": 80,
        "https": 443
    }

    if port is not None and port != allowed_ports[parsed.scheme]:
        raise ValueError("This port is not allowed.")

    hostname = parsed.hostname

    # Resolve hostname and block private or reserved IPs
    try:
        addresses = socket.getaddrinfo(
            hostname,
            port or allowed_ports[parsed.scheme],
            type=socket.SOCK_STREAM
        )

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                raise ValueError(
                    "Private or restricted IP addresses are not allowed."
                )

    except socket.gaierror:
        raise ValueError("Unable to resolve website hostname.")

    return url


def scrape_website(url):

    try:
        validate_url(url)

        headers = {
            "User-Agent": "Mozilla/5.0 ThreatIntelScraper/1.0"
        }

        response = requests.get(
            url,
            headers=headers,
            timeout=15,
            allow_redirects=False
        )

        if response.status_code in (301, 302, 303, 307, 308):
            raise RuntimeError(
                "Website redirected. Redirects are disabled for security."
            )

        response.raise_for_status()

        content_type = response.headers.get("Content-Type", "").lower()

        # Handle HTML webpages
        if "html" in content_type or not content_type:

            soup = BeautifulSoup(response.text, "html.parser")

            # Extract page title
            title = (
                soup.title.get_text(strip=True)
                if soup.title else "No title found"
            )

            # Remove unnecessary webpage elements
            for element in soup([
                "script",
                "style",
                "nav",
                "footer",
                "header",
                "aside",
                "noscript"
            ]):
                element.decompose()

            # Collect webpage links
            links = []

            for tag in soup.find_all("a", href=True):

                href = tag["href"].strip()

                absolute_url = urljoin(url, href)
                parsed_link = urlparse(absolute_url)

                if parsed_link.scheme in ("http", "https"):
                    links.append(absolute_url)

            # Remove duplicate links
            links = list(dict.fromkeys(links))

            # Prioritize meaningful webpage content
            main_content = (
                soup.find("article")
                or soup.find("main")
                or soup.find("body")
                or soup
            )

            content = main_content.get_text(
                separator=" ",
                strip=True
            )

        else:
            # Preserve raw content for text, CSV and other feeds
            title = "Text/CSV Threat Intelligence Feed"
            content = response.text
            links = []

        return {
            "url": url,
            "status_code": response.status_code,
            "title": title,
            "content": content,
            "links": links
        }

    except (ValueError, requests.exceptions.RequestException) as error:
        raise RuntimeError(f"Scraping failed: {error}") from error
