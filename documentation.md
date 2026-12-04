# Threat Intelligence Scanner – Technical Documentation

## 1. Project Overview

The Threat Intelligence Scanner is a Python-based cybersecurity project designed to extract potential Indicators of Compromise (IOCs) from publicly accessible webpages and threat intelligence feeds.

It automates the process of fetching content, identifying threat-related indicators, displaying scan results, generating reports, and maintaining scan history.

The project uses Python libraries, regular expressions, IP address validation, and SQLite database integration.

## 2. Project Objectives

- Automate the extraction of potential threat indicators.
- Identify different IOC categories from webpage and feed content.
- Validate extracted IPv4 addresses.
- Normalize common defanged indicators.
- Generate structured JSON and CSV reports.
- Maintain a history of completed scans.
- Provide a simple command-line interface.

## 3. Technologies and Libraries

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Requests | Fetching webpage content |
| BeautifulSoup4 | Parsing HTML content |
| Regular Expressions | Identifying IOC patterns |
| ipaddress | Validating IPv4 addresses |
| tldextract | Extracting domain information |
| SQLite3 | Storing scan history |
| JSON | Structured report generation |
| CSV | Tabular report generation |
| Pytest | Unit testing |

## 4. Project Modules

### 4.1 main.py – Main Execution Module

This is the entry point of the project.

Responsibilities:

- Accepts the target URL through command-line arguments.
- Accepts custom output filenames and report formats.
- Initiates the scanning process.
- Displays scan details and extracted indicators.
- Calculates the total number of extracted indicators.
- Saves scan information to the SQLite database.
- Generates JSON and CSV reports.

### 4.2 scraper.py – Web Scraping Module

This module retrieves content from the supplied URL.

Responsibilities:

- Validates HTTP and HTTPS URLs.
- Restricts requests to standard ports 80 and 443.
- Rejects URLs containing credentials.
- Resolves hostnames and checks the resolved IP addresses.
- Prevents requests to resolved non-global IP addresses.
- Disables HTTP redirects.
- Fetches content using the Requests library.
- Parses HTML using BeautifulSoup.
- Extracts page titles, relevant text, and links.
- Processes non-HTML text responses directly.

The scanner fetches only the supplied URL. It does not automatically crawl linked pages.

### 4.3 extractor.py – IOC Extraction Module

This module identifies potential indicators from the fetched content.

**Supported IOC categories:**

1. IP Addresses
   - Identifies IPv4 address patterns.
   - Validates addresses using Python's `ipaddress` module.
   - Filters private, loopback, link-local, multicast, and reserved addresses.

2. CVE Identifiers
   - Identifies CVE patterns such as `CVE-2024-12345`.

3. File Hashes
   - Identifies MD5 hashes (32 hexadecimal characters).
   - Identifies SHA-1 hashes (40 hexadecimal characters).
   - Identifies SHA-256 hashes (64 hexadecimal characters).

4. URLs
   - Extracts HTTP and HTTPS URLs.
   - Removes common trailing punctuation.

5. Domains
   - Identifies domain-name patterns.
   - Uses `tldextract` to process domain information.

**Additional functionality:**

- Converts common defanged indicators into normal formats.
- Removes duplicate indicators while preserving discovery order.

### 4.4 history.py – Database Module

This module manages the SQLite scan history database.

Database location:

```text
output/scan_history.db
```

The database table is named:

```text
scan_history
```

**Stored information:**

| Column | Description |
|---|---|
| id | Unique scan ID |
| target_url | Scanned URL |
| page_title | Retrieved page title |
| status_code | HTTP response status |
| scan_time | Scan timestamp |
| total_indicators | Total extracted indicators |
| ip_count | Number of IP addresses |
| cve_count | Number of CVE identifiers |
| hash_count | Number of hashes |
| url_count | Number of URLs |
| domain_count | Number of domains |

The `initialize_database()` function creates the database and table when needed.

The `save_scan()` function stores a completed scan summary.

The `get_scan_history()` function retrieves previous scan records, with the newest scans displayed first.

The database stores scan summaries and counts, not complete webpage content or IOC lists.

## 5. Scanner Execution Workflow

```text
        User Provides URL
                |
                v
       URL Validation
                |
                v
       Fetch Web Content
                |
                v
       Parse HTML / Text
                |
                v
       Extract Potential IOCs
                |
                v
       Validate and Remove
           Duplicates
                |
                v
       Display Scan Results
                |
                v
       Generate JSON / CSV
             Reports
                |
                v
       Save Scan Summary
          in SQLite
                |
                v
        Scan Completed
```

## 6. Command-Line Execution

Basic execution:

```bash
python main.py -u https://example.com
```

Custom output filename:

```bash
python main.py -u https://example.com -o threat_report
```

JSON format:

```bash
python main.py -u https://example.com -f json
```

CSV format:

```bash
python main.py -u https://example.com -f csv
```

Both report formats:

```bash
python main.py -u https://example.com -f both
```

## 7. Terminal Output

When the scanner runs successfully, the terminal displays:

- Scanning status
- Target URL
- Retrieved page title
- HTTP status code
- Scan timestamp
- Number of page links
- Extracted IP addresses
- Extracted CVE identifiers
- Extracted hashes
- Extracted URLs
- Extracted domains
- Total indicator count
- Report generation status
- Scan completion status

## 8. Report Generation

### 8.1 JSON Report

The JSON report stores structured scan information.

It contains:

- Source details
- URL and page title
- HTTP status code
- Scan timestamp
- Indicator summary
- Extracted IOC values
- Page links

Example structure:

```json
{
    "source": {
        "url": "https://example.com",
        "title": "Example",
        "status_code": 200,
        "scraped_at": "timestamp"
    },
    "summary": {
        "total_indicators": 2,
        "page_links": 0
    },
    "iocs": {
        "ip_addresses": [],
        "cve_ids": [],
        "hashes": [],
        "urls": [],
        "domains": []
    },
    "links": []
}
```

### 8.2 CSV Report

The CSV report provides extracted information in a tabular format.

It contains:

- Indicator type
- Indicator value
- Page link entries

Both report formats are stored in the `output/` directory.

## 9. SQLite Database Integration

The database is initialized automatically when a scan summary is saved or scan history is requested.

For every successful scan, the project stores:

- Target information
- Scan status
- Timestamp
- Total IOC count
- Individual IOC category counts

This allows users to review previous scans without repeating the scanning process.

## 10. Testing

The project includes automated unit tests in:

```text
tests/test_extractor.py
```

Run the tests using:

```bash
python -m pytest -v
```

**Test cases:**

1. `test_ip_extraction`
2. `test_invalid_ip`
3. `test_cve_extraction`
4. `test_hash_extraction`
5. `test_url_extraction`
6. `test_domain_extraction`
7. `test_duplicate_removal`
8. `test_multiple_indicators`

All 8 existing test cases passed during project testing.

## 11. Security Restrictions

The scanner includes basic URL and network restrictions:

- Only HTTP and HTTPS protocols are accepted.
- Only standard ports 80 and 443 are allowed.
- URLs containing embedded credentials are rejected.
- Resolved private and non-global IP addresses are blocked.
- HTTP redirects are disabled.
- The scanner fetches only the URL supplied by the user.

These restrictions reduce exposure to unsafe targets, but they do not guarantee complete protection against all network-level attacks.

## 12. Project Limitations

- Only publicly accessible HTTP and HTTPS sources are supported.
- The scanner does not automatically crawl linked webpages.
- Binary files and executable files are not processed as threat-feed input.
- IOC extraction is pattern-based.
- Extracted indicators are not independently verified as malicious.
- No external threat intelligence reputation API is integrated.
- A scan with no extracted indicators does not establish that the source is safe.

## 13. Conclusion

The Threat Intelligence Scanner demonstrates how Python can be used to automate basic threat intelligence collection and IOC extraction.

By combining web scraping, indicator extraction, report generation, SQLite database integration, and automated testing, the project provides a modular foundation for understanding and processing threat intelligence data.

It is developed as an educational cybersecurity project and can be extended with additional IOC categories, threat reputation checks, and advanced analysis features in the future.