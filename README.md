## Internship Details

 Intern ID : CIS467
 
 Full Name : Lathikka M 
 
 No. of Weeks : 4 weeks
 
 Project Name : Threat Intelligence web scraper
 
 Project Scope : Develop a Python-based tool to collect publicly accessible webpage and threat-feed content, extract potential Indicators of Compromise (IP addresses, domains, URLs, CVE IDs, and file hashes), generate JSON/CSV reports, and maintain scan history using SQLite.
 
|# Threat Intelligence Scanner

A Python-based cybersecurity tool that collects content from publicly accessible websites and threat intelligence feeds to extract potential Indicators of Compromise (IOCs).

The scanner identifies IP addresses, domains, URLs, CVE identifiers, and file hashes. It generates JSON and CSV reports and stores scan summaries in an SQLite database.

## Features

- Extracts public IPv4 addresses and domains.
- Identifies URLs and CVE identifiers.
- Detects MD5, SHA-1, and SHA-256 hash patterns.
- Normalizes common defanged indicators.
- Removes duplicate indicators.
- Generates JSON and CSV reports.
- Stores scan history using SQLite.
- Includes automated unit tests.

## Technologies Used

- Python
- Requests
- BeautifulSoup4
- Regular Expressions
- ipaddress
- tldextract
- SQLite3
- JSON and CSV
- Pytest

## Project Structure

```text
web-scraper/
│
├── tests/
│   └── test_extractor.py
├── output/
├── screenshots/
├── extractor.py
├── scraper.py
├── main.py
├── history.py
├── documentation.md
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Lathi-20/web-scraper.git
cd web-scraper
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the scanner:

```bash
python main.py -u https://example.com
```

Generate reports with a custom filename:

```bash
python main.py -u https://example.com -o threat_report
```

Choose the report format:

```bash
python main.py -u https://example.com -f json
python main.py -u https://example.com -f csv
python main.py -u https://example.com -f both
```

## Output

The scanner displays the following information in the terminal:

- Target URL and page title
- HTTP status code
- Scan timestamp
- Extracted IOC categories
- Total indicator count
- Report generation status

Generated reports are saved in the `output/` directory.

- **JSON:** Contains source details, IOC summary, extracted indicators, and page links.
- **CSV:** Contains indicator types and values.

## SQLite Database

The scanner automatically creates:

```text
output/scan_history.db
```

It stores scan summaries, including the target URL, status code, timestamp, total IOC count, and individual IOC category counts.

Previous scan records can be retrieved using `get_scan_history()` in `history.py`.

## Testing

Run automated tests:

```bash
python -m pytest -v
```

The project includes 8 unit tests covering IP, CVE, hash, URL, and domain extraction, duplicate removal, and multiple indicator extraction.

## Limitations

- Supports publicly accessible HTTP and HTTPS URLs.
- Processes HTML and text-based threat intelligence feeds, including CSV.
- Fetches only the supplied URL; automatic website crawling is not supported.
- Extracted indicators are pattern-based and are not independently verified as malicious.
- Binary and executable files are not supported as threat-feed input.

## Documentation

For detailed module explanations, execution workflow, database structure, and testing information, refer to [documentation.md](documentation.md).

