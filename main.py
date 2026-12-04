
import argparse
import json
import csv
import os
from datetime import datetime, timezone
from history import save_scan
from scraper import scrape_website
from extractor import extract_indicators


def display_results(data, indicators, timestamp):

    print("\n" + "=" * 60)
    print("             THREAT INTELLIGENCE SCANNER")
    print("=" * 60)

    print(f"\n[+] Target Website : {data['url']}")
    print(f"[+] Page Title     : {data['title']}")
    print(f"[+] Status Code    : {data['status_code']}")
    print(f"[+] Scan Time (UTC): {timestamp}")
    print(f"[+] Page Links     : {len(data.get('links', []))}")

    print("\n" + "-" * 60)
    print("                  IOC SUMMARY")
    print("-" * 60)

    labels = {
        "ip_addresses": "IP ADDRESSES",
        "cve_ids": "CVE IDENTIFIERS",
        "hashes": "HASHES",
        "urls": "URLS",
        "domains": "DOMAINS"
    }

    total = 0

    for key, label in labels.items():

        values = indicators.get(key, [])
        count = len(values)
        total += count

        print(f"[+] {label:<20}: {count}")

    print("\n" + "-" * 60)
    print("                EXTRACTED INDICATORS")
    print("-" * 60)

    for key, label in labels.items():

        values = indicators.get(key, [])

        print(f"\n[+] {label}:")

        if values:
            for value in values:
                print(f"    - {value}")
        else:
            print("    No indicators found.")

    print("\n" + "-" * 60)
    print(f"[+] Total Indicators : {total}")
    print(f"[+] Page Links Found : {len(data.get('links', []))}")
    print("[+] Scan Status      : COMPLETED")
    print("=" * 60)


def save_reports(data, indicators, timestamp, output_name, output_format):

    os.makedirs("output", exist_ok=True)

    report = {
        "source": {
            "url": data["url"],
            "title": data["title"],
            "status_code": data["status_code"],
            "scraped_at": timestamp
        },
        "summary": {
            "total_indicators": sum(
                len(values) for values in indicators.values()
            ),
            "page_links": len(data.get("links", []))
        },
        "iocs": indicators,
        "links": data.get("links", [])
    }

    # Save JSON report
    if output_format in ("json", "both"):

        json_path = os.path.join(
            "output", f"{output_name}.json"
        )

        with open(json_path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"\n[+] JSON report saved: {json_path}")

    # Save CSV report
    if output_format in ("csv", "both"):

        csv_path = os.path.join(
            "output", f"{output_name}.csv"
        )

        with open(csv_path, "w", newline="", encoding="utf-8") as file:

            writer = csv.writer(file)
            writer.writerow(["Indicator Type", "Value"])

            for key, values in indicators.items():

                for value in values:
                    writer.writerow([key, value])

            for link in data.get("links", []):
                writer.writerow(["page_link", link])

        print(f"[+] CSV report saved : {csv_path}")


def main():

    parser = argparse.ArgumentParser(
        description="Simple Web Scraper for Threat Intelligence"
    )

    parser.add_argument(
        "-u", "--url",
        required=True,
        help="Public webpage URL to scrape"
    )

    parser.add_argument(
        "-o", "--output",
        default="threat_report",
        help="Output report filename (without extension)"
    )

    parser.add_argument(
        "-f", "--format",
        choices=["json", "csv", "both"],
        default="both",
        help="Report format: json, csv or both"
    )

    args = parser.parse_args()

    # Keep output filename inside the output directory
    output_name = os.path.splitext(
        os.path.basename(args.output)
    )[0]

    if not output_name:
        parser.error("Enter a valid output filename.")

    print("\n[+] Starting Threat Intelligence Scan...")
    print("[+] Connecting to website...")

    try:

        data = scrape_website(args.url)

        print("[+] Webpage fetched successfully!")
        print("[+] Extracting threat indicators...")

        indicators = extract_indicators(data["content"])

        timestamp = datetime.now(timezone.utc).isoformat()

        display_results(data, indicators, timestamp)
        save_scan(data, indicators, timestamp)
        save_reports(
            data,
            indicators,
            timestamp,
            output_name,
            args.format
        )

        print("\n[+] Scan completed successfully!")

    except (RuntimeError, OSError) as error:

        print(f"\n[!] Error: {error}")


if __name__ == "__main__":
    main()
