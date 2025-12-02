#!/usr/bin/env python3
"""
IP Detection & Log Analysis Tool
--------------------------------
Features:
 - Extract IPv4 addresses from logs
 - Count hits per IP
 - Identify top active IPs
 - Flag suspicious IPs based on threshold
 - Export results to CSV (optional)

Usage:
    python log_analyzer.py --log-file access.log
    python log_analyzer.py --log-file access.log --top 20 --threshold 200 --csv-output report.csv
"""

import re
import csv
import argparse
from collections import Counter
from typing import List


# IPv4 matching regex (simple + effective)
IP_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)


def get_arguments() -> argparse.Namespace:
    """Handles all command-line arguments."""
    parser = argparse.ArgumentParser(description="Analyze log files and extract IP insights.")

    parser.add_argument(
        "-f", "--log-file",
        required=True,
        help="Path to the log file (e.g. access.log)"
    )
    parser.add_argument(
        "-t", "--top",
        type=int,
        default=10,
        help="Number of top IPs to display (default: 10)"
    )
    parser.add_argument(
        "-th", "--threshold",
        type=int,
        default=100,
        help="Mark IPs as suspicious if hit count >= threshold"
    )
    parser.add_argument(
        "-o", "--csv-output",
        help="Optional: Export full IP analysis to CSV"
    )

    return parser.parse_args()


def extract_ips(line: str) -> List[str]:
    """Extract all IPv4 addresses from a single log line."""
    return IP_REGEX.findall(line)


def analyze_log(log_file: str) -> Counter:
    """
    Reads a log file and counts frequency of each IP address.
    Returns a Counter object: {ip: hit_count}
    """
    ip_counter = Counter()

    try:
        with open(log_file, "r", encoding="utf-8", errors="ignore") as file:
            for entry in file:
                for ip in extract_ips(entry):
                    ip_counter[ip] += 1
    except FileNotFoundError:
        print(f"Error: File '{log_file}' not found.")
        exit(1)

    return ip_counter


def show_summary(ip_data: Counter, top_n: int, threshold: int):
    """Display formatted analytics summary to console."""
    total_hits = sum(ip_data.values())
    unique_ips = len(ip_data)

    print("=" * 60)
    print("               LOG ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"Total IP Hits Found:        {total_hits}")
    print(f"Unique IP Addresses:        {unique_ips}")
    print(f"Suspicious Hit Threshold:   {threshold}\n")

    print(f"Top {top_n} IPs:")
    print("-" * 60)
    print(f"{'Rank':<6}{'IP Address':<20}{'Hits':<10}{'Suspicious':<12}")
    print("-" * 60)

    for idx, (ip, count) in enumerate(ip_data.most_common(top_n), start=1):
        mark = "YES" if count >= threshold else ""
        print(f"{idx:<6}{ip:<20}{count:<10}{mark:<12}")

    print("-" * 60)

    # Suspicious IPs list
    print("\nSuspicious IPs:")
    suspicious = [ip for ip, hits in ip_data.items() if hits >= threshold]

    if suspicious:
        for ip in suspicious:
            print(f"  - {ip} ({ip_data[ip]} hits)")
    else:
        print("  No suspicious IPs detected.")

    print("=" * 60)


def export_csv(ip_data: Counter, filename: str, threshold: int):
    """Save complete IP analysis to CSV file."""
    try:
        with open(filename, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(["IP Address", "Hits", "Suspicious"])

            for ip, count in ip_data.most_common():
                flag = "YES" if count >= threshold else "NO"
                writer.writerow([ip, count, flag])

        print(f"\n[+] CSV report saved as: {filename}")
    except Exception as e:
        print(f"Error writing CSV: {e}")


def main():
    args = get_arguments()

    print(f"[+] Processing log file: {args.log_file}")
    ip_data = analyze_log(args.log_file)

    if not ip_data:
        print("[-] No valid IP addresses found in the log.")
        return

    show_summary(ip_data, args.top, args.threshold)

    if args.csv_output:
        export_csv(ip_data, args.csv_output, args.threshold)


if __name__ == "__main__":
    main()
