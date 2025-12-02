#!/usr/bin/env python3
"""
IP Detection & Log Analysis - GUI Version (Tkinter)

Features:
 - Select log file using Browse button
 - Set Top N IPs and suspicious threshold
 - Show summary in a text area
 - Export full IP stats to CSV

Save this as: log_analyzer_gui.py
Run with:     python log_analyzer_gui.py
"""

import re
import csv
from collections import Counter
from typing import List

import tkinter as tk
from tkinter import filedialog, messagebox, ttk


# ------------------------- Core Logic (Same as CLI idea) -------------------------

IP_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)


def extract_ips(line: str) -> List[str]:
    """Extract all IPv4 addresses from a single log line."""
    return IP_REGEX.findall(line)


def analyze_log(log_file: str) -> Counter:
    """
    Reads a log file and counts frequency of each IP address.
    Returns a Counter object: {ip: hit_count}
    """
    ip_counter = Counter()
    with open(log_file, "r", encoding="utf-8", errors="ignore") as file:
        for entry in file:
            for ip in extract_ips(entry):
                ip_counter[ip] += 1
    return ip_counter


def build_summary(ip_data: Counter, top_n: int, threshold: int) -> str:
    """Create a text summary (string) for display in the UI."""
    if not ip_data:
        return "No valid IP addresses found in the log."

    lines = []
    total_hits = sum(ip_data.values())
    unique_ips = len(ip_data)

    lines.append("=" * 60)
    lines.append("               LOG ANALYSIS SUMMARY")
    lines.append("=" * 60)
    lines.append(f"Total IP Hits Found:        {total_hits}")
    lines.append(f"Unique IP Addresses:        {unique_ips}")
    lines.append(f"Suspicious Hit Threshold:   {threshold}")
    lines.append("")

    lines.append(f"Top {top_n} IPs:")
    lines.append("-" * 60)
    header = f"{'Rank':<6}{'IP Address':<20}{'Hits':<10}{'Suspicious':<12}"
    lines.append(header)
    lines.append("-" * 60)

    for idx, (ip, count) in enumerate(ip_data.most_common(top_n), start=1):
        mark = "YES" if count >= threshold else ""
        row = f"{idx:<6}{ip:<20}{count:<10}{mark:<12}"
        lines.append(row)

    lines.append("-" * 60)
    lines.append("")

    # Suspicious IPs
    lines.append("Suspicious IPs:")
    suspicious = [ip for ip, hits in ip_data.items() if hits >= threshold]

    if suspicious:
        for ip in suspicious:
            lines.append(f"  - {ip} ({ip_data[ip]} hits)")
    else:
        lines.append("  No suspicious IPs detected.")

    lines.append("=" * 60)

    return "\n".join(lines)


def export_csv(ip_data: Counter, filename: str, threshold: int):
    """Save complete IP analysis to CSV file."""
    with open(filename, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["IP Address", "Hits", "Suspicious"])

        for ip, count in ip_data.most_common():
            flag = "YES" if count >= threshold else "NO"
            writer.writerow([ip, count, flag])


# ------------------------- Tkinter UI -------------------------

class LogAnalyzerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("IP Detection & Log Analyzer")
        self.root.geometry("800x600")

        # Store analysis result so we can export later
        self.ip_data: Counter = Counter()
        self.current_log_file: str | None = None

        self.create_widgets()

    def create_widgets(self):
        # Top frame for log file selection
        top_frame = ttk.Frame(self.root, padding="10")
        top_frame.pack(fill="x")

        ttk.Label(top_frame, text="Log file:").pack(side="left")

        self.log_path_var = tk.StringVar()
        self.log_entry = ttk.Entry(top_frame, textvariable=self.log_path_var, width=60)
        self.log_entry.pack(side="left", padx=5)

        browse_btn = ttk.Button(top_frame, text="Browse", command=self.browse_file)
        browse_btn.pack(side="left")

        # Options frame for top N and threshold
        options_frame = ttk.Frame(self.root, padding="10")
        options_frame.pack(fill="x")

        ttk.Label(options_frame, text="Top N IPs:").pack(side="left")
        self.top_var = tk.IntVar(value=10)
        top_entry = ttk.Entry(options_frame, textvariable=self.top_var, width=5)
        top_entry.pack(side="left", padx=(0, 15))

        ttk.Label(options_frame, text="Suspicious threshold:").pack(side="left")
        self.threshold_var = tk.IntVar(value=100)
        threshold_entry = ttk.Entry(options_frame, textvariable=self.threshold_var, width=7)
        threshold_entry.pack(side="left", padx=(0, 15))

        analyze_btn = ttk.Button(options_frame, text="Analyze Log", command=self.run_analysis)
        analyze_btn.pack(side="left", padx=5)

        export_btn = ttk.Button(options_frame, text="Export CSV", command=self.export_results)
        export_btn.pack(side="left", padx=5)

        # Text area for summary
        text_frame = ttk.Frame(self.root, padding="10")
        text_frame.pack(fill="both", expand=True)

        self.output_text = tk.Text(text_frame, wrap="none")
        self.output_text.pack(side="left", fill="both", expand=True)

        # Scrollbars
        y_scroll = ttk.Scrollbar(text_frame, orient="vertical", command=self.output_text.yview)
        y_scroll.pack(side="right", fill="y")
        self.output_text.config(yscrollcommand=y_scroll.set)

        x_scroll = ttk.Scrollbar(self.root, orient="horizontal", command=self.output_text.xview)
        x_scroll.pack(fill="x")
        self.output_text.config(xscrollcommand=x_scroll.set)

    def browse_file(self):
        filename = filedialog.askopenfilename(
            title="Select log file",
            filetypes=[
                ("Log files", "*.log *.txt *.access"),
                ("All files", "*.*"),
            ],
        )
        if filename:
            self.log_path_var.set(filename)
            self.current_log_file = filename

    def run_analysis(self):
        log_path = self.log_path_var.get().strip()
        if not log_path:
            messagebox.showwarning("No file", "Please select a log file first.")
            return

        try:
            top_n = int(self.top_var.get())
            threshold = int(self.threshold_var.get())
        except ValueError:
            messagebox.showerror("Invalid input", "Top N and threshold must be integers.")
            return

        try:
            self.ip_data = analyze_log(log_path)
        except FileNotFoundError:
            messagebox.showerror("File error", f"File not found:\n{log_path}")
            return
        except Exception as e:
            messagebox.showerror("Error", f"Error while reading log file:\n{e}")
            return

        summary = build_summary(self.ip_data, top_n, threshold)
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, summary)

    def export_results(self):
        if not self.ip_data:
            messagebox.showwarning("No data", "No analysis data to export. Run analysis first.")
            return

        filename = filedialog.asksaveasfilename(
            title="Save CSV report",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not filename:
            return

        try:
            threshold = int(self.threshold_var.get())
        except ValueError:
            threshold = 100

        try:
            export_csv(self.ip_data, filename, threshold)
            messagebox.showinfo("Success", f"CSV report saved as:\n{filename}")
        except Exception as e:
            messagebox.showerror("Error", f"Error saving CSV:\n{e}")


def main():
    root = tk.Tk()
    app = LogAnalyzerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
