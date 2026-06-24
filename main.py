#!/usr/bin/env python3
"""
linux-security-auditor — CIS Benchmark-based Linux security audit tool.
Usage: sudo python3 main.py [options]
"""
import argparse
import datetime
import sys
import os


def parse_args():
    parser = argparse.ArgumentParser(
        description="Linux Security Auditor — CIS Benchmark based",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 main.py                          # Full audit, JSON + HTML report
  sudo python3 main.py --output-dir /tmp/audit  # Custom output directory
  sudo python3 main.py --format json            # JSON only
  sudo python3 main.py --categories ssh pwd     # Specific categories only
  sudo python3 main.py --list-categories        # Show available categories
        """,
    )
    parser.add_argument(
        "--output-dir", "-o",
        default="reports",
        help="Output directory for reports (default: ./reports)",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["json", "html", "both"],
        default="both",
        help="Output format (default: both)",
    )
    parser.add_argument(
        "--categories", "-c",
        nargs="+",
        metavar="CATEGORY",
        help="Run only specific categories (e.g. ssh suid pwd svc cron log)",
    )
    parser.add_argument(
        "--list-categories",
        action="store_true",
        help="List available check categories and exit",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored terminal output",
    )
    parser.add_argument(
        "--severity-threshold",
        choices=["critical", "warning", "info"],
        default=None,
        help="Only report findings at or above this severity (for stdout summary)",
    )
    return parser.parse_args()


CATEGORY_MAP = {
    "ssh":  "SSH Configuration",
    "suid": "SUID/SGID Files",
    "pwd":  "Password Policy",
    "svc":  "Services & Open Ports",
    "cron": "Cron Jobs",
    "log":  "Logging & Auditing",
}


def main():
    args = parse_args()

    if args.list_categories:
        print("Available categories:")
        for short, full in CATEGORY_MAP.items():
            print(f"  {short:<8} -> {full}")
        sys.exit(0)

    # Resolve category names
    categories = None
    if args.categories:
        categories = []
        for c in args.categories:
            if c.lower() in CATEGORY_MAP:
                categories.append(CATEGORY_MAP[c.lower()])
            else:
                print(f"[!] Unknown category: {c}. Use --list-categories to see options.")
                sys.exit(1)

    # Warn if not root
    if os.geteuid() != 0:
        print("[!] WARNING: Not running as root. Some checks may be incomplete.")
        print("    Recommend: sudo python3 main.py\n")

    from auditor import Auditor
    from auditor.reporter import JSONReporter, HTMLReporter

    auditor = Auditor(categories=categories)
    results = auditor.run()

    # Generate timestamp-based filename
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    hostname = results["meta"].get("hostname", "host").replace(".", "_")
    base_name = f"audit_{hostname}_{ts}"

    os.makedirs(args.output_dir, exist_ok=True)

    paths = []
    if args.format in ("json", "both"):
        reporter = JSONReporter(output_dir=args.output_dir)
        path = reporter.write(results, filename=f"{base_name}.json")
        paths.append(("JSON", path))

    if args.format in ("html", "both"):
        reporter = HTMLReporter(output_dir=args.output_dir)
        path = reporter.write(results, filename=f"{base_name}.html")
        paths.append(("HTML", path))

    print("\n[*] Reports written:")
    for fmt, path in paths:
        print(f"    [{fmt}] {path}")

    # Exit code reflects severity
    if results["summary"]["critical"] > 0:
        sys.exit(2)
    elif results["summary"]["warning"] > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
