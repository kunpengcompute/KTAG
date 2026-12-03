"""Check actual product line coverage; never change exclusions to meet a target."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--minimum", type=float, default=80)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    totals = report["data"][0]["totals"]
    for metric in ("lines", "functions", "branches"):
        value = totals[metric]
        print(f"{metric}: {value['covered']}/{value['count']} ({value['percent']:.2f}%)")
    if totals["lines"]["percent"] < args.minimum:
        print(f"Line coverage below {args.minimum:g}%; report preserved for gap analysis.")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
