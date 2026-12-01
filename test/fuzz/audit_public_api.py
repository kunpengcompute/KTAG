"""Inventory public API references. This is not a runtime coverage percentage."""
import argparse
import json
import re
from pathlib import Path


def inventory(root):
    sources = {str(p.relative_to(root)): p.read_text(encoding="utf-8")
               for p in (root / "test/fuzz").glob("*") if p.suffix in (".cpp", ".h")}
    rows = []
    for header in sorted((root / "include").glob("ktag*.h")):
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", header.read_text(encoding="utf-8"), flags=re.S)
        names = set(re.findall(r"\b(ktag_[a-z0-9_]+|KTAG_Get\w+)\s*\(", text)) - {"ktag_status"}
        for name in sorted(names):
            matches = [p for p, content in sources.items() if re.search(r"\b" + name + r"\b", content)]
            rows.append({"api": name, "header": header.name, "cases": matches,
                         "status": "environment-dependent" if header.name == "ktag_capture_dpdk.h"
                         else "referenced" if matches else "missing"})
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rows = inventory(Path(__file__).resolve().parents[2])
    result = json.dumps(rows, ensure_ascii=False, indent=2)
    if args.output:
        args.output.write_text(result + "\n", encoding="utf-8")
    else:
        print(result)
    missing = [row["api"] for row in rows if row["status"] == "missing"]
    print(f"{len(rows)} declarations; {len(missing)} missing test references", file=__import__('sys').stderr)
    return bool(missing)


if __name__ == "__main__":
    raise SystemExit(main())
