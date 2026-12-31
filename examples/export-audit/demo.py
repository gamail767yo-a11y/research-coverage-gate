"""Run the pinned invented sample via the same CLI used for local exports."""
import argparse
from pathlib import Path
import subprocess
import sys

PINS = {'after.json': 'd33f4707d69d6f4ab707980a29dbacb69e103a0a97be205f3134c660d3706770', 'before.json': 'd33f4707d69d6f4ab707980a29dbacb69e103a0a97be205f3134c660d3706770', 'pages-complete.json': 'c536594d5cd7cb384ed58afef320d504d70df5998218c1d41a1611dbf0b20043', 'pages.json': '1d938b50e49cd01b0558bba48c018a7e307f5ae38354a16938b4bd622b3cb4af'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--complete", action="store_true")
    parser.add_argument("--html", action="store_true")
    args = parser.parse_args()
    base = Path(__file__).resolve().parent
    pages = "pages-complete.json" if args.complete else "pages.json"
    command = [sys.executable, "-m", "research_gate", "audit-export",
               "--repository", "fixture-team/export-demo", "--number", "17",
               "--page-size", "50"]
    for flag, name in (("--before", "before.json"), ("--pages", pages), ("--after", "after.json")):
        command.extend((flag, str(base / name), PINS[name]))
    if args.html:
        command.append("--html")
    return subprocess.run(command, cwd=base.parent.parent).returncode

if __name__ == "__main__":
    raise SystemExit(main())
