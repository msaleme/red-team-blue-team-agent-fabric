#!/usr/bin/env python3
"""Fail when a framework page names an entry that its publisher has since renamed or removed.

    python3 scripts/check_framework_drift.py            # from the repository root
    python3 scripts/check_framework_drift.py --docs DIR

Checks docs/MITRE-ATLAS-MAPPING.md against the newest ATLAS release, and
docs/OWASP-MCP-TOP10-MAPPING.md against the entry files on the OWASP project's main branch.

ATLAS publishes about once a month, so a new release alone is reported and does not fail. A check
that is red every month for no reason stops being read.

Needs a source checkout: the pages are not in the installed package.

Exit codes: 0 the pages match, 1 a page is out of date, 2 a page or a source could not be read.
Standard library only. Set GITHUB_TOKEN to raise the API limit.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

ATLAS_LATEST = "https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest"
OWASP_MCP = "https://api.github.com/repos/OWASP/www-project-mcp-top-10/contents/2025"


def fetch(url: str) -> str:
    headers = {"User-Agent": "framework-drift-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return r.read().decode("utf-8")


def page_techniques(page: str) -> dict[str, str]:
    """Technique id -> name, from every table row of the ATLAS page."""
    return dict(re.findall(r"^\| (AML\.T\d{4}(?:\.\d{3})?) \| ([^|]+?) \|", page, re.M))


def atlas_techniques(data: str) -> dict[str, str]:
    """Technique id -> name, from an ATLAS release file (format-version 5)."""
    section = re.search(r"^techniques:\n(.*?)(?=^\S)", data, re.M | re.S)
    return dict(re.findall(r"^  (AML\.T\d{4}(?:\.\d{3})?):\n    name: ['\"]?(.+?)['\"]?$",
                           section.group(1) if section else "", re.M))


def atlas_problems(page: str, upstream: dict[str, str]) -> list[str]:
    return [f"{tid} is {name!r} here and {upstream.get(tid, 'missing')!r} in ATLAS"
            for tid, name in page_techniques(page).items() if upstream.get(tid) != name]


def _plain(text: str) -> str:
    return re.sub(r"[^a-z]", "", text.lower().replace(" and ", " "))


def owasp_problems(page: str, filenames: list[str]) -> list[str]:
    upstream = {m.group(1): _plain(m.group(2).replace("-", " ")) for f in filenames
                if (m := re.match(r"(MCP\d\d)-2025.(.+)\.md$", f))}
    rows = re.findall(r"^\| (MCP\d\d) ([^|]+?) \|", page, re.M)
    return [f"{mid} is {title!r} here and {upstream.get(mid, 'missing')!r} at OWASP"
            for mid, title in rows if upstream.get(mid) != _plain(title)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--docs", type=Path, default=Path("docs"),
                    help="folder that holds the mapping pages (default: ./docs)")
    docs = ap.parse_args(argv).docs
    try:
        atlas_page = (docs / "MITRE-ATLAS-MAPPING.md").read_text(encoding="utf-8")
        owasp_page = (docs / "OWASP-MCP-TOP10-MAPPING.md").read_text(encoding="utf-8")
    except OSError as exc:
        print(f"COULD NOT CHECK: {exc}. Run this from a source checkout, or pass --docs.")
        return 2
    try:
        release = json.loads(fetch(ATLAS_LATEST))
        url = next(a["browser_download_url"] for a in release["assets"]
                   if re.fullmatch(r"ATLAS-[\d.]+\.yaml", a["name"]))
        upstream = atlas_techniques(fetch(url))
        names = [f["name"] for f in json.loads(fetch(OWASP_MCP))]
    except (OSError, ValueError, KeyError, TypeError, StopIteration) as exc:
        print(f"COULD NOT CHECK: {type(exc).__name__}: {exc}")
        return 2
    if len(upstream) < 100 or not any(n.startswith("MCP") for n in names):
        print(f"COULD NOT CHECK: read {len(upstream)} ATLAS techniques and {len(names)} OWASP files; "
              "a source has changed its format")
        return 2

    read = re.search(r"\[ATLAS (v[\d.]+)\]", atlas_page).group(1)
    tag = release["tag_name"]
    print(f"ATLAS: page read at {read}, newest release is {tag} ({len(upstream)} techniques)")
    if tag != read:
        print(f"  NOTE: {tag} is newer. Look for new techniques that an existing test attempts.")
    problems = atlas_problems(atlas_page, upstream) + owasp_problems(owasp_page, names)
    for p in problems:
        print(f"  OUT OF DATE: {p}")
    print("FAIL" if problems else "OK: every technique and entry named here still exists under that name")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
