#!/usr/bin/env python3
"""Renders rescan.sh's reports: the README table, docs/security-status.md, the badge and the issues.

Each CVE counts once, however many packages or platforms it is found in.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

COLUMNS = ("Critical", "High", "Medium", "Low")
RANK = {name: i for i, name in enumerate((*COLUMNS, "Negligible", "Unknown"))}
START, END = "<!-- security-table:start -->", "<!-- security-table:end -->"


def cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def findings(docs: dict[str, dict], key: str = "matches") -> list[dict]:
    """One entry per CVE across the reports, with its packages and platforms."""
    merged: dict[str, dict] = {}
    for platform, doc in docs.items():
        for match in doc.get(key) or []:
            vuln, artifact = match["vulnerability"], match["artifact"]
            severity = vuln.get("severity") or "Unknown"
            entry = merged.setdefault(
                vuln["id"],
                {"id": vuln["id"], "severity": severity, "packages": [], "platforms": [], "fix": ""},
            )
            if RANK.get(severity, 9) < RANK.get(entry["severity"], 9):
                entry["severity"] = severity
            package = f"{artifact.get('name', '')} {artifact.get('version', '')}".strip()
            if package not in entry["packages"]:
                entry["packages"].append(package)
            if platform not in entry["platforms"]:
                entry["platforms"].append(platform)
            versions = (vuln.get("fix") or {}).get("versions") or []
            entry["fix"] = entry["fix"] or ", ".join(versions)
    return sorted(merged.values(), key=lambda e: (RANK.get(e["severity"], 9), e["id"]))


def count(items: list[dict]) -> tuple[int, ...]:
    return tuple(sum(1 for i in items if i["severity"] == c) for c in COLUMNS)


def table(rows: list[tuple[str, tuple[int, ...]]]) -> list[str]:
    """The rows with the fewest findings, worst severity first, are bold."""
    best = min(counts for _, counts in rows)
    out = ["| Image | " + " | ".join(COLUMNS) + " |", "|---|" + "---|" * len(COLUMNS)]
    for label, counts in rows:
        cells = [f"`{label}`", *map(str, counts)]
        if counts == best:
            cells = [f"**{c}**" for c in cells]
        out.append("| " + " | ".join(cells) + " |")
    return out


def badge(counts: tuple[int, ...]) -> dict:
    """shields.io endpoint schema."""
    colors = ("red", "orange", "yellow", "yellowgreen")
    color = next((c for c, n in zip(colors, counts) if n), "brightgreen")
    message = ", ".join(f"{n} {c.lower()}" for n, c in zip(counts, COLUMNS))
    return {"schemaVersion": 1, "label": "vulnerabilities", "message": message, "color": color}


def details(items: list[dict]) -> list[str]:
    if not items:
        return ["No known vulnerabilities."]
    out = ["| CVE | Severity | Packages | Platforms | Fixed in |", "|---|---|---|---|---|"]
    for i in items:
        out.append(
            f"| {cell(i['id'])} | {i['severity']} | {cell(', '.join(i['packages']))} "
            f"| {', '.join(i['platforms'])} | {cell(i['fix']) or 'No fix yet'} |"
        )
    return out


def issues(items: list[dict], tag: str) -> list[dict]:
    """Fixable High and Critical findings. The title is the key, so it has no version."""
    out = []
    for i in items:
        if i["severity"] not in ("Critical", "High") or not i["fix"]:
            continue
        names = ", ".join(sorted({p.split(" ", 1)[0] for p in i["packages"]}))
        body = (
            f"The rescan of release {tag} found {i['id']} ({i['severity']}) in "
            f"{', '.join(f'`{p}`' for p in i['packages'])}. Fixed in {i['fix']}.\n\n"
            "Update the Go module, or the Go or base image digest in the Dockerfile, and tag a new "
            "release. This issue closes itself once a rescan no longer finds it."
        )
        out.append({"title": f"{i['id']} in {names}", "body": body})
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, help="rescan.sh's output directory")
    parser.add_argument("--issues", type=Path)
    args = parser.parse_args()

    def load(name: str) -> dict:
        return json.loads((args.reports / name).read_text())

    tag = (args.reports / "tag.txt").read_text().strip()
    release = {f"linux/{arch}": load(f"release.{arch}.json") for arch in ("amd64", "arm64")}
    amd64 = {"linux/amd64": release["linux/amd64"]}
    day = release["linux/amd64"]["descriptor"]["timestamp"][:10]
    found, ignored = findings(release), findings(release, "ignoredMatches")

    rows = [(f"ghcr.io/jaturu/phantasma:{tag}", count(findings(amd64)))]
    for label in sorted(args.reports.glob("reference.*.label")):
        doc = load(f"{label.stem}.json")
        rows.append((label.read_text().strip(), count(findings({"linux/amd64": doc}))))
    block = table(rows) + [
        "",
        f"Known vulnerabilities for linux/amd64 found by Grype on {day}. Each CVE counts once. The "
        "first row is the whole phantasma image. The other rows are stock base images with no "
        "application in them, and the first of those is the base phantasma uses. Rescanned weekly "
        "and after every release. [Full findings](docs/security-status.md).",
    ]

    readme = Path("README.md")
    text = readme.read_text()
    start, end = text.find(START), text.find(END)
    if start < 0 or end < start:
        raise SystemExit("README security table markers not found")
    readme.write_text(text[: start + len(START)] + "\n" + "\n".join(block) + "\n" + text[end:])

    status = [
        "# Security status",
        "",
        f"Grype rescanned `ghcr.io/jaturu/phantasma:{tag}` on {day} for linux/amd64 and linux/arm64, "
        "from the SBOMs attached to the release. A High or Critical finding with a fix opens an "
        "issue that closes once a rescan no longer finds it.",
        "",
        *details(found),
    ]
    if ignored:
        status += ["", "Ignored by `.grype-ignore.yaml` and not counted:", "", *details(ignored)]
    Path("docs/security-status.md").write_text("\n".join(status) + "\n")
    Path("docs/security-status.json").write_text(json.dumps(badge(count(found)), indent=2) + "\n")
    if args.issues:
        args.issues.write_text(json.dumps(issues(found, tag), indent=2) + "\n")


if __name__ == "__main__":
    main()
