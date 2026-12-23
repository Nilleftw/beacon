"""Validate the UI review inventory's registered routes and named browser anchors."""

import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs/UI_REVIEW_MATRIX.md"


def main() -> int:
    navigation = (ROOT / "frontend/src/navigation.ts").read_text()
    page_list = re.search(r"^const pages = \[([^\]]+)\] as const;", navigation, re.MULTILINE)
    if not page_list:
        print("Cannot read navigation routes; update the UI inventory guard.")
        return 1
    routes = {*re.findall(r'"([^"]+)"', page_list[1]), "login", "shared"}
    tests = {
        anchor
        for spec in (ROOT / "frontend/e2e").glob("*.spec.ts")
        for anchor in re.findall(r'^\s*test\("([^"]+)"', spec.read_text(), re.MULTILINE)
    }
    found: Counter[str] = Counter()
    seen_routes: set[str] = set()
    problems: list[str] = []
    unanchored: list[str] = []
    for line in MATRIX.read_text().splitlines():
        if not re.match(r"^\| [A-Z]+-\d+ \|", line):
            continue
        row = [cell.strip() for cell in line.strip("|").split("|")]
        if len(row) != 5:
            problems.append(f"Invalid inventory row: {line}")
            continue
        key, route, path, states, anchors = row
        found[key] += 1
        seen_routes.add(route)
        if not path or not states:
            problems.append(f"{key}: record the clicked path and deepest relevant states.")
        referenced = re.findall(r"\x60([^\x60]+)\x60", anchors)
        if not referenced:
            unanchored.append(key)
        for anchor in referenced:
            if anchor not in tests:
                problems.append(f"{key}: missing Playwright anchor {anchor!r}")
    for key, count in sorted(found.items()):
        if count != 1:
            problems.append(f"Duplicate UI review ID: {key}")
    if missing := routes - seen_routes:
        problems.append("Routes missing from matrix: " + ", ".join(sorted(missing)))
    if unknown := seen_routes - routes:
        problems.append("Unknown route labels: " + ", ".join(sorted(unknown)))
    print(f"{len(found)} review entries across {len(seen_routes)} route/shell groups.")
    if unanchored:
        print("No dedicated automated anchor: " + ", ".join(unanchored))
    for problem in problems:
        print(problem)
    if not problems:
        print("Inventory links are valid; no claim about rendered coverage.")
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
