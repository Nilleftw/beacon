"""Verify the contributor map and repository-relative Markdown links offline."""

from __future__ import annotations

import posixpath
import re
import subprocess
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

MAP = "docs/DOCUMENTATION.md"
FENCED = re.compile(r"^ {0,3}(\x60{3,}|~{3,})[^\n]*\n[\s\S]*?^ {0,3}\1[^\n]*(?:\n|$)", re.M)
INLINE = re.compile(r"\]\(\s*<?([^\s)>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?", re.M)
ROW = re.compile(r"^\|\s*\[[^\]]+\]\(([^)]+)\)\s*\|", re.M)
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$", re.M)


def tracked_paths(root: Path) -> set[str]:
    result = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    return {path for path in result.decode().split("\0") if path}


def relative_target(source: str, target: str) -> str:
    if not target:
        return source
    return posixpath.normpath(posixpath.join(posixpath.dirname(source), unquote(target)))


def heading_ids(text: str) -> set[str]:
    counts: Counter[str] = Counter()
    found = set(re.findall(r'<a\s+(?:name|id)="([^"]+)"', text))
    for title in HEADING.findall(text):
        title = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", title).lower()
        slug = re.sub(r"[^\w\s-]", "", title).replace(" ", "-")
        repeat = counts[slug]
        found.add(f"{slug}-{repeat}" if repeat else slug)
        counts[slug] += 1
    return found


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    tracked = tracked_paths(root)
    markdown = {path for path in tracked if path.lower().endswith(".md")}
    dirs = {posixpath.dirname(path) for path in tracked}
    dirs.update({".", ""})
    for path in tuple(dirs):
        while "/" in path:
            path = posixpath.dirname(path)
            dirs.add(path)
    docs = {path: FENCED.sub("", (root / path).read_text(encoding="utf-8")) for path in sorted(markdown)}
    if MAP not in docs:
        print(f"Documentation map is not tracked: {MAP}")
        return 1
    entries = Counter(relative_target(MAP, path) for path in ROW.findall(docs[MAP]))
    errors = [f"Missing documentation map row: {path}" for path in sorted(markdown - entries.keys())]
    errors += [
        f"Map row is not a tracked Markdown file: {path}"
        for path in sorted(entries.keys() - markdown)
    ]
    errors += [
        f"Duplicate documentation map row: {path}"
        for path, count in sorted(entries.items()) if count > 1
    ]

    anchors = {path: heading_ids(body) for path, body in docs.items()}
    local_count = external_count = 0
    for source, body in docs.items():
        for link in INLINE.findall(body) + REFERENCE.findall(body):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                external_count += 1
                continue
            local_count += 1
            target = relative_target(source, url.path)
            if target not in tracked and target not in dirs:
                errors.append(f"{source}: link target is not tracked: {link}")
            elif url.fragment and target in anchors and unquote(url.fragment) not in anchors[target]:
                errors.append(f"{source}: Markdown fragment not found: {link}")

    for error in errors:
        print(error)
    if errors:
        return 1
    print(
        f"{len(markdown)} Markdown files mapped; {local_count} local links checked; "
        f"{external_count} external links skipped."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
