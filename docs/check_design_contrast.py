"""Verify the documented color palette and report (no dependencies)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def luminance(color: str) -> float:
    if not re.fullmatch(r"#[0-9A-F]{6}", color):
        raise ValueError(f"Invalid opaque sRGB color: {color}")
    channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4
              for value in channels]
    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


def contrast(first: str, second: str) -> float:
    low, high = sorted((luminance(first), luminance(second)))
    return (high + 0.05) / (low + 0.05)


def render(palette_path: Path) -> tuple[str, int]:
    blocks = re.findall(r"```json\n(.*?)\n```", palette_path.read_text(), re.S)
    if len(blocks) != 1:
        raise ValueError("Expected exactly one canonical JSON token block")
    palettes = json.loads(blocks[0])
    if set(palettes) != {"dark", "light"}:
        raise ValueError("Both themes required")
    rows: list[str] = []

    def check(theme: str, role: str, foreground: str, background: str, minimum: float) -> None:
        value = contrast(foreground, background)
        if value < minimum:
            raise ValueError(f"FAIL {theme} {role}: {value:.8f}:1 < {minimum}:1")
        rows.append(f"| {theme} | {role} | `{foreground}` | `{background}` | "
                    f"{value:.3f}:1 | {minimum:.1f}:1 |")

    for theme, p in palettes.items():
        required = {
            "severity": {"critical", "high", "medium", "low", "informational", "none", "unscored"},
            "status": {"success", "resolved", "available", "warning", "degraded",
                       "error", "unavailable", "unknown"},
            "surfaces": ({"background", "layer-sidebar", "layer-01", "layer-02", "layer-hover",
                          "layer-selected", "layer-selected-hover"} if theme == "dark"
                         else {"background", "surface", "surface-subtle", "conservative-selected"}),
        }
        for category, roles in required.items():
            if set(p[category]) != roles:
                raise ValueError(f"Missing or unexpected {theme} {category} roles")
        for name, bg in p["surfaces"].items():
            for key in ("primary", "secondary", "link", "link-hover"):
                check(theme, f"text.{key} on {name}", p["text"][key], bg, 4.5)
            for key, color in p["severity"].items():
                check(theme, f"severity.{key} on {name}", color, bg, 4.5)
            for key, color in p["status"].items():
                check(theme, f"status.{key} on {name}", color, bg, 4.5)
            for key in ("selection-marker", "focus"):
                check(theme, f"{key} on {name}", p["interaction"][key], bg, 3)
            check(theme, f"functional border on {name}", p["borders"]["functional"], bg, 3)
            for key in ("accent-primary", "accent-hover", "accent-pressed"):
                check(theme, f"{key} on {name}", p["interaction"][key], bg, 3)
        for key in ("accent-primary", "accent-hover", "accent-pressed"):
            check(theme, f"button text on {key}", p["text"]["on-accent"], p["interaction"][key], 4.5)
            check(theme, f"focus gap on {key}", p["interaction"]["focus-offset"], p["interaction"][key], 3)
        check(theme, "focus ring against gap", p["interaction"]["focus"], p["interaction"]["focus-offset"], 3)
        if theme == "light":
            for key in ("critical", "high", "medium", "low", "none"):
                check(theme, f"white label on severity.{key}", "#FFFFFF", p["severity"][key], 4.5)
    report = "\n".join([
        "# Color contrast verification", "",
        "Generated from the canonical JSON block in [PALETTE.md](PALETTE.md).",
        "Reproduce: `python3 docs/check_design_contrast.py --check`.", "",
        f"Result: **{len(rows)} required palette pairs passed**.", "",
        "Checks opaque palette combinations, not actual browser rendering, legacy badge treatments, "
        "color-vision robustness or full WCAG compliance.", "",
        "| Theme | Role | Foreground | Background | Ratio | Required |",
        "|---|---|---|---|---:|---:|", *rows, "",
    ])
    return report, len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--palette", type=Path, default=ROOT / "PALETTE.md")
    parser.add_argument("--report", type=Path, default=ROOT / "CONTRAST_REPORT.md")
    args = parser.parse_args()
    report, count = render(args.palette)
    if args.write:
        args.report.write_text(report)
    elif not args.report.is_file() or args.report.read_text() != report:
        raise SystemExit("Contrast report is missing/stale; run with --write")
    print(f"PASS: {count} required palette pairs; report {'written' if args.write else 'current'}")


if __name__ == "__main__":
    main()
