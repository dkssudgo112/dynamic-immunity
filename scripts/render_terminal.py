#!/usr/bin/env python3
"""Render coloured terminal output as an SVG, for the README.

    IMMUNITY_COLOR=1 python -m dynamic_immunity demo server | python scripts/render_terminal.py \
        --title "immunity demo server" > docs/assets/demo-server.svg

Standard library only. Understands the small set of ANSI codes the CLI emits.
"""

from __future__ import annotations

import argparse
import html
import re
import sys

COLORS = {"31": "#f85149", "32": "#3fb950", "33": "#d29922", "34": "#58a6ff", "35": "#a371f7", "36": "#39c5cf",
          "90": "#7d8590"}
TEXT = "#e6edf3"
ANSI = re.compile(r"\x1b\[([0-9;]*)m")
CHAR_W, LINE_H, PAD_X, PAD_TOP, FONT = 8.43, 21, 22, 58, 14
NBSP = "&#160;"  # renderers collapse runs of ordinary spaces in SVG text; these keep the columns


def spans(line: str) -> list[tuple[str, str, bool]]:
    out, color, bold, position = [], TEXT, False, 0
    for match in ANSI.finditer(line):
        if match.start() > position:
            out.append((line[position:match.start()], color, bold))
        codes = [c for c in match.group(1).split(";") if c]
        if not codes or "0" in codes:
            color, bold = TEXT, False
        for code in codes:
            if code == "1":
                bold = True
            elif code in COLORS:
                color = COLORS[code]
        position = match.end()
    if position < len(line):
        out.append((line[position:], color, bold))
    return out


def render(text: str, title: str) -> str:
    lines = text.rstrip("\n").split("\n")
    while lines and not ANSI.sub("", lines[0]).strip():
        lines.pop(0)
    width = max(len(ANSI.sub("", line)) for line in lines)
    w = int(width * CHAR_W + PAD_X * 2)
    h = int(len(lines) * LINE_H + PAD_TOP + 24)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'role="img" aria-label="{html.escape(title)}">',
        f'<rect width="{w}" height="{h}" rx="12" fill="#0d1117"/>',
        f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="12" fill="none" stroke="#30363d"/>',
        f'<rect width="{w}" height="38" rx="12" fill="#161b22"/><rect y="26" width="{w}" height="12" fill="#161b22"/>',
        '<circle cx="22" cy="19" r="6" fill="#f85149"/><circle cx="42" cy="19" r="6" fill="#d29922"/>'
        '<circle cx="62" cy="19" r="6" fill="#3fb950"/>',
        f'<text x="{w / 2}" y="24" text-anchor="middle" fill="#7d8590" font-family="ui-monospace, SFMono-Regular, '
        f'Menlo, Consolas, monospace" font-size="13">{html.escape(title)}</text>',
        f'<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, \'DejaVu Sans Mono\', monospace" '
        f'font-size="{FONT}" xml:space="preserve" style="white-space: pre">',
    ]
    for index, line in enumerate(lines):
        y = PAD_TOP + index * LINE_H
        column = 0
        for chunk, color, bold in spans(line):
            if chunk.strip():
                weight = ' font-weight="700"' if bold else ""
                # Each run is placed by column and stretched to its exact width, so columns stay aligned
                # whatever monospace font the viewer has.
                lead = len(chunk) - len(chunk.lstrip(" "))
                body = chunk.strip(" ")
                x = PAD_X + (column + lead) * CHAR_W
                parts.append(f'<text x="{x:.1f}" y="{y}" fill="{color}"{weight} textLength="{len(body) * CHAR_W:.1f}" '
                             f'lengthAdjust="spacingAndGlyphs">{html.escape(body).replace(" ", NBSP)}</text>')
            column += len(chunk)
    parts.append("</g></svg>")
    return "\n".join(parts) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--title", default="terminal")
    args = parser.parse_args()
    sys.stdout.write(render(sys.stdin.read(), args.title))
    return 0


if __name__ == "__main__":
    sys.exit(main())
