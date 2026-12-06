#!/usr/bin/env python3
"""Outline a redistributable BDF bitmap font without smoothing its pixel grid.

Requires fonttools and brotli. Usage: bdf-to-woff2.py INPUT OUTPUT FAMILY
The font's original copyright is retained in the resulting name table.
"""

import re
import sys
from pathlib import Path

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen


def convert(source, destination, family):
    text = Path(source).read_text()
    pixels = int(re.search(r"^PIXEL_SIZE (\d+)$", text, re.M)[1])
    ascent = int(re.search(r"^FONT_ASCENT (\d+)$", text, re.M)[1])
    descent = int(re.search(r"^FONT_DESCENT (\d+)$", text, re.M)[1])
    copyright_text = re.search(r'^COPYRIGHT "(.*)"$', text, re.M)
    if copyright_text:
        copyright_text = copyright_text[1]
    else:
        copyright_text = "\n".join(
            line.removeprefix("COMMENT ") for line in text.splitlines()
            if line.startswith("COMMENT ")
        )
    # Integer scale keeps every bitmap pixel aligned at the source CSS size.
    scale = 64
    glyphs = {".notdef": TTGlyphPen(None).glyph()}
    metrics = {".notdef": (pixels * scale, 0)}
    cmap = {}
    for block in text.split("STARTCHAR ")[1:]:
        code = int(re.search(r"^ENCODING (-?\d+)", block, re.M)[1])
        if code < 0 or code in cmap:
            continue
        width = int(re.search(r"^DWIDTH (\d+)", block, re.M)[1])
        w, h, xoff, yoff = map(
            int, re.search(r"^BBX (.*)$", block, re.M)[1].split()
        )
        rows = block.split("BITMAP\n", 1)[1].split("ENDCHAR", 1)[0].split()
        pen = TTGlyphPen(None)
        for row, bits in enumerate(rows):
            bits = bin(int(bits, 16))[2:].zfill(len(bits) * 4)
            # Join each horizontal run to avoid overlapping pixel contours.
            for run in re.finditer("1+", bits[:w]):
                left = (xoff + run.start()) * scale
                right = (xoff + run.end()) * scale
                bottom = (yoff + h - row - 1) * scale
                top = bottom + scale
                pen.moveTo((left, bottom))
                pen.lineTo((left, top))
                pen.lineTo((right, top))
                pen.lineTo((right, bottom))
                pen.closePath()
        name = f"uni{code:04X}"
        glyph = pen.glyph()
        glyphs[name] = glyph
        left_bearing = min((x for x, _ in glyph.coordinates), default=0)
        metrics[name] = (width * scale, left_bearing)
        cmap[code] = name
    fb = FontBuilder(pixels * scale, isTTF=True)
    fb.setupGlyphOrder(list(glyphs))
    fb.setupCharacterMap(cmap)
    fb.setupGlyf(glyphs)
    fb.setupHorizontalMetrics(metrics)
    fb.setupHorizontalHeader(ascent=ascent * scale, descent=-descent * scale)
    fb.setupNameTable({
        "familyName": family, "styleName": "Regular",
        "uniqueFontIdentifier": family + " Regular 1.0",
        "fullName": family + " Regular", "psName": family.replace(" ", "") + "-Regular",
        "version": "Version 1.0", "copyright": copyright_text,
    })
    fb.setupOS2(sTypoAscender=ascent * scale, sTypoDescender=-descent * scale,
                sTypoLineGap=0, usWinAscent=ascent * scale, usWinDescent=descent * scale)
    fb.setupPost(isFixedPitch=1)
    fb.setupMaxp()
    fb.font.flavor = "woff2"
    fb.font.save(destination)


if __name__ == "__main__":
    convert(*sys.argv[1:])
