#!/usr/bin/env python3
"""Draws the desktop installer icons (ROADMAP.md T-20.5c).

The picture is the Android launcher icon: the white shield of the tunnel
notification on the teal of the app theme (apps/app/src/main/res). It writes
protocol-alpha.png (Linux), protocol-alpha.ico (Windows) and
protocol-alpha.icns (macOS) next to this script.

    python3 make_icons.py    # needs Pillow

The results are committed, so the build does not need Python.
"""

from pathlib import Path

from PIL import Image, ImageDraw

BACKGROUND = (0x00, 0x6A, 0x6A, 0xFF)
FOREGROUND = (0xFF, 0xFF, 0xFF, 0xFF)
SIZE = 1024
# The rounded square follows the macOS icon grid: 824 of 1024 px, corner 185.
INSET = 100
CORNER = 185
# Shield of the 24-unit Material icon, drawn 30 px per unit around the centre.
SHIELD_SCALE = 30.0
OVERSAMPLE = 4

# M12,2 L4,5 v6 c0,5.25 3.4,10.15 8,11.5 c4.6,-1.35 8,-6.25 8,-11.5 V5 L12,2 z
# (ic_launcher_foreground.xml) as absolute points and cubic curves.
SHIELD = [
    ("line", (12.0, 2.0)),
    ("line", (4.0, 5.0)),
    ("line", (4.0, 11.0)),
    ("cubic", (4.0, 16.25), (7.4, 21.15), (12.0, 22.5)),
    ("cubic", (16.6, 21.15), (20.0, 16.25), (20.0, 11.0)),
    ("line", (20.0, 5.0)),
    ("line", (12.0, 2.0)),
]


def shield_points(scale: float, offset_x: float, offset_y: float) -> list[tuple[float, float]]:
    """The shield outline as a polygon, curves cut into short lines."""
    points: list[tuple[float, float]] = []
    current = (0.0, 0.0)
    for segment in SHIELD:
        if segment[0] == "line":
            current = segment[1]
            points.append(current)
            continue
        _, c1, c2, end = segment
        steps = 64
        for i in range(1, steps + 1):
            t = i / steps
            u = 1 - t
            x = u**3 * current[0] + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t**3 * end[0]
            y = u**3 * current[1] + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t**3 * end[1]
            points.append((x, y))
        current = end
    return [(offset_x + x * scale, offset_y + y * scale) for x, y in points]


def draw() -> Image.Image:
    big = SIZE * OVERSAMPLE
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    canvas = ImageDraw.Draw(image)
    inset = INSET * OVERSAMPLE
    canvas.rounded_rectangle(
        (inset, inset, big - inset - 1, big - inset - 1),
        radius=CORNER * OVERSAMPLE,
        fill=BACKGROUND,
    )
    scale = SHIELD_SCALE * OVERSAMPLE
    # The shield spans x 4..20 and y 2..22.5: centre it on the square.
    offset_x = big / 2 - 12.0 * scale
    offset_y = big / 2 - 12.25 * scale
    canvas.polygon(shield_points(scale, offset_x, offset_y), fill=FOREGROUND)
    return image.resize((SIZE, SIZE), Image.Resampling.LANCZOS)


def main() -> None:
    here = Path(__file__).resolve().parent
    icon = draw()
    icon.resize((512, 512), Image.Resampling.LANCZOS).save(here / "protocol-alpha.png", optimize=True)
    icon.save(here / "protocol-alpha.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    icon.save(here / "protocol-alpha.icns")


if __name__ == "__main__":
    main()
