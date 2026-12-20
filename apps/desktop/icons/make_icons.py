#!/usr/bin/env python3
# /// script
# dependencies = ["pillow==13.0.0", "resvg-py==0.5.0"]
# ///
"""Package the shared artwork with `uv run apps/desktop/icons/make_icons.py`.

The results are committed. Neither app needs the export tools at build time.
"""

from io import BytesIO
from pathlib import Path
from textwrap import fill
from xml.etree import ElementTree as ET

import resvg_py
from PIL import Image

HERE = Path(__file__).resolve().parent
APPS = HERE.parents[1]
ANDROID = APPS / "app/src/main/res/drawable-xxxhdpi"
STATUS = APPS / "tunnel/src/main/res/drawable/alpha_ic_tunnel.xml"
SOURCE = HERE / "protocol-alpha.svg"
HREF = "{http://www.w3.org/1999/xlink}href"


def render(layer: str, size: int, view_box: str) -> bytes:
    """Select a layer from the trusted local SVG and rasterize it at native size."""
    svg = ET.parse(SOURCE).getroot()
    svg.set("viewBox", view_box)
    svg.set("width", str(size))
    svg.set("height", str(size))
    svg.find("{http://www.w3.org/2000/svg}use").set(HREF, "#" + layer)
    return resvg_py.svg_to_bytes(svg_string=ET.tostring(svg, encoding="unicode"))


def main() -> None:
    # Quick Settings and the status bar need a white vector with no backplate.
    path = ET.parse(SOURCE).find(".//*[@id='mark']").attrib["d"]
    data = fill(
        " ".join(path.split()),
        width=88,
        initial_indent=" " * 12,
        subsequent_indent=" " * 12,
    )
    STATUS.write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<!-- Exported from protocol-alpha.svg by apps/desktop/icons/make_icons.py. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="1000"
    android:viewportHeight="1000">
    <path
        android:fillColor="#FFFFFFFF"
        android:fillType="evenOdd"
        android:pathData="
{data}" />
</vector>
""",
        encoding="utf-8",
        newline="\n",
    )

    # Android exposes 72 of the 108 dp canvas. Leave the outer 18 dp on each
    # side unmasked for launcher motion and let the system tint the alpha mask.
    ANDROID.mkdir(exist_ok=True)
    for layer, resource in [("backdrop", "background"), ("foreground", "foreground")]:
        data = render(layer, 432, "-250 -250 1500 1500")
        icon = Image.open(BytesIO(data)).convert("RGBA")
        alpha = icon.getchannel("A")
        if layer == "backdrop":
            assert alpha.getextrema() == (255, 255)
        else:
            left, top, right, bottom = alpha.getbbox()
            assert 84 <= min(left, top) and max(right, bottom) <= 348  # 66 dp safe zone
        (ANDROID / f"ic_launcher_{resource}.png").write_bytes(data)

    desktop = render("desktop", 512, "-16 -16 1032 1032")
    (HERE / "protocol-alpha.png").write_bytes(desktop)
    sizes = [(s, s) for s in (16, 24, 32, 48, 64, 128, 256)]
    Image.open(BytesIO(desktop)).save(HERE / "protocol-alpha.ico", sizes=sizes)
    # macOS uses an 824 px tile on the 1024 px canvas.
    mac = render("desktop", 1024, "-121.36 -121.36 1242.72 1242.72")
    Image.open(BytesIO(mac)).save(HERE / "protocol-alpha.icns")


if __name__ == "__main__":
    main()
