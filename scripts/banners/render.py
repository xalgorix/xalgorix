"""Rebuild every README picture that build_banners.py draws.

    pip install fonttools brotli pillow playwright && playwright install chromium
    python3 scripts/banners/render.py

Writes to assets/: the README headers (hero*.svg), the link buttons
(button-*.svg), social-preview.png (1280x640) and banner.png (2172x724).
After changing social-preview.png, upload it again in the repo's
Settings -> General -> Social preview.
"""
import asyncio
import pathlib
import shutil
import subprocess
import sys
import tempfile

from PIL import Image
from playwright.async_api import async_playwright

HERE = pathlib.Path(__file__).resolve().parent
ASSETS = HERE.parent.parent / "assets"


async def shoot(svg, png, w, h, scale):
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page(viewport={"width": w, "height": h}, device_scale_factor=scale)
        await page.goto(svg.as_uri())
        await page.wait_for_timeout(400)
        await page.screenshot(path=str(png))
        await browser.close()
    Image.open(png).convert("RGB").quantize(colors=128, dither=Image.Dither.NONE).save(png, optimize=True)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp)
        subprocess.run(
            [sys.executable, str(HERE / "build_banners.py"), str(HERE / "fonts"), str(HERE / "mark.path"), str(out)],
            check=True,
        )
        for svg in [*out.glob("hero*.svg"), *out.glob("button-*.svg")]:
            shutil.copy(svg, ASSETS / svg.name)
        asyncio.run(shoot(out / "social-preview.svg", ASSETS / "social-preview.png", 1280, 640, 1))
        asyncio.run(shoot(out / "banner.svg", ASSETS / "banner.png", 1086, 362, 2))
    print("assets updated")


if __name__ == "__main__":
    main()
