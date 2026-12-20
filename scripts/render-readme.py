"""Frame the two native Overview captures for GitHub.

Run `python3 scripts/capture-site.py --overview` with the isolated macOS driver,
then `uv run --no-project --with pillow --with numpy python scripts/render-readme.py`.
The renderer uses only the two fixture captures, without desktop or network access.
"""

from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


ROOT = Path(__file__).resolve().parents[1]
SHOTS = ROOT / "target/site-capture"
SIZE = (2384, 1542)
FRAME = (2640, 1740)
ORIGIN = (128, 88)


def rgb(code):
    return np.frombuffer(bytes.fromhex(code), dtype=np.uint8).astype(np.float32)


def image(values):
    return Image.fromarray(np.clip(values + 0.5, 0, 255).astype(np.uint8))


def wallpaper():
    """Paint two crossing families of curved, translucent folds."""
    width, height = FRAME
    y, x = np.ogrid[:height, :width]
    x = x.astype(np.float32) / width
    y = y.astype(np.float32) / height
    palette = [
        "22259f 5627ad 951b8c c10d65 d70740 f95805 ffc21a",
        "0649be 3c40c9 6233bd 9d1987 c30b79 d31658 eb2423",
        "061883 142ab6 2822b4 531896 891092 ce0967 f23079",
        "006beb 2026b0 2b17a3 4b12ac 80098c 980784 b50881",
        "02aaf6 1945e8 3628c8 4919a9 610d93 800785 730887",
    ]
    colors = np.array([[rgb(code) for code in row.split()] for row in palette])
    # Extend the gradient through the image boundary so the corners stay vivid.
    field = np.asarray(image(colors).resize((width, height), Image.Resampling.BICUBIC),
                       dtype=np.float32)

    def fold(distance, span, strength, tint):
        t = distance / span
        light = np.exp(-np.abs(t) * np.where(t < 0, 4.5, 0.85).astype(np.float32))
        crease = np.exp(-((t + 0.42) * 1.6) ** 2)
        field[:] *= (1 - 0.36 * strength * crease)[..., None]
        field[:] += (rgb(tint) - field) * (light * strength)[..., None]

    top = x + 0.64 * y - 0.057 * np.sin(x * 9 - y * 6 + 1.3)
    for line, span, amount, tint in [
        (0.028, .023, .36, "5374ff"), (.133, .031, .4, "926aff"),
        (.278, .025, .38, "d778ff"), (.326, .048, .56, "ff79db"),
        (.486, .03, .32, "ff53ab"), (.591, .042, .44, "ff178e"),
        (.722, .032, .52, "ff4f38"), (.808, .05, .72, "ff9c1e"),
        (.855, .021, .65, "ffdf21"), (.885, .011, .74, "fff040"),
        (.909, .034, .93, "fff751"), (.952, .039, .78, "ffc20a"),
        (1.013, .052, .74, "ff6110"), (1.065, .019, .48, "ffbb68"),
    ]:
        fold(top - line, span, amount * np.exp(-8 * y * y), tint)

    left = x - .017 - 1.2 * (y - .44) ** 2 + .075 * np.sin(8 * y + .8)
    for line, span, amount, tint in [
        (-.205, .055, .72, "10adff"), (-.162, .024, .6, "2183ff"),
        (-.105, .049, .57, "0058ff"), (-.056, .028, .72, "038cff"),
        (-.029, .014, .9, "50ffe9"), (-.024, .04, .75, "00dccf"),
        (.036, .01, .76, "90fff0"), (.078, .027, .67, "37a7ff"),
    ]:
        fold(left - line, span, amount * np.exp(-15 * (y - .42) ** 2), tint)

    wave = y + .26 * x + .16 * np.sin(5.3 * x + .8) + .13 * np.cos(4 * y + 1.2)
    for line, span, amount, tint in [
        (.738, .05, .45, "2783ff"), (.78, .035, .7, "10cbff"),
        (.802, .012, .7, "40efff"), (.9, .05, .7, "004cff"),
        (1.01, .029, .75, "00eeff"), (1.03, .06, .66, "4b7fff"),
        (1.12, .027, .4, "756bff"), (1.21, .02, .6, "bc70ff"),
        (1.254, .04, .6, "9b50ff"), (1.323, .03, .73, "aca3ff"),
    ]:
        fold(wave - line, span, amount * np.exp(-6 * x * x), tint)

    rim = y + 1.18 * (x - 1) + .20 * np.sin(7 * x - .8 + 2.7 * y)
    for line, span, amount, tint in [
        (.25, .038, .64, "ff6915"), (.32, .019, .69, "ff806e"),
        (.415, .044, .65, "fa127a"), (.465, .054, .33, "ff8fbc"),
        (.49, .012, .4, "ffc5cb"), (.506, .044, .85, "ffb0d6"),
        (.515, .006, .86, "ffe3ec"), (.582, .04, .55, "ff007c"),
        (.642, .02, .7, "ff31a0"), (.682, .02, .25, "ff6bd9"),
        (.73, .03, .49, "f30098"), (.779, .007, .67, "ff82d3"),
        (.956, .08, .64, "bc29ff"), (.987, .01, .67, "f697ff"),
    ]:
        fold(rim - line, span, amount * x ** 3, tint)
    return image(field)


def rounded(size, radius, inset=0):
    # Keep the GPUI surface at native resolution; supersample only curved edges.
    w, h = size
    mask = Image.new("L", size)
    ImageDraw.Draw(mask).rectangle((inset, inset, w - inset - 1, h - inset - 1), fill=255)
    r = radius + inset
    corner = Image.new("L", (4 * r, 4 * r))
    ImageDraw.Draw(corner).ellipse((4 * inset, 4 * inset, 4 * (r + radius) - 1,
                                    4 * (r + radius) - 1), fill=255)
    corner = corner.resize((r, r), Image.Resampling.LANCZOS)
    for origin in ((0, 0), (0, h - r), (w - r, h - r), (w - r, 0)):
        mask.paste(corner, origin)
        corner = corner.transpose(Image.Transpose.ROTATE_90)
    return mask


def surround(wall):
    result = wall.copy()
    frame = rounded(SIZE, 46)
    for drop, blur, opacity in ((30, 52, 0.42), (12, 18, 0.38), (2, 4, 0.45)):
        shadow = Image.new("L", FRAME)
        shadow.paste(frame, (ORIGIN[0], ORIGIN[1] + drop))
        shadow = shadow.filter(ImageFilter.GaussianBlur(blur))
        result.paste((6, 3, 20), (0, 0, *FRAME), shadow.point(lambda v: v * opacity))
    return result


def traffic_lights(window):
    # The GPUI driver omits AppKit's titlebar overlay. Match the 20,19 pt
    # placement from main.rs and 23 pt center spacing on the captured Mac.
    for index, color in enumerate(("ff5f57", "ffbd2e", "28c840")):
        disc = Image.new("RGBA", (128, 128))
        draw = ImageDraw.Draw(disc)
        draw.ellipse((8, 8, 119, 119), fill="#00000050")
        draw.ellipse((10, 10, 117, 117), fill="#" + color)
        disc = disc.resize((32, 32), Image.Resampling.LANCZOS)
        window.paste(disc, (38 + index * 46, 36), disc)


def render(wall, background, lang):
    path = SHOTS / f"home-dark-{lang}.png"
    with Image.open(path) as capture:
        if capture.size != SIZE or capture.mode != "RGBA" or capture.getpixel((0, 0))[3] != 184:
            raise ValueError("Expected a native 2× Mouve dark capture at default opacity")
        pixels = np.asarray(capture, dtype=np.float32)
    # Premultiplied GPUI pixels, backed by a dark blurred material.
    x, y = ORIGIN
    backdrop = wall.crop((x, y, x + SIZE[0], y + SIZE[1])).filter(ImageFilter.GaussianBlur(108))
    material = rgb("100e15") + np.asarray(backdrop, dtype=np.float32) * 0.085
    window = image(pixels[:, :, :3] + (1 - pixels[:, :, 3:4] / 255) * material)
    traffic_lights(window)
    result = background.copy()
    result.paste((11, 9, 15), (x, y, x + SIZE[0], y + SIZE[1]), rounded(SIZE, 46))
    result.paste((79, 76, 83), (x, y, x + SIZE[0], y + SIZE[1]), rounded(SIZE, 44, 2))
    result.paste(window, ORIGIN, rounded(SIZE, 42, 4))
    result.putalpha(rounded(FRAME, 94))
    output = ROOT / "docs" / f"overview-{lang}.png"
    result.save(output, optimize=True)
    print(output.relative_to(ROOT), output.stat().st_size)


if __name__ == "__main__":
    wall = wallpaper()
    background = surround(wall)
    for language in ("en", "zh"):
        render(wall, background, language)
