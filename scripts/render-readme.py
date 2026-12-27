"""Frame the two native Overview captures for GitHub.

Run `python3 scripts/capture-site.py --readme` with the isolated macOS driver,
then `uv run --no-project --with pillow --with numpy python scripts/render-readme.py`.
The renderer uses only the two fixture captures, without desktop or network access.
"""

from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


ROOT = Path(__file__).resolve().parents[1]
SHOTS = ROOT / "target/site-capture"
SIZE = (1888, 1312)
FRAME = (2432, 1932)
ORIGIN = ((FRAME[0] - SIZE[0]) // 2, 294)


def rgb(code):
    return np.frombuffer(bytes.fromhex(code), dtype=np.uint8).astype(np.float32)


def image(values):
    return Image.fromarray(np.clip(values + 0.5, 0, 255).astype(np.uint8))


def wallpaper():
    """Crimson folds. Each face catches light along just one side of its rim."""
    width, height = FRAME
    y, x = np.ogrid[:height, :width]
    x = (x.astype(np.float32) + 0.5) / width
    y = (y.astype(np.float32) + 0.5) / height

    def mix(a, b, t):
        return a + (b - a) * t[..., None]

    def fold(under, face, distance, spread, edge="ff6776"):
        # Positive distances lie inside the fold. A broad red reflection
        # falls away more slowly than the thin specular highlight.
        d = np.maximum(distance, 0) / spread
        face = mix(face, rgb("d20023"), np.exp(-d))
        face = mix(face, rgb(edge), np.exp(-4.2 * d))
        return mix(under, face, np.clip(distance * width + 0.5, 0, 1))

    field = mix(rgb("300008"), rgb("7a000f"), x ** 2)
    field = fold(field, rgb("300008"), .092 + .625*y + .63*y*y - x, .053)
    field = fold(field, rgb("45000a"), y - .525 + .41*(x - .88)**2, .063)

    # The two long sides of a curved sheet pass behind the native window.
    left = x - (.355 - .28*y - .16*y*y)
    right = .993 - .242*y - .102*y*y - x
    face = mix(rgb("230006"), rgb("4f000c"), .48*x + .45*(1 - y))
    turn = .90 + .63*x + 1.35*x*x - y
    face = mix(face, rgb("ed0a22"), np.exp(-np.abs(turn) / .027) * .82)
    face = mix(face, rgb("ff404d"), np.exp(-np.abs(turn) / .005) * .48)
    field = fold(field, face, np.minimum(left, right), .045 + .014*x)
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
    frame = rounded(SIZE, 32)
    for drop, blur, opacity in ((22, 30, 0.44), (9, 12, 0.38), (2, 3, 0.45)):
        shadow = Image.new("L", FRAME)
        shadow.paste(frame, (ORIGIN[0], ORIGIN[1] + drop))
        shadow = shadow.filter(ImageFilter.GaussianBlur(blur))
        result.paste((7, 0, 4), (0, 0, *FRAME), shadow.point(lambda v: v * opacity))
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
    path = SHOTS / f"readme-{lang}.png"
    with Image.open(path) as capture:
        if capture.size != SIZE or capture.mode != "RGBA" or capture.getpixel((0, 0))[3] != 184:
            raise ValueError("Expected a native 2× Mouve dark capture at default opacity")
        pixels = np.asarray(capture, dtype=np.float32)
    # Premultiplied GPUI pixels, backed by a dark blurred material.
    x, y = ORIGIN
    backdrop = wall.crop((x, y, x + SIZE[0], y + SIZE[1])).filter(ImageFilter.GaussianBlur(76))
    material = rgb("060508") + np.asarray(backdrop, dtype=np.float32) * 0.76
    window = image(pixels[:, :, :3] + (1 - pixels[:, :, 3:4] / 255) * material)
    traffic_lights(window)
    result = background.copy()
    result.paste((11, 8, 13), (x, y, x + SIZE[0], y + SIZE[1]), rounded(SIZE, 32))
    result.paste((64, 46, 50), (x, y, x + SIZE[0], y + SIZE[1]), rounded(SIZE, 30, 2))
    result.paste(window, ORIGIN, rounded(SIZE, 28, 4))
    output = ROOT / "docs" / f"overview-{lang}.png"
    result.save(output, optimize=True)
    print(output.relative_to(ROOT), output.stat().st_size)


if __name__ == "__main__":
    wall = wallpaper()
    background = surround(wall)
    for language in ("en", "zh"):
        render(wall, background, language)
