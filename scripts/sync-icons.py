"""Vendor only the glyphs referenced by the native asset source."""
from pathlib import Path
import re
import shutil
import sys

root = Path(__file__).resolve().parent.parent
source = Path(sys.argv[1])
dest = root / "assets/phosphor"
dest.mkdir(exist_ok=True)
registry = (root / "src/ui/icons.rs").read_text()
icons = re.findall(r'=>\s*"([\w-]+-(duotone|bold|fill))"', registry)
for name, weight in icons:
    file = f"{name}.svg"
    shutil.copyfile(source / "assets" / weight / file, dest / file)
shutil.copyfile(source / "LICENSE", dest / "LICENSE")
print(f"Vendored {len(icons)} Phosphor glyphs with the MIT license.")
