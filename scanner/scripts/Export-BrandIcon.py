"""Package the supplied chrome F artwork into Windows icon sizes.

Requires Pillow. This preserves the provided artwork; it only removes empty
black margins, fits the image on a square black matte, and exports ICO frames.
"""
from pathlib import Path
from PIL import Image

assets = Path(__file__).resolve().parent.parent / "assets"
source = Image.open(assets / "brand-f.png").convert("RGB")
mask = source.convert("L").point(lambda value: 255 if value > 28 else 0)
bounds = mask.getbbox()
if bounds is None:
    raise ValueError("The supplied artwork has no visible pixels.")
art = source.crop(bounds)
side = max(art.size)
padding = max(8, side // 20)
canvas = Image.new("RGB", (side + padding * 2, side + padding * 2), "black")
canvas.paste(art, ((canvas.width - art.width) // 2, (canvas.height - art.height) // 2))
canvas = canvas.resize((256, 256), Image.Resampling.LANCZOS).convert("RGBA")
destination = assets / "brand-f.ico"
canvas.save(destination, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
with Image.open(destination) as icon:
    expected = {(n, n) for n in [16, 24, 32, 48, 64, 128, 256]}
    if icon.info.get("sizes") != expected:
        raise ValueError("The icon is missing required Windows image sizes.")
print("Exported chrome F icon with 7 Windows image sizes.")
