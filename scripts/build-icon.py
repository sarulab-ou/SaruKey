"""Regenerate the shared Windows icon with Pillow."""

from pathlib import Path

from PIL import Image, ImageDraw


def draw_icon() -> Image.Image:
    scale = 16
    icon = Image.new("RGBA", (64 * scale, 64 * scale))
    draw = ImageDraw.Draw(icon)

    def rectangle(bounds, color, radius=0):
        draw.rounded_rectangle(
            tuple(value * scale for value in bounds), radius * scale, fill=color
        )

    # The rear window remains visible above and to the left of the front one.
    rectangle((4, 7, 43, 40), "#173850", 6)
    rectangle((8, 11, 39, 36), "#B4D6E7", 3)
    rectangle((8, 11, 39, 20), "#347391", 3)
    rectangle((8, 16, 39, 20), "#347391")
    rectangle((12, 14, 16, 17), "#F4FAFF", 1)

    rectangle((20, 22, 60, 57), "#104771", 6)
    rectangle((24, 26, 56, 53), "#ECF8FF", 3)
    rectangle((24, 26, 56, 35), "#087AB7", 3)
    rectangle((24, 31, 56, 35), "#087AB7")
    rectangle((28, 29, 32, 32), "#F4FAFF", 1)
    rectangle((28, 40, 39, 49), "#5AB6DE", 2)
    rectangle((43, 40, 52, 43), "#77ADCC", 1)
    rectangle((43, 46, 52, 49), "#A8CBE0", 1)
    return icon


if __name__ == "__main__":
    output = Path(__file__).resolve().parents[1] / "assets" / "SaruKey.ico"
    output.parent.mkdir(exist_ok=True)
    sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
    draw_icon().save(output, sizes=[(size, size) for size in sizes])
