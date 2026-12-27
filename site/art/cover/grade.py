"""Makes the pictures of a render of the cover: from amounts of light to the colors of the page.

    blender -b --factory-startup -P grade.py -- FORM WIDTH FILE.exr

Reads FILE.exr, which scene.py writes, and writes PNG files with 16 bits beside it: the layers FILE-base.png,
FILE-strip.png, FILE-face.png and FILE-beam.png, and FILE-full.png, all of them in one for a page that does not move.
The page lays the layers over each other with `mix-blend-mode: screen`. At full strength that is the same as if all
light were in one picture. frame.py takes the tone curve and the functions for files from here.
"""
import os
import sys

import numpy as np
import OpenImageIO as oiio

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
from view import AIM, DISTANCE, LAYERS, MARGIN, TALL, VIEWS  # noqa: E402

AT_REST = {'base': 1, 'strip': 1, 'face': 0.65, 'beam': 1}   # their strength when the cover has risen (cover.js)


def main():
    form, width, path = sys.argv[sys.argv.index('--') + 1:]
    grade(VIEWS[form], int(width), read_layers(path), os.path.splitext(path)[0])


def grade(view, width, light, name):
    scale = width / view.width   # pixels for a px of the view
    height = round(view.height * scale)
    x = (np.arange(width) + 0.5) / scale
    y = (np.arange(height) + 0.5) / scale - MARGIN
    alpha = np.clip(straightened(light['alpha'], view, x, y), 0, 1)
    from_middle = (x[None, :] / view.width - 0.5) ** 2 + ((y[:, None] + MARGIN) / view.height - 0.5) ** 2
    lens = (1 - 0.42 * from_middle)[..., None]   # A lens gives less light in the corners.

    total, before, pictures = 0, None, {}
    for layer in LAYERS:
        added = np.maximum(straightened(light[layer][..., :3], view, x, y), 0) * lens
        if layer == 'beam':
            added = added / np.maximum(alpha, 0.25) + red_line(view, x, y)
        else:
            added = np.where(alpha > 0.004, added / np.maximum(alpha, 0.004), 0) * np.clip(alpha / 0.03, 0, 1)
            glare = np.clip(added - 1.2, 0, 12)   # Only the brightest reflections glow a little.
            added = added + (
                blurred(glare, 1.6 * scale) * 0.05 + blurred(glare, 9 * scale) * 0.035
                + blurred(glare, 40 * scale) * 0.020)
        total = total + added
        # The color with which `screen` makes the picture with this light of the one without it
        picture = tone(total)
        color = picture if before is None else np.clip(1 - (1 - picture) / np.maximum(1 - before, 1e-3), 0, 1)
        before = picture
        opacity = alpha
        if layer == 'base':   # The shadow of the cover on the act before is black, below all light.
            opacity = alpha + (1 - alpha) * shadow(alpha, view, scale)
            color = color * alpha / np.maximum(opacity, 1e-4)
        elif layer == 'beam':   # The red light is also where the cover is not.
            opacity = np.maximum(alpha, np.clip(color.max(-1, keepdims=True), 0, 1))
            color = np.where(alpha < 1, np.clip(color / np.maximum(opacity, 1e-3), 0, 1), color)
        pictures[layer] = color, opacity
        write_png(f'{name}-{layer}.png', color, opacity)
    write_png(f'{name}-full.png', *laid_over(pictures))


def tone(light):
    """From light to the color of the screen, with the curve of the engine (site/src/home-page/engine/studio.js)"""
    curve = (light * (2.51 * light + 0.03)) / (light * (2.43 * light + 0.59) + 0.14)
    return np.clip(curve, 0, 1) ** (1 / 2.2)


def laid_over(pictures):
    """What a browser makes of the layers: the color and the alpha"""
    color, alpha = 0, 0
    for layer, (own, opacity) in pictures.items():
        opacity = opacity * AT_REST[layer]
        below = np.where(alpha > 1e-5, color / np.maximum(alpha, 1e-5), 0)
        color = (
            opacity * (1 - alpha) * own + opacity * alpha * (1 - (1 - below) * (1 - own)) + (1 - opacity) * color)
        alpha = opacity + alpha * (1 - opacity)
    return np.clip(np.where(alpha > 1e-5, color / np.maximum(alpha, 1e-5), 0), 0, 1), alpha


# ---- What is not in the render ----

def red_line(view, x, y):
    """The red light itself. At the far end it is out of focus and as wide as in the act before; towards the plate it
    gets thin and sharp. It is the same light everywhere, so it is dark where it is wide."""
    tip, widest, thinnest, glow = (168, 11.5, 1.05, 0.72) if view is TALL else (160, 16.5, 1.35, 1.0)
    near = np.abs(x - view.valley) < 150
    x = x[None, near] - view.valley

    def bell(from_center, width):
        return np.exp(-0.5 * (from_center / width) ** 2) / (width * 2.5066)

    # A point out of focus is a disk. A line of disks has the profile of a half circle, here as 48 thin lines.
    radius = (widest * np.clip((tip - y) / (tip + 34), 0, 1) ** 1.5)[:, None]
    u = np.linspace(-1, 1, 2001)
    area = np.cumsum(np.sqrt(np.maximum(1 - u * u, 0)))
    soft = np.sqrt(thinnest ** 2 + (radius * 0.42) ** 2)
    line = sum(
        bell(x - radius * 0.80 * place, soft) / 48
        for place in np.interp((np.arange(48) + 0.5) / 48 * area[-1], area, u))
    line = line + (bell(x, 5 * glow) * 0.11 + bell(x, 14 * glow) * 0.075 + bell(x, 38 * glow) * 0.06)
    ends = np.clip((view.beam_end - y) / 10, 0, 1) * smooth(-MARGIN, 46 - MARGIN, y)
    light = np.zeros((len(y), len(near)), np.float32)
    light[:, near] = line * widest * ends[:, None]
    return light[..., None] * np.array([1.0, 0.035, 0.043], np.float32) * 0.9


def shadow(alpha, view, scale):
    """How dark the cover makes what lies behind its far edge: most at the edge, and nothing 50 px away"""
    # It is so soft that one place for each 2 px is enough. The edge is above y = 150 in both views.
    x, y = np.arange(1, view.width, 2), np.arange(1 - MARGIN, 150, 2)
    places = np.ix_(((y + MARGIN) * scale).astype(int), (x * scale).astype(int))
    is_cover = blurred(alpha, max(0.5, scale))[places][..., 0] > 0.5
    edge = np.where(is_cover.any(0), y[np.argmax(is_cover, 0)], 1e9)
    away = np.stack([np.sqrt(((x[:, None] - x) ** 2 + np.maximum(0, edge - row) ** 2).min(1)) for row in y])
    away = away.astype(np.float32)
    near = np.clip(1 - away / 50, 0, 1)
    dark = 0.80 * (0.70 * near ** 1.5 * (3 - 2 * near) + 0.30 * np.exp(-(away / 7) ** 2) * near)
    # It ends below the upper end of the picture, where it would be cut.
    dark = np.clip(dark, 0, 0.94) * smooth(1 - MARGIN, 15 - MARGIN, y)[:, None]
    result = np.zeros_like(alpha)
    height = round((150 + MARGIN) * scale)
    result[:height] = enlarged(blurred(dark[..., None], 1.2), (height, alpha.shape[1]))
    return result


def smooth(a, b, x):
    t = np.clip((x - a) / (b - a), 0, 1)
    return t * t * (3 - 2 * t)


# ---- Pictures as arrays (rows, columns, channels) ----

def straightened(layer, view, x, y):
    """The picture without the swing of the camera (view.py): what it saw at these places, in px"""
    film, swing = view.film(len(x)), np.radians(view.swing)
    across, up = (x - view.valley) / view.unit / DISTANCE, (AIM - y) / view.unit / DISTANCE
    depth = np.cos(swing) + up * np.sin(swing)
    up = (up * np.cos(swing) - np.sin(swing)) / depth
    rows = sampled(layer, (film.top - up) / (film.top - film.bottom) * film.rows - 0.5)
    return np.stack([
        sampled(row, (across / far - film.left) / (film.right - film.left) * film.columns - 0.5)
        for row, far in zip(rows, depth)])


def sampled(values, places):
    """The values between the entries of the first axis, by the cubic interpolation of Catmull and Rom"""
    first = np.floor(places).astype(int)
    result = 0
    for k in (-1, 0, 1, 2):
        t = np.abs(places - first - k)
        weight = np.where(t < 1, (1.5 * t - 2.5) * t * t + 1, ((-0.5 * t + 2.5) * t - 4) * t + 2)
        weight = np.where(t < 2, weight, 0).astype(np.float32).reshape(-1, *[1] * (values.ndim - 1))
        result = result + values[np.clip(first + k, 0, len(values) - 1)] * weight
    return result


def blurred(picture, sigma):
    """A Gaussian blur. A wide one works on a smaller picture."""
    if sigma >= 4:
        even = picture[:picture.shape[0] // 2 * 2, :picture.shape[1] // 2 * 2]
        half = (even[0::2, 0::2] + even[1::2, 0::2] + even[0::2, 1::2] + even[1::2, 1::2]) / 4
        return enlarged(blurred(half, sigma / 2), picture.shape[:2])
    reach = max(1, int(sigma * 3))
    weights = np.exp(-0.5 * (np.arange(-reach, reach + 1) / sigma) ** 2)
    weights = (weights / weights.sum()).astype(np.float32)
    for _ in range(2):   # along the columns, then along the rows
        padded = np.pad(picture, ((reach, reach), (0, 0), (0, 0)), 'edge')
        picture = sum(weight * padded[i:i + len(picture)] for i, weight in enumerate(weights)).swapaxes(0, 1)
    return picture


def enlarged(picture, size):
    """The picture in a larger size (rows, columns), by linear interpolation"""
    for length in reversed(size):   # the columns first
        picture = picture.swapaxes(0, 1)
        places = np.clip((np.arange(length) + 0.5) * len(picture) / length - 0.5, 0, len(picture) - 1)
        first = places.astype(int)
        part = (places - first)[:, None, None]
        after = np.minimum(first + 1, len(picture) - 1)
        picture = picture[first] * (1 - part) + picture[after] * part
    return picture


# ---- Files ----

def read_layers(path):
    """The layers of an OpenEXR file by name"""
    file, layers = oiio.ImageInput.open(path), {}
    while file.seek_subimage(len(layers), 0):
        layers[file.spec().getattribute('oiio:subimagename')] = file.read_image(oiio.FLOAT)
    file.close()
    return layers


def write_png(path, color, alpha, kind='uint16'):
    picture = np.clip(np.concatenate([color, alpha], -1), 0, 1) * np.iinfo(kind).max + 0.5
    spec = oiio.ImageSpec(picture.shape[1], picture.shape[0], 4, kind)
    spec.attribute('oiio:UnassociatedAlpha', 1)   # The colors are not multiplied by the alpha.
    file = oiio.ImageOutput.create(path)
    if not (file.open(path, spec) and file.write_image(np.ascontiguousarray(picture.astype(kind)))):
        raise OSError(file.geterror())
    file.close()


if __name__ == '__main__':
    main()
