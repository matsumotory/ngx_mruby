"""From light to the colors of the page, a blur, and files of pictures. Blender has all that this needs."""
import numpy as np
import OpenImageIO as oiio


def tone(light):
    """From light to the color of the screen, with the curve of all pictures of the engine"""
    curve = (light * (2.51 * light + 0.03)) / (light * (2.43 * light + 0.59) + 0.14)
    return np.clip(curve, 0, 1) ** (1 / 2.2)


def smooth(a, b, x):
    t = np.clip((x - a) / (b - a), 0, 1)
    return t * t * (3 - 2 * t)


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
