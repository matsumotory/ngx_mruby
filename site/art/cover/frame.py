"""Renders a metal frame, gold or steel, for the plates that lie on the cover, or a silver plate for data.

    blender -b --factory-startup -P frame.py -- KIND SAMPLES FILE.exr

Writes FILE.exr, the light, and FILE.png: a plate of 120 x 120 px from straight above, with three pixels for a px, no
shadow, and nothing around it. The page stretches it with border-image, but not its corners of 40 px, so the bolts are
in them. Reads the paints of site/art/lib/materials.py.

The silver plate (data) is brushed from left to right. Its lines would get thick if the page stretched them from top to
bottom, so it repeats the middle of this plate there: `border-image-repeat: stretch round`.
"""
import math
import os
import sys

import bpy
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'lib')]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
import materials as mt  # noqa: E402
import parts  # noqa: E402
from field import cells, ease, rounded_box  # noqa: E402
from grade import read_layers, smooth, tone, write_png  # noqa: E402

PX = 0.1             # a px in the unit of the scene
HALF = 60 * PX       # of the plate
PIXELS = 1080        # of the render. Three by three of them become one of the picture.
# In px: the width and the height of the frame, and how wide its outer and its inner slope are. `light` is the strength
# of the lamps around it, `sweep` that of the three that shine from the left above. The light of these fades from the
# left to the right and, between the two heights `fades`, from the upper edge down.
KINDS = {
    'gold': {
        'width': 6.4, 'height': 3.4, 'outer': 1.8, 'inner': 1.6,
        'light': 1.0, 'sweep': (34, 22, 1.5), 'fades': (41, 78)},
    'steel': {
        'width': 3.6, 'height': 2.2, 'outer': 1.1, 'inner': 1.0,
        'light': 0.75, 'sweep': (9, 6, 1.0), 'fades': (41, 78)},
    'data': {
        'width': 3.0, 'height': 1.7, 'outer': 1.1, 'inner': 0.9,
        'light': 0.8, 'sweep': (7, 5, 0.5), 'fades': (3, 39)},
}


def main():
    kind, samples, path = sys.argv[sys.argv.index('--') + 1:]
    numbers, scene = KINDS[kind], parts.new_scene()
    if kind == 'data':
        # The plate has its own lamps, because it is as bright everywhere.
        frame, plate = bpy.data.collections.new('frame'), bpy.data.collections.new('plate')
        add_plate(numbers, polished(), brushed(), frame=frame, plate=plate)
        add_rivets(gold(), frame)
        add_lamps(numbers['light'], numbers['sweep'], only=[frame])
        add_even_light(plate)
    else:
        metal = gold() if kind == 'gold' else steel()
        black = matte((0.0030, 0.0036, 0.0050), 0.55, reflection=0.16)
        add_plate(numbers, metal, black, has_groove=kind == 'gold')
        if kind == 'gold':
            add_bolts(metal)
        add_lamps(numbers['light'], numbers['sweep'])
    parts.add_sky(scene, 0.02)

    camera = bpy.data.cameras.new('camera')
    camera.type, camera.ortho_scale = 'ORTHO', 2 * HALF
    scene.camera = parts.add_object('camera', camera)
    scene.camera.location.z = 40
    scene.render.resolution_x = scene.render.resolution_y = PIXELS
    scene.cycles.samples, scene.cycles.use_adaptive_sampling, scene.cycles.max_bounces = int(samples), False, 6
    parts.save_layers(scene, path, ('base', 'sweep'), denoise=False)
    bpy.ops.render.render()
    write_png(f'{os.path.splitext(path)[0]}.png', *finished(read_layers(path), kind), 'uint8')


def gold():
    """The paint of the ring around the ruby (`decal` in materials.py), without its grains"""
    numbers = {**mt.tuned('gold', 'midnight', 'decal'), 'flake': 0.0, 'rough': 0.24}
    return mt.paint('gold', 'midnight', scale=parts.SCALE, edge=None, **numbers)


def steel():
    material, g = mt.material('steel')
    uneven = g.lerp(0.85, 1.12, g.noise(g.position, 9.0, 3.0, 0.6))
    g.surface(g.principled(base_color=g.scale((0.255, 0.252, 0.250), uneven), metallic=1.0, roughness=0.31))
    return material


def polished():
    material, g = mt.material('polished')
    g.surface(g.principled(base_color=(0.80, 0.805, 0.81), metallic=1.0, roughness=0.17))
    return material


def brushed():
    """The aluminum of the letters on the cover (brushed() in scene.py), here with its strokes along x. They are so long
    that one does not see where the page begins to stretch them, and so thin that no row stands out when it repeats."""
    material, g = mt.material('brushed')
    x, y = g.position.x, g.position.y
    fine = g.noise(g.pack(x * 0.06, y * 13.0, 7.0), 1.0, 1.0, 0.5)
    middle = g.noise(g.pack(x * 0.04, y * 6.0, 1.0), 1.0, 2.0, 0.6)
    bright = g.clamp((middle * 0.5 + fine * 0.5 - 0.5) * 2.4 + 0.5)
    uneven = g.pack(0.0, (fine - 0.5) * 0.20 + (middle - 0.5) * 0.10, 0.0)
    g.surface(g.principled(
        base_color=g.scale((0.94, 0.945, 0.94), g.lerp(0.66, 1.04, bright)), metallic=1.0,
        roughness=g.lerp(0.25, 0.36, fine), normal=g.norm(g.normal + uneven),
        anisotropic=0.92, tangent=(0.0, 1.0, 0.0)))
    return material


def matte(color, roughness, metallic=0.0, reflection=0.5):
    material, g = mt.material('matte')
    g.surface(g.principled(
        base_color=color, metallic=metallic, roughness=roughness, specular_ior_level=reflection))
    return material


def add_plate(kind, metal, filling, has_groove=False, frame=None, plate=None):
    """The frame as a height over the plate, and the plate inside of it. Each can be in a collection of its own."""
    width, height, outer, inner = (kind[name] * PX for name in ('width', 'height', 'outer', 'inner'))
    lines = np.arange(-HALF - 0.05, HALF + 0.07, 0.02)
    x, y = np.meshgrid(lines, lines)
    inside = -rounded_box(x, y, HALF, HALF, 3 * PX)   # from the edge of the plate
    # The outer slope shows the light from above on the left as one line. Its end is a little round.
    bend = 0.035
    slope = bend * (np.logaddexp(0, -(inside - outer) / bend) - np.logaddexp(0, -(width - outer) / bend))
    z = height - math.tan(math.radians(32)) * slope
    z = z - 0.03 * np.clip((inside - outer) / (width - inner - outer), 0, 1)
    z = z - (height - 0.03) * ease(width - inner, width, inside)
    if has_groove:   # as the ring around the ruby has one
        z = z - 0.014 * np.clip(1 - (np.abs(inside - (width - inner - 0.085)) / 0.04) ** 2, 0, 1)
    faces, inside = cells(x.shape), inside[:-1, :-1]
    parts.add_mesh(
        'frame', np.stack([x, y, z], -1).reshape(-1, 3), faces[(inside > 0) & (inside < width + 0.05)], metal,
        group=frame)
    parts.add_mesh(
        'plate', np.stack([x, y, 0 * z], -1).reshape(-1, 3), faces[inside > width - 0.1], filling, group=plate)


def add_bolts(metal):
    """The same bolts as on the cover, in each corner. Their heads are a little domed, so they reflect a gradient."""
    size, thick = 21.5 / 2 * PX * math.cos(math.pi / 6), 0.10
    brass = matte((0.080, 0.056, 0.0208), 0.42, metallic=1.0)   # so dark that the hexagon stands out
    radius = size * 1.24
    profile = [(radius, 0), (radius, thick - 0.085), (radius - 0.010, thick - 0.066), (radius - 0.03, thick - 0.055)]
    below = parts.washer([*profile, (size * 0.8, thick)], 144)
    dome = [(part, 0.17 / 2 * (0.94 ** 2 - part ** 2)) for part in (0.94, 0.82, 0.66, 0.48, 0.28, 0.10)]
    points, faces = parts.hexagon_head(size, 0.46, flat=0.90, chamfer=30, top=dome)
    head = [(x, y, z + thick) for x, y, z in points], faces
    away = HALF - 21.8 * PX
    for x, y, turn in ((-1, 1, 0.30), (1, 1, 0.12), (-1, -1, 0.74), (1, -1, 0.47)):
        parts.add_mesh('washer', *below, brass, 26).location = (x * away, y * away, 0)
        bolt = parts.add_mesh('bolt', *head, metal, 26)
        bolt.location, bolt.rotation_euler.z = (x * away, y * away, 0), turn


def add_rivets(metal, group):
    """A small round head in each corner, with a thin gap around it"""
    size, away = 4.3 * PX, HALF - 12 * PX
    gap = parts.washer([(size * 1.16, 0.004), (size * 0.9, 0.004)], 96)
    dome = [(size * math.cos(a), size * 0.50 * math.sin(a)) for a in np.linspace(0, 1.45, 16)]
    head = parts.washer([(size, 0), *dome], 96)
    dark = matte((0.012, 0.012, 0.013), 0.5)
    for x, y in ((-1, 1), (1, 1), (-1, -1), (1, -1)):
        for shape, material in ((gap, dark), (head, metal)):
            parts.add_mesh('rivet', *shape, material, 60, group).location = (x * away, y * away, 0)


def add_even_light(plate):
    """A lamp above that is larger than what the silver shows, a little weaker at its right, and a weak light from the
    left above"""
    def shade(g, s, t):
        return g.lerp(1.20, 0.82, g.smooth(-0.10, 0.12, s))

    for group, height, strength in (('base', 16, 0.62), ('sweep', 17, 0.12)):
        parts.add_lamp(group, (0, 0, height), (0, 0, 0), (1, 0, 0), (24, 24), strength, shade=shade, only=[plate])


def add_lamps(light, sweep, only=()):
    across, up = (1, 0, 0), (0, 1, 0)
    for center, towards, along, half, strength in (
            ((-5, 4, 15), (-2, 1, 0), across, (8, 6), 0.85), ((-20, 4, 12), (0, 0, 0), up, (9, 2.0), 4.6),
            ((-3, 21, 11), (0, 0, 0), across, (12, 2.0), 4.6), ((18, -9, 14), (0, 0, 0), up, (7, 3), 1.7),
            ((3, -19, 11), (0, 0, 0), across, (9, 1.6), 2.6), ((19, 1, 11.5), (0, 0, 0), up, (12, 1.8), 2.2)):
        parts.add_lamp('base', center, towards, along, half, strength * light, soft=(0.5, 0.5), only=only)
    for center, towards, along, half, strength in (
            ((-3, 18, 9.0), (-1, 4, 0), across, (13, 1.7), sweep[0]),
            ((-18, 3, 9.0), (-4, 1, 0), up, (13, 1.5), sweep[1]),
            ((-7, 8, 15), (-3, 3, 0), across, (5, 3.5), sweep[2])):
        parts.add_lamp('sweep', center, towards, along, half, strength, soft=(0.5, 0.5), only=only)


def finished(light, kind):
    """The picture, as its color and its alpha"""
    # The sweep fades in the middle third, which the page stretches. On a plate it then starts at the upper left corner
    # and goes along both edges.
    px = (np.arange(PIXELS) + 0.5) / PIXELS * 120
    across, down = 1 - 0.90 * smooth(41, 74, px), 1 - 0.82 * smooth(*KINDS[kind]['fades'], px)
    alpha = np.clip(light['alpha'], 0, 1)
    seen = light['base'][..., :3] + light['sweep'][..., :3] * (across[None, :] * down[:, None])[..., None]
    color = tone(np.where(alpha > 0.004, seen / np.maximum(alpha, 0.004), 0))
    # Dark surfaces are a little blue, as the plates of the page are.
    dark = 1 - smooth(0.14, 0.24, color.max(-1, keepdims=True))
    color = color * (1 - dark + dark * np.array([0.84, 0.93, 1.09]) * 0.96)
    size = PIXELS // 3
    small = np.concatenate([color * alpha, alpha], -1).reshape(size, 3, size, 3, 4).mean((1, 3))
    if kind == 'data':   # The rows that the page repeats have the same edges, or each repetition would show there.
        away = np.abs((np.arange(size) + 0.5) / 3 - 60)
        same = ((away > 56.4) * (1 - smooth(20, 32, away))[:, None])[..., None]
        small = small * (1 - same) + small[away < 20].mean(0) * same
    alpha = small[..., 3:]
    return np.where(alpha > 0, small[..., :3] / np.maximum(alpha, 1e-4), 0), alpha


if __name__ == '__main__':
    main()
