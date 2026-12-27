"""Renders the glass tube of the page, in which a reader writes: the tubes of the second act, lying from left to right.

    blender -b --factory-startup -P tube.py -- SAMPLES FILE.exr

Writes FILE.exr, the light, and FILE.png: 160 x 64 px from straight above, with three pixels for a px. The page
stretches it with border-image, but not the 40 px at each end, so the fittings are in them. The jewel (jewel.py) lies
on the right end, 28 px from it. Reads the paints of site/art/lib/materials.py.
"""
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Matrix

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, '..', 'cover'), os.path.join(HERE, '..', 'lib')]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
import materials as mt  # noqa: E402
import parts  # noqa: E402
from grade import blurred, read_layers, smooth, tone, write_png  # noqa: E402

PX = 0.1                  # a px in the unit of the scene
WIDTH, HEIGHT = 160, 64   # px of the picture
END = 40                  # px at each end that the page does not stretch
FINER = 9                 # pixels of the render for a px. Three by three of them become one of the picture.
GLASS = 25                # px: the radius of the tube. The fittings have 28.


def main():
    samples, path = sys.argv[sys.argv.index('--') + 1:]
    scene = parts.new_scene()
    metal, glass = bpy.data.collections.new('metal'), bpy.data.collections.new('glass')
    add_fittings(metal)
    add_glass(glass)
    add_lamps(metal, glass)
    parts.add_sky(scene, 0.012)

    camera = bpy.data.cameras.new('camera')
    camera.type, camera.ortho_scale = 'ORTHO', WIDTH * PX
    scene.camera = parts.add_object('camera', camera)
    scene.camera.location.z = 40
    scene.render.resolution_x, scene.render.resolution_y = WIDTH * FINER, HEIGHT * FINER
    scene.cycles.samples, scene.cycles.use_adaptive_sampling, scene.cycles.max_bounces = int(samples), False, 6
    parts.save_layers(scene, path, ('base',), denoise=False)
    bpy.ops.render.render()
    write_png(f'{os.path.splitext(path)[0]}.png', *finished(read_layers(path)), 'uint8')


def add_part(shape, at, way, material, group, turn=0.0, sharp=None):
    """A part around the axis of the tube, `at` px from the left edge. `way` is 1 if its z goes to the right."""
    points, faces = shape
    part = parts.add_mesh('part', np.array(points) * PX, faces, material, sharp, group)
    lying = Matrix.Rotation(way * math.pi / 2, 4, 'Y') @ Matrix.Rotation(way * turn, 4, 'Z')
    part.matrix_world = Matrix.Translation(((at - WIDTH / 2) * PX, 0, 0)) @ lying


def turned(profile):
    return parts.turned([[place] * 256 for place in profile])


def add_fittings(metal):
    """At the left end, those of the second act (fitting() in site/src/home-page/inside/solids.js), but shorter: a gold
    nut, a black seal and a gold lip. At the right end, under the jewel, a round cap."""
    satin, bright = gold(0.25), gold(0.17)
    rubber, g = mt.material('rubber')
    g.surface(g.principled(base_color=(0.012, 0.012, 0.013), roughness=0.42))
    half = parts.hexagon_head(24.6, 4.7, flat=0.98, chamfer=14)
    for way in (-1, 1):
        add_part(half, 4.7, way, satin, metal, turn=0.26, sharp=24)
    add_part(turned([(20, 0), (25.4, 0), (25.4, 3), (20, 3)]), 9.0, 1, rubber, metal, sharp=30)
    lip = [(20, 0), (26.0, 0), (27.3, 0.5), (27.9, 1.5), (28, 2.9), (27.8, 4.2), (27.1, 5.3), (25.4, 5.9), (24, 5.9)]
    add_part(turned(lip), 11.2, 1, bright, metal, sharp=60)
    dome = [(27 * math.cos(a), 1 + 26 * math.sin(a)) for a in np.linspace(0.1, 1.57, 24)]
    add_part(turned([(24, 0), (26.2, 0), (27, 0.8), *dome]), WIDTH - 28, 1, satin, metal)


def gold(rough):
    numbers = {**mt.tuned('gold', 'midnight', 'decal'), 'flake': 0.0, 'rough': rough}
    return mt.paint('gold', 'midnight', scale=parts.SCALE, edge=None, **numbers)


def add_glass(group):
    """Dark glass: what stands behind it shows a little, and less where one looks at it aslant."""
    glass, g = mt.material('glass')
    facing = g.abs(g.dot(g.normal, g.incoming))
    clear = g.math('POWER', 0.40, 1.0 / g.max(facing, 0.2))
    body = g.shader('ShaderNodeBsdfTransparent', {'Color': g.pack(clear, clear, clear)})
    gloss = g.shader('ShaderNodeBsdfAnisotropic', {'Color': (1, 1, 1), 'Roughness': 0.03})
    # A lamp that the glass shows in itself would be a faint line behind the words.
    is_first = g.math('LESS_THAN', g.ray('Glossy Depth'), 0.5)
    g.surface(g.mix_shader(body, gloss, (0.045 + 0.955 * (1.0 - facing) ** 4.6) * is_first))
    add_part(turned([(GLASS, z) for z in np.linspace(0, WIDTH - 42, 9)]), 14, 1, glass, group)


def add_lamps(metal, glass):
    """All of them are long and lie along the tube, so each draws a line on it."""
    def lamp(angle, distance, half, strength, soft, group):
        """`angle` in degrees from the reader, up in the picture"""
        center = 0, distance * math.sin(math.radians(angle)), distance * math.cos(math.radians(angle))
        parts.add_lamp('base', center, (0, 0, 0), (1, 0, 0), (30, half), strength, soft=(0, soft), only=[group])

    for angle, half, strength in (
            (90, 3.4, 1.7), (50, 1.6, 5), (14, 3.4, 0.9), (-30, 3.2, 0.62), (-66, 1.3, 3), (-98, 1, 4)):
        lamp(angle, 20, half, strength, 0.7, metal)
    # The glass shows a lamp at half of its angle: a thin white line above and a weak one below, each with a soft side
    # towards the middle, and the two edges.
    for height, half, strength, soft in (
            (0.790, 1.8, 30, 0.5), (0.715, 5.4, 1.7, 0.9), (0.994, 1.8, 1.3, 0.8),
            (-0.785, 1.5, 4.0, 0.7), (-0.745, 4.0, 0.45, 1.0), (-0.994, 1.8, 0.8, 0.8)):
        lamp(math.degrees(2 * math.asin(height)), 30, half, strength, soft, glass)


def finished(light):
    """The picture, as its color and its alpha"""
    alpha = np.clip(light['alpha'], 0, 1)
    color = tone(np.where(alpha > 0.004, light['base'][..., :3] / np.maximum(alpha, 0.004), 0))
    rows, columns = HEIGHT * FINER // 3, WIDTH * FINER // 3
    picture = np.concatenate([color * alpha, alpha], -1).reshape(rows, 3, columns, 3, 4).mean((1, 3))
    # The part that the page stretches is the same from its left to its right.
    px = np.abs((np.arange(columns) + 0.5) / 3 - WIDTH / 2)
    same = 1 - smooth(WIDTH / 2 - END, WIDTH / 2 - END + 8, px)[None, :, None]
    picture = picture * (1 - same) + picture[:, px < WIDTH / 2 - END].mean(1, keepdims=True) * same
    alpha = picture[..., 3:]
    # Its shadow falls to the right and down, and ends in the 4 px below it. It does not make the glass less clear.
    right, down = 2, 5   # pixels
    behind = np.pad(alpha, ((down, 0), (right, 0), (0, 0)))[:rows, :columns]
    dark = blurred(behind, 3) * 0.75 * smooth(0, 4, rows - 1 - np.arange(rows))[:, None, None]
    whole = alpha + (1 - alpha) ** 2 * dark
    return np.where(whole > 0, picture[..., :3] / np.maximum(whole, 1e-4), 0), whole


if __name__ == '__main__':
    main()
