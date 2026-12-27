"""Renders the samples of the three paints on the home page: a round button in each of them, in a gold ring.

    blender -b --factory-startup -P samples.py -- LIGHT_PATHS FILE.png

They stand in the studio of the engine (engine/blender/), under the same lamps and in the same paints, seen from the
same side and developed with the same curve. Lengths are px of the page. The picture has three pixels for one of them
and a margin around the samples, for their shadow. x is to the right, y up, z towards the reader. Reads WORK_DIR as
engine/blender/render.py does.
"""
import json
import os
import sys

import bpy
import numpy as np
from mathutils import Matrix, Vector

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, '..', *folder) for folder in (['engine', 'blender'], ['lib'])]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
import look  # noqa: E402
import materials as mt  # noqa: E402
import parts  # noqa: E402
import scene as studio  # noqa: E402
from grade import blurred, read_layers, smooth, tone, write_png  # noqa: E402

SCHEMES = ('midnight', 'gunmetal', 'candy')
PX = 1 / 241                     # a px in the unit of the engine, in a window that is 900 px high
WIDTH, HEIGHT, STEP, MARGIN = 156, 52, 52, 40
FINER = 6                        # pixels of the render for a px. Two by two of them become one of the picture.
PLACE = (-3.5, -0.4, 0.06)       # beside the engine, where its lamps draw a line of light on them
GROUPS = (*(lamp['name'] for lamp in look.LAMPS), 'wall', 'sky')
eye = Matrix.Rotation(-0.35, 4, 'Y') @ Matrix.Rotation(0.055, 4, 'X')   # as for the engine (compose() in camera.js)


def main():
    paths, file = sys.argv[sys.argv.index('--') + 1:]
    scene, place = parts.new_scene(), studio.UPRIGHT @ Matrix.Translation(PLACE)
    for number, scheme in enumerate(SCHEMES):
        add_sample(scheme, middle(number))
    things = list(scene.collection.objects)
    for thing in things:
        thing.matrix_world = place @ thing.matrix_world
    light_studio(things)
    add_camera(scene, place)
    cycles = scene.cycles
    cycles.samples, cycles.use_adaptive_sampling, cycles.max_bounces = int(paths), False, 14
    cycles.diffuse_bounces, cycles.glossy_bounces, cycles.sample_clamp_indirect, cycles.blur_glossy = 2, 5, 6.0, 0.6
    layers = f'{os.path.splitext(file)[0]}.exr'
    parts.save_layers(scene, layers, GROUPS, denoise=True)
    bpy.ops.render.render()
    write_png(file, *finished(read_layers(layers)), 'uint8')


# ---- What stands there ----

def middle(number):
    """The place on the ground that the picture shows in the middle of a sample"""
    right, up = eye.col[0].xyz, eye.col[1].xyz
    x, y = np.linalg.solve([[right.x, right.y], [up.x, up.y]], [(number + 0.5) * STEP - WIDTH / 2, 0])
    return Vector((x, y, 0))


def rounded(profile, by):
    """Takes the corners off a profile, so that each edge shows a line of light."""
    points = [profile[0]]
    for before, corner, after in zip(profile, profile[1:], profile[2:]):
        b, c, a = map(np.array, (before, corner, after))
        into, out = c - b, a - c
        start, end = (c + way / max(np.linalg.norm(way), 1e-6) * min(by, np.linalg.norm(way) * 0.45) for way in (-into, out))
        points += [tuple((1 - t) ** 2 * start + 2 * t * (1 - t) * c + t ** 2 * end) for t in (0, 0.25, 0.5, 0.75, 1)]
    return [*points, profile[-1]]


def add_sample(scheme, place):
    def paint(name, tag='', **over):
        """That of the engine (paint_of() in engine/blender/render.py)"""
        own = f'{scheme}/{name}'
        numbers = {**mt.tuned(name, scheme, tag), **over}
        numbers['shade'] = numbers.get('shade', 1.0) * look.DARKER.get(own, 1.0)
        return mt.paint(name, scheme, tag=tag, edge=None, sparkle=look.SPARKLE, double=look.DOUBLE if name == 'armor' else 0.0,
                        body=look.BODY.get(own, look.BODY.get(name, look.BODY[None])), **numbers)

    def turned(profile, material, segments=160, sharp=40, end=None):
        points, faces = parts.turned(profile(segments), end=end)
        parts.add_mesh('part', np.array(points) * PX, faces, material, sharp).matrix_world = Matrix.Translation(place * PX)

    # The ring has sixty grooves, and stands around a bright lip.
    grooves = [(19, -3, 0), (19.6, -2.2, 0.7), (19.6, 3.4, 0.7), (19, 4.2, 0), (16, 4.4, 0)]
    turned(lambda n: [[(radius - deep * (i % 6 < 3), z) for i in range(n)] for radius, z, deep in grooves], paint('gold', scheme), 360, 28, 'cap')
    turned(lambda n: [[step] * n for step in rounded([(18, 4), (18, 6.4), (15.4, 6.4), (15.4, 1)], 0.9)], paint('gold', f'bright-{scheme}', rough=0.13))
    dark, g = mt.material('dark')
    g.surface(g.principled(base_color=(0.003, 0.003, 0.004), roughness=0.6, specular_ior_level=0.5))
    turned(lambda n: [[step] * n for step in rounded([(15.3, 2), (15.3, 4.9), (13.5, 4.9), (13.5, 1)], 0.5)], dark)
    dome = [(radius, 7.6 + 2.2 * (1 - (radius / 12) ** 2)) for radius in (12, 10.6, 9, 7, 5, 3, 1)]
    turned(lambda n: [[step] * n for step in [(13, 0), (13, 5.8), (12.7, 6.9), *dome]], paint('armor'), end='cap')


def light_studio(things):
    """The lamps, the wall and the floor of the photograph, which only show in what is here"""
    with open(mt.work('studio.json'), encoding='utf-8') as file:
        numbers = json.load(file)
    gold = [thing for thing in things if thing.data.materials[0].name.startswith('gold')]
    studio.lamps({'engine': things, 'gear': things[:1], 'rest': things, 'lower': things[:1], 'ring': gold})
    studio.sky()
    for thing in (studio.wall(numbers['views']['see-pc']['band']), studio.floor(numbers['floor'])):
        thing.visible_camera = False


# ---- The camera and the picture ----

def add_camera(scene, place):
    camera = bpy.data.cameras.new('camera')
    camera.type, camera.ortho_scale, camera.sensor_fit, camera.clip_start = 'ORTHO', (WIDTH + 2 * MARGIN) * PX, 'HORIZONTAL', 0.01
    scene.camera = parts.add_object('camera', camera)
    scene.camera.matrix_world = place @ eye @ Matrix.Translation((0, 0, 4))
    scene.render.resolution_x, scene.render.resolution_y = (WIDTH + 2 * MARGIN) * FINER, (HEIGHT + 2 * MARGIN) * FINER


def finished(light):
    """The picture as its color and its alpha, on its own shadow"""
    alpha = np.clip(light['alpha'], 0, 1)
    color = tone(np.where(alpha > 0.004, sum(np.maximum(light[group][..., :3], 0) for group in GROUPS) / np.maximum(alpha, 0.004), 0))
    rows, columns = alpha.shape[0] // 2, alpha.shape[1] // 2
    small = np.concatenate([color * alpha, alpha], -1).reshape(rows, 2, columns, 2, 4).mean((1, 3))
    alpha, right, down = small[..., 3:], 12, 30
    behind = np.pad(alpha, ((down, 0), (right, 0), (0, 0)))[:rows, :columns]
    dark = np.maximum(blurred(behind, 16) * 0.72, blurred(behind, 5) * 0.35)
    edge = smooth(0, MARGIN * 3 * 0.8, np.minimum(np.arange(rows), rows - 1 - np.arange(rows)))[:, None, None]
    whole = alpha + (1 - alpha) * dark * edge
    return np.where(whole > 0, np.clip(small[..., :3] / np.maximum(whole, 1e-4), 0, 1), 0), whole


if __name__ == '__main__':
    main()
