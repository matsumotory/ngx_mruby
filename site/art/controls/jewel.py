"""Renders the jewel of the page, a button and a lamp: the ruby of the engine in its gold ring, seen from the front.

    blender -b --factory-startup -P jewel.py -- SAMPLES FILE.exr

Writes FILE.exr, the light, and two pictures of 64 x 64 px with three pixels for a px, FILE-on.png and FILE-off.png.
Only the light in the stone and its reflection in the ring differ. Reads WORK_DIR/facets.json, the planes of the stone
from site/src/home-page/engine/ruby.js, and the paints of site/art/lib/materials.py. The stone and what shows in it are
those of the photographs (site/art/engine/blender/scene.py), so the coordinates are those of the engine, too: x to the
right, y up, z towards the reader.
"""
import functools
import itertools
import json
import math
import os
import sys

import bpy
import numpy as np
from mathutils import Matrix, Vector

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, '..', *folder) for folder in (['engine', 'blender'], ['cover'], ['lib'])]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
import materials as mt  # noqa: E402
import parts  # noqa: E402
import scene as studio  # noqa: E402
from grade import read_layers, tone, write_png  # noqa: E402

RADIUS = 0.212       # of the stone, in the unit of the engine (RUBY in engine.js)
PX = RADIUS / 20     # The stone is 40 px wide, and the ring 56 px.
SIZE, FINER = 64, 9  # px of the picture, and pixels of the render for a px. Three by three become one of the picture.

# The ring as [radius, height], in radii of the stone. It is the one of the engine (RING in decals.js) with a narrower
# band, because it has no words.
RIM = [
    (1.400, 0.10), (1.400, 0.380), (1.391, 0.408), (1.376, 0.424), (1.362, 0.428), (1.350, 0.426), (1.342, 0.418),
    (1.338, 0.398)]
BAND = [(1.338, 0.404), (1.322, 0.408), (1.255, 0.422), (1.190, 0.432), (1.176, 0.430)]
LIP = [
    (1.176, 0.416), (1.174, 0.444), (1.166, 0.454), (1.150, 0.457), (1.134, 0.450), (1.120, 0.430), (1.106, 0.385),
    (1.080, 0.240), (1.080, 0.0)]
SEAT = [(1.09, 0.10), (1.05, -0.05), (0.7, -0.6), (0.0001, -1.0)]
CLAW = [
    (0.060, -0.14), (0.060, 0.015), (0.056, 0.037), (0.046, 0.052), (0.030, 0.064), (0.015, 0.068), (0.0001, 0.0695)]

# How strongly each facet of the point shines, counted counterclockwise from the right: the eight wide ones, and the
# two slim ones beside each. They differ, or the light in the stone would be a regular star.
SHINE = [
    (1.0, 0.2, 0.45, 0.15, 0.7, 0.25, 0.9, 0.3), (0.0, 0.5, 0.0, 0.3, 0.0, 0.6, 0.0, 0.2),
    (0.4, 0.0, 0.6, 0.0, 0.3, 0.0, 0.4, 0.0)]
# The strength of each group of lights
STATES = {
    'on': {'lamps': 1, 'sweep': 1, 'window': 1, 'room': 0.25, 'lamp': 1.6, 'cup': 0.3, 'fire': 0.12},
    'off': {'lamps': 1, 'sweep': 1, 'window': 1, 'room': 0.17},
}
GROUPS = ('lamps', 'sweep', 'window', 'room', 'lamp', 'cup', 'fire')


def main():
    samples, path = sys.argv[sys.argv.index('--') + 1:]
    scene = parts.new_scene()
    metal = add_ring()
    # Set by hand, so not quite straight. That also takes the symmetry out of what shows in it.
    lean = Matrix.Rotation(math.radians(-6), 4, 'X') @ Matrix.Rotation(math.radians(5), 4, 'Y')
    stone = studio.add('stone', stone_mesh(), lean @ Matrix.Rotation(math.radians(11), 4, 'Z'))
    studio.ruby(stone, (0, 0, 0), RADIUS, {'back': Vector((0.2, -0.3, 0.93)).normalized()}, metal)
    add_lamps(metal, stone)
    parts.add_sky(scene, 0.02)
    scene.world.lightgroup = 'lamps'

    camera = bpy.data.cameras.new('camera')
    camera.type, camera.ortho_scale, camera.clip_start = 'ORTHO', SIZE * PX, 0.01
    scene.camera = parts.add_object('camera', camera)
    scene.camera.matrix_world = studio.UPRIGHT @ Matrix.Translation((0, 0, 3))
    scene.render.resolution_x = scene.render.resolution_y = SIZE * FINER
    cycles = scene.cycles
    cycles.samples, cycles.use_adaptive_sampling = int(samples), False
    # As in engine/blender/render.py: light goes through many facets, but hardly from metal to metal.
    cycles.max_bounces, cycles.transmission_bounces, cycles.transparent_max_bounces = 14, 14, 24
    cycles.diffuse_bounces, cycles.glossy_bounces = 2, 5
    cycles.caustics_reflective = cycles.caustics_refractive = False
    cycles.sample_clamp_indirect, cycles.blur_glossy = 6.0, 0.4
    parts.save_layers(scene, path, GROUPS, denoise=True)
    bpy.ops.render.render()
    light = read_layers(path)
    for state, strengths in STATES.items():
        write_png(f'{os.path.splitext(path)[0]}-{state}.png', *finished(light, strengths), 'uint8')


def stone_mesh():
    """The solid inside of all planes. Its corners are where three of them meet, and a facet has all on its plane."""
    with open(mt.work('facets.json'), encoding='utf-8') as file:
        planes = np.array(json.load(file))
    normals, distances, corners = planes[:, :3], planes[:, 3], []
    for three in map(list, itertools.combinations(range(len(planes)), 3)):
        if abs(np.linalg.det(normals[three])) > 1e-6:
            corner = np.linalg.solve(normals[three], distances[three])
            is_new = all(np.abs(corner - other).max() > 1e-4 for other in corners)
            if is_new and (normals @ corner < distances + 1e-6).all():
                corners.append(corner)
    corners, faces = np.array(corners), []
    for normal, distance in zip(normals, distances):
        on_plane = np.flatnonzero(np.abs(corners @ normal - distance) < 1e-4)
        away = corners[on_plane] - corners[on_plane].mean(0)
        turn = np.arctan2(away @ np.cross(normal, away[0]), away @ away[0])
        faces.append(on_plane[np.argsort(turn)].tolist())
    mesh = studio.mesh_of('stone', (corners * RADIUS).tolist(), faces)

    # The light is strongest at the point, so the stone is brightest in its middle. After the table, facets() has five
    # facets for each side: two in front, then the wide one and the slim ones of the point.
    light = [0.0] * len(mesh.loops)
    for number, face in enumerate(mesh.polygons):
        side, kind = divmod(number - 1, 5)
        if number and kind >= 2:
            for loop in face.loop_indices:
                x, y, _ = corners[mesh.loops[loop].vertex_index]
                light[loop] = SHINE[kind - 2][side] * (0.05 + 5 * max(0, 1 - math.hypot(x, y) / 0.6) ** 2)
    mesh.attributes.new('lamp', 'FLOAT', 'CORNER').data.foreach_set('value', light)
    return mesh


def add_ring():
    """The ring, the dark seat below the stone, and the eight claws that hold it"""
    satin, bright = gold('decal', 0.27, spin=((0, 0, 0), (0, 1, 0))), gold('', 0.17)
    black, g = mt.material('black')
    g.surface(g.principled(base_color=(0.012, 0.010, 0.010), roughness=0.35))

    def add(profile, material, segments, matrix=None):
        mesh = studio.turned('metal', [(radius * RADIUS, z * RADIUS) for radius, z in profile], segments)
        mesh.materials.append(material)
        part = studio.add('metal', mesh, matrix)
        part.visible_transmission = False   # The stone shows a room that only it sees.
        return part

    ring = [add(*part, 360) for part in ((RIM, bright), (BAND, satin), (LIP, bright), (SEAT, black))]
    place = Matrix.Translation((1.035 * RADIUS, 0, 0.20 * RADIUS)) @ Matrix.Rotation(-0.35, 4, 'Y')
    return ring + [
        add(CLAW, bright, 32, Matrix.Rotation((side + 0.5) * math.tau / 8, 4, 'Z') @ place) for side in range(8)]


def gold(tag, rough, spin=None):
    """The paint of the ring on the engine, which does not show in the stone"""
    numbers = {**mt.tuned('gold', 'midnight', tag), 'flake': 0.0, 'rough': rough}
    return mt.paint('gold', 'midnight', edge=None, aside=True, spin=spin, **numbers)


def add_lamps(metal, stone):
    """Lengths are in px. The metal has the lamps of the frames (add_lamps() in cover/frame.py). The stone has three:
    the first one shows on its table, and fades from its upper edge down."""
    across, up = (1, 0, 0), (0, 1, 0)

    def lamp(group, things, center, towards, along, half, strength, soft=0.5):
        center, towards = Vector(center) * PX, Vector(towards) * PX
        given = {
            'center': center, 'normal': (towards - center).normalized(), 'along': along, 'color': (1, 0.985, 0.96),
            'strength': strength, 'soft': soft, 'only': things}
        _, u, v = studio.axes_of(given)
        mesh = studio.rectangle('lamp', center, u * half[0] * PX, v * half[1] * PX)
        shader = functools.partial(studio.light_of, given)
        studio.shine_on(studio.shine('lamp', mesh, group, ('diffuse', 'glossy'), shader, 'FRONT'), things)

    for place in (
            ((-50, 40, 150), (-20, 10, 0), across, (80, 60), 0.85), ((-200, 40, 120), (0, 0, 0), up, (90, 20), 4.6),
            ((-30, 210, 110), (0, 0, 0), across, (120, 20), 4.6), ((180, -90, 140), (0, 0, 0), up, (70, 30), 1.7),
            ((30, -190, 110), (0, 0, 0), across, (90, 16), 2.6), ((190, 10, 115), (0, 0, 0), up, (120, 18), 2.2)):
        lamp('lamps', metal, *place)
    lamp('sweep', metal, (-30, 180, 90), (-10, 40, 0), across, (130, 17), 34)
    lamp('sweep', metal, (-180, 30, 90), (-40, 10, 0), up, (130, 15), 22)
    lamp('window', [stone], (-10, 34, 70), (-10, 16, 0), across, (30, 16), 20, soft=0.4)
    lamp('window', [stone], (-120, 122, 40), (0, 0, 0), up, (34, 22), 4.5, soft=1.0)
    lamp('window', [stone], (90, -105, 70), (0, 0, 0), up, (30, 24), 2)


def finished(light, strengths):
    """The picture with some of the lights, as its color and its alpha"""
    alpha = np.clip(light['alpha'], 0, 1)
    # The outside of the stone reflects white light. Its colors there are noise from the glass, which parts them.
    light = {**light, 'window': light['window'][..., :3].mean(-1, keepdims=True)}
    seen = sum(np.maximum(light[group][..., :3], 0) * strength for group, strength in strengths.items())
    color = tone(np.where(alpha > 0.004, seen / np.maximum(alpha, 0.004), 0))
    side = SIZE * FINER // 3
    small = np.concatenate([color * alpha, alpha], -1).reshape(side, 3, side, 3, 4).mean((1, 3))
    alpha = small[..., 3:]
    return np.where(alpha > 0, small[..., :3] / np.maximum(alpha, 1e-4), 0), alpha


if __name__ == '__main__':
    main()
