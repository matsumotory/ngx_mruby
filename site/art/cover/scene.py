"""Renders the cover of the engine in one form (pc, phone or bare) with Cycles.

    blender -b --factory-startup -P scene.py -- FORM WIDTH SAMPLES NOISE FILE.exr

Writes FILE.exr, linear light with a layer for each group of lamps, from which grade.py makes the picture. Reads the
paints of site/art/lib/materials.py and the font of the page (glyphs.py).
"""
import math
import os
import random
import sys

import bpy
import numpy as np
from mathutils import Matrix

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'lib')]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources
import materials as mt  # noqa: E402
import parts  # noqa: E402
from field import Cover, cells, shelf_height, spaced  # noqa: E402
from glyphs import ASCENT, DESCENT, Word, outlines, word_width  # noqa: E402
from lights import light_cover  # noqa: E402
from view import EYE, FAR_EDGE, LAYERS, MARGIN, TALL, VIEWS  # noqa: E402

NAME_SIZE = 1.30   # of the letters along the hump of the wide form
NAME_X = -6.16     # their middle, a little outside of the ridge


def main():
    form, width, samples, noise, path = sys.argv[sys.argv.index('--') + 1:]
    view, scene = VIEWS[form], parts.new_scene()
    word = None if form == 'bare' else place_word(view, outlines('ngx_mruby'))
    cover = place_cover(view, word)
    paints = make_paints(cover)
    # Some parts have lamps of their own, so each is also in a collection.
    things = {name: bpy.data.collections.new(name) for name in (
        'left', 'right', 'lid', 'deck', 'letters', 'rims', 'metal', 'pipes')}
    grid = grid_lines(view, cover, int(width))
    add_surface(cover, grid, paints['red'], things)
    if word:
        add_letters(word, cover.shape.letter_z, paints, things)
    add_bolts(view, cover, grid, paints['gold'], things['metal'])
    add_valley(view, cover, paints, things)
    light_cover(scene, view, cover, things, paints['black'])
    add_camera(scene, view, int(width))

    cycles = scene.cycles
    cycles.samples, cycles.adaptive_threshold, cycles.seed = int(samples), float(noise), 1
    cycles.max_bounces, cycles.diffuse_bounces, cycles.glossy_bounces, cycles.transparent_max_bounces = 7, 2, 5, 12
    # Without these, single paths that meet a lamp by chance leave bright dots.
    cycles.caustics_reflective = cycles.caustics_refractive = False
    cycles.sample_clamp_indirect, cycles.blur_glossy = 8.0, 0.4
    parts.save_layers(scene, path, LAYERS, denoise=True)
    bpy.ops.render.render()


# ---- Places ----

def place_word(view, glyphs):
    """The name. It goes along the left hump of the wide form, and across the lid of the tall one."""
    if view is TALL:   # from x = 43 to 370 px, and the g ends at y = 859 px
        z = view.shape.letter_z
        start, end = view.ground(43, 859, z), view.ground(370, 859, z)
        size = (end.x - start.x) / word_width(glyphs)
        return Word(glyphs, size, (start.x, start.y + DESCENT * size), goes_away=False)
    end = view.ground(view.valley, 116).y
    origin = NAME_X + (ASCENT - DESCENT) / 2 * NAME_SIZE, end - word_width(glyphs) * NAME_SIZE
    return Word(glyphs, NAME_SIZE, origin, goes_away=True)


def place_cover(view, word):
    shape = view.shape
    far = view.ground(view.valley, FAR_EDGE, shelf_height(shape)).y - 0.30
    if view is not TALL:
        return Cover(shape, far, word)
    lid_y = view.ground(view.valley, 762, shape.lid_z).y
    return Cover(shape, far, word, lid_y, [view.ground(x, 785, shape.lid_z)[:2] for x in (18, 386)])


def grid_lines(view, cover, width):
    """The x and the y of the lines of the surface. They are close where it bends, and closer in a larger picture."""
    shape, edge = cover.shape, cover.shape.valley_x
    top, bottom = -MARGIN, view.height - MARGIN
    left = max(min(view.ground(0, y, -2.8).x for y in (top, bottom)) - 0.3, -shape.outer_x - 0.35)
    right = view.ground(view.width, top, -1.3).x + 0.4
    sides = [-edge - 0.25, -edge + 0.2, edge - 0.2, edge + 0.25]
    step = min(1.5, (804 if view is TALL else 1440) / width)
    coarse, fine, letters = 0.030 * step, 0.012 * step, 0.0075 * step
    if view is TALL:   # The lid lies across the valley, with the letters on it.
        xs = spaced([left, -1.5, *sides, 1.45, right], [coarse / 2, fine, 0.008, letters, 0.008, fine, coarse / 2])
        return xs, spaced([view.near - 1.2, cover.lid_y + 0.2, cover.far + 0.55], [letters, fine])
    name = (ASCENT + DESCENT) / 2 * NAME_SIZE + 0.12
    xs = spaced(
        [left, NAME_X - name, NAME_X + name, -1.45, *sides, 1.45, right],
        [coarse, letters, coarse, fine, 0.008, 0.1, 0.008, fine, coarse])
    return xs, spaced([view.near - 1.2, cover.far + 0.95], [fine])


# ---- Paints ----

def make_paints(cover):
    def paint(name, scheme, **numbers):
        return mt.paint(name, scheme, scale=parts.SCALE, edge=None, **{**mt.tuned(name, scheme), **numbers})

    red = paint('armor', 'candy', rough=0.30, flake=0.0, double=0.35, clear=0.012)
    add_head(red, cover.shelf_z - 0.46)
    return {
        'red': red,
        'gold': paint('gold', 'midnight', flake=0.0),
        'copper': paint('copper', 'midnight', flake=0.0),
        'brushed': brushed(),
        'polished': polished(),
        'steel': plain((0.42, 0.41, 0.40), 0.24, metallic=1.0),
        'cast': plain((0.10, 0.097, 0.09), 0.45, metallic=1.0),
        'black': plain((0.006, 0.006, 0.007), 0.5),
        'cable': plain((0.012, 0.012, 0.013), 0.34, coat=0.35),
        'red cable': plain((0.10, 0.006, 0.005), 0.32, coat=0.4),
    }


def plain(color, roughness, metallic=0.0, coat=0.0):
    material, g = mt.material('plain')
    g.surface(g.principled(
        base_color=color, roughness=roughness, metallic=metallic, coat_weight=coat, coat_roughness=0.05))
    return material


def brushed():
    """Aluminum with fine strokes along y, for the faces of the letters. A reflection is wide across the strokes and
    sharp along them, so what a lamp has along y becomes the shading of the letters."""
    material, g = mt.material('brushed')
    x, y = g.position.x * 46.0, g.position.y
    fine = g.noise(g.pack(x * 2.7, y * 2.2, 7.0), 1.0, 1.0, 0.5)
    middle = g.noise(g.pack(x, y * 0.9, 1.0), 1.0, 2.0, 0.6)
    broad = g.noise(g.pack(x * 0.24, y * 0.35, 3.0), 1.0, 2.0, 0.5)
    bright = g.clamp((middle * 0.50 + fine * 0.28 + broad * 0.22 - 0.5) * 2.4 + 0.5)
    uneven = g.pack((fine - 0.5) * 0.20, (middle - 0.5) * 0.10 + (broad - 0.5) * 0.05, 0.0)
    g.surface(g.principled(
        base_color=g.scale((0.94, 0.945, 0.94), g.lerp(0.66, 1.04, bright)), metallic=1.0,
        roughness=g.lerp(0.25, 0.36, fine), normal=g.norm(g.normal + uneven),
        anisotropic=0.92, tangent=g.pack(1.0, 0.0, 0.0)))
    return material


def polished():
    """The thin edge around the letters, nearly a mirror. Its mesh is flat and says in `tilt` how the edge leans."""
    material, g = mt.material('polished')
    tilt = g.out('ShaderNodeAttribute', 'Vector', attribute_type='GEOMETRY', attribute_name='tilt')
    g.surface(g.principled(
        base_color=(0.95, 0.95, 0.94), metallic=1.0, roughness=0.13, normal=g.norm(g.normal + tilt)))
    return material


class More(mt.Graph):
    """Adds nodes to a finished paint. A new Graph would clear it."""

    def __init__(self, material):
        self.tree, self.cache = material.node_tree, {}


def add_head(paint, z):
    """Below the height z the surface is not the cover any more, but a black gasket and the bare metal of the head."""
    g = More(paint)
    output = next(node for node in paint.node_tree.nodes if node.type == 'OUTPUT_MATERIAL').inputs['Surface']
    skin = g.bump(g.noise(g.position, 34.0, 4.0, 0.6), 0.02, None, 0.6)
    head = g.principled(base_color=(0.32, 0.31, 0.295), metallic=1.0, roughness=0.36, normal=skin)
    gasket = g.principled(base_color=(0.006, 0.006, 0.006), roughness=0.6)
    shader = g.mix_shader(output.links[0].from_socket, gasket, g.math('LESS_THAN', g.position.z, z))
    g.put(g.mix_shader(shader, head, g.math('LESS_THAN', g.position.z, z - 0.07)), output)


# ---- Meshes ----

def add_surface(cover, grid, red, things):
    """The painted surface, in parts that have their own light"""
    x, y = np.meshgrid(*grid)
    z = cover.height(x, y)
    points, faces = np.stack([x, y, z], -1).reshape(-1, 3), cells(x.shape)
    top = np.maximum(np.maximum(z[:-1, :-1], z[1:, 1:]), np.maximum(z[:-1, 1:], z[1:, :-1]))
    x, y = x[:-1, :-1], y[:-1, :-1]
    is_there = top > cover.shape.floor + 0.02   # The bottom of the valley is a mesh of its own.
    is_lid = np.zeros_like(is_there) if cover.lid_y is None else y < cover.lid_y - 1e-6
    # The outer shelf gets no narrow light, which would show as a gray square in the hump.
    is_deck = (top < cover.shelf_z - 0.495) & (np.abs(x) > cover.shape.ridge_x * 0.9) & ~is_lid
    is_left, is_right = ~is_lid & ~is_deck & (x < 0), ~is_lid & ~is_deck & (x >= 0)
    for name, chosen in (('left', is_left), ('right', is_right), ('lid', is_lid), ('deck', is_deck)):
        if (chosen & is_there).any():
            parts.add_mesh(name, points, faces[chosen & is_there], red, group=things[name])


def add_letters(word, z, paints, things):
    """The raised letters have paint on them, too. Their faces are milled to the bare metal, 0.006 inside of the
    outlines, and have a thin polished edge."""
    paint, edge, step = 0.006, 0.017, 0.0055

    def add(name, material, points, faces):
        height = np.full((len(points), 1), z + 0.0015)
        return parts.add_mesh(name, np.concatenate([points, height], 1), faces, material, group=things[name])

    points, faces, _, _ = word.band(step, paint + edge)
    add('letters', paints['brushed'], points, faces)
    points, faces, outwards, distance = word.band(step, paint, paint + edge)
    lean = 0.16 + 0.74 * np.clip((distance + paint + edge) / edge, 0, 1)
    tilt = np.concatenate([outwards * lean[:, None], np.zeros((len(points), 1))], 1).astype(np.float32)
    rims = add('rims', paints['polished'], points, faces)
    rims.data.attributes.new('tilt', 'FLOAT_VECTOR', 'POINT').data.foreach_set('vector', tilt.ravel())


def add_bolts(view, cover, grid, gold, metal):
    shape, left, right = cover.shape, grid[0][0], grid[0][-1]
    turns = random.Random(5)   # No two heads point in the same direction.
    for y in cover.bolt_y:
        for x in (side * x for side in (-1, 1) for x in shape.bolt_x):
            if y > view.near - 1.5 and left - 0.5 < x < right + 1:
                z = float(cover.shelf(abs(x))) + shape.boss_height - 0.004
                add_bolt((x, y, z), 0.20, turns.random() * 6, gold, metal)
    for x, y in cover.lid_bolts:
        add_bolt((x, y, shape.lid_z + shape.boss_height * 0.6 - 0.004), 0.16, 0.4 + x, gold, metal)


def add_bolt(place, size, turn, gold, metal):
    profile = [(1.40, 0), (1.40, 0.13), (1.36, 0.18), (1.30, 0.20), (0.9, 0.20)]
    below = parts.washer([(radius * size, z * size) for radius, z in profile], 64)
    head = parts.hexagon_head(size * 0.90, size * 0.92)
    for (points, faces), up, sharp in ((below, 0, 30), (head, size * 0.20, 26)):
        part = parts.add_mesh('bolt', points, faces, gold, sharp, metal)
        part.location = (place[0], place[1], place[2] + up)
        part.rotation_euler.z = turn


def add_valley(view, cover, paints, things):
    """The bottom of the valley, the wall at its far end, where the red light comes in through a ring of gold, and what
    lies in it"""
    shape, near, far = cover.shape, view.near, cover.far
    x, z = shape.valley_x + 0.3, shape.floor + 0.05
    parts.add_mesh(
        'bottom', [(-x, near - 2, z), (x, near - 2, z), (x, far + 0.6, z), (-x, far + 0.6, z)],
        [(0, 1, 2, 3)], paints['black'])
    x, wall, top = shape.valley_x + 0.35, far + 0.24, cover.shelf_z - 0.34
    parts.add_mesh(
        'wall', [(-x, wall, shape.floor), (x, wall, shape.floor), (x, wall, top), (-x, wall, top)],
        [(0, 1, 2, 3)], paints['cast'])

    scale = shape.valley_x / 0.84   # The valley of the tall form is narrower, and so is what lies in it.
    inner, outer, length = 0.345 * scale, 0.475 * scale, 0.21
    bevel = 0.10 * (outer - inner) + 0.012
    profile = [
        (inner + bevel, 0), (outer - bevel * 1.6, 0), (outer - bevel * 0.5, bevel * 0.4), (outer, bevel * 1.4),
        (outer, length - bevel), (outer - bevel, length), (inner + bevel, length), (inner, length - bevel),
        (inner, bevel)]
    points, faces = parts.turned([[place] * 128 for place in profile], end='first')
    points = [(side, wall - 0.16 + along, cover.shelf_z - 0.36 + up) for side, up, along in points]
    parts.add_mesh('ring', points, faces, paints['gold'], 24, things['metal'])
    add_pipes(near, far, scale, paints, things['metal'], things['pipes'])


def add_pipes(near, far, scale, paints, metal, pipes):
    """A pipe of copper with its clips and joints, and three cables. None of them is quite straight: each sways to the
    side and up and down, given as its middle, how far, how fast and from where."""
    def sway(y, middle, reach, fast, start):
        return middle + reach * math.sin(y * fast + start)

    def places(line, ys):
        return [(scale * sway(y, *line[0]), y, sway(y, *line[1])) for y in ys]

    ys = [*np.arange(near - 2, far - 0.3, 0.9), far + 0.16]
    pipe = (-0.47, 0.035, 0.8, 0), (-2.10, 0.10, 0.55, 1)
    add_tube(places(pipe, ys), 0.165 * scale, 12, paints['copper'], pipes)
    for line, radius, name in (
            (((0.40, 0.04, 0.8, 2), (-2.45, 0.16, 0.7, 0)), 0.085, 'cable'),
            (((0.56, 0.03, 1.1, 0), (-2.15, 0.12, 0.9, 4)), 0.075, 'red cable'),
            (((0.24, 0.05, 0.6, 1), (-2.95, 0.10, 0.8, 2)), 0.085, 'cable')):
        add_tube(places(line, ys), radius * scale, 8, paints[name], pipes)
    for y in np.arange(math.floor(near) + 0.35, far - 1.0, 2.28):
        clip = places(pipe, [y - 0.10, y - 0.035, y + 0.035, y + 0.10])
        add_tube(clip, 0.192 * scale, 10, paints['steel'], pipes)
    for y in (3.3, -3.9):   # where two pieces of the pipe are joined
        nut = parts.add_mesh('nut', *parts.hexagon_head(0.235 * scale, 0.26), paints['gold'], 26, metal)
        nut.location, nut.rotation_euler = places(pipe, [y])[0], (math.radians(90), 0.3, 0)
        add_tube(places(pipe, [y + 0.02, y + 0.1, y + 0.2, y + 0.27]), 0.195 * scale, 10, paints['gold'], metal)


def add_tube(places, radius, roundness, material, group):
    curve = bpy.data.curves.new('tube', 'CURVE')
    curve.dimensions = '3D'
    curve.bevel_depth, curve.bevel_resolution, curve.use_fill_caps = radius, roundness, True
    spline = curve.splines.new('NURBS')
    spline.points.add(len(places) - 1)
    for knot, place in zip(spline.points, places):
        knot.co = (*place, 1)
    spline.use_endpoint_u = True
    curve.materials.append(material)
    parts.add_object('tube', curve, group)


def add_camera(scene, view, width):
    film = view.film(width)
    up, back = view.swung()
    size = film.right - film.left
    camera = bpy.data.cameras.new('camera')
    camera.sensor_fit, camera.sensor_width, camera.lens = 'HORIZONTAL', 360, 360 / size
    camera.shift_x, camera.shift_y = (film.left + film.right) / 2 / size, (film.bottom + film.top) / 2 / size
    camera.clip_start, camera.clip_end = 0.5, 500
    camera.dof.use_dof = True
    camera.dof.focus_distance = (EYE - view.ground(view.valley, view.sharp, view.shape.letter_z)).dot(back)
    camera.dof.aperture_fstop = camera.lens / 1000 / view.aperture
    scene.camera = parts.add_object('camera', camera)
    scene.camera.matrix_world = Matrix(
        ((1, 0, 0, EYE.x), (0, up.y, back.y, EYE.y), (0, up.z, back.z, EYE.z), (0, 0, 0, 1)))
    scene.render.resolution_x, scene.render.resolution_y = film.columns, film.rows


if __name__ == '__main__':
    main()
