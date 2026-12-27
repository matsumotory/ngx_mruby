"""The lamps over the cover. Everything there is glossy, so the picture is made of what the lamps look like in it.

Each lamp belongs to a layer of the picture, which the page dims on its own: `strip` is the narrow light, `face` the
wide one, `beam` the red light, and `base` all others. Needs no files.
"""
import math

import numpy as np
from mathutils import Vector

import materials as mt
from field import RIDGE_Z
from glyphs import ASCENT, DESCENT
from parts import add_lamp, add_mesh, add_sky, turned
from view import DISTANCE, EYE, TALL

HALF_LENGTH = 60                 # of the lamps along the cover: longer than anything that shows them
NARROW_Z, WIDE_Z = 24.0, 11.0    # how high they hang
COLD = (0.93, 0.96, 1.0)


def light_cover(scene, view, cover, things, black):
    """Adds all lamps. `things` has the collections of the parts that have their own light, `black` is a material."""
    left, right, metal, pipes = things['left'], things['right'], things['metal'], things['pipes']
    if view is TALL:
        add_narrow(cover, side=-1, from_ridge=0.84, half_width=0.186, strength=52, only=[left, metal, pipes])
        add_narrow(cover, side=1, from_ridge=-1.44, half_width=0.39, strength=52, only=[right, metal, pipes])
        add_wide(cover, from_ridge=0.36, half_width=1.3, strength=2.6, direction=-1, only=[left, right])
        light_lid(view, cover, things['lid'])
    else:
        lit = [left, right, metal, pipes, things['rims']]
        lamp = add_narrow(cover, side=-1, from_ridge=-1.18, half_width=0.30, strength=52, only=lit)
        shade_outer_edge(cover, lamp, black)
        add_narrow(cover, side=1, from_ridge=-1.28, half_width=0.165, strength=24, only=[right, metal])
        add_wide(cover, from_ridge=0.80, half_width=1.9, strength=2.4, direction=1, only=[*lit, things['deck']])
    if cover.word:
        light_letters(view, cover, things['letters'], things['rims'])

    # What these leave black: the far edges, the outer side, the bolts, and what lies in the valley
    add_lamp('base', (0, 26, 9), (0, 0, -1), (1, 0, 0), (16, 1.1), 1.6, COLD, soft=(0.35, 0.3))
    add_lamp('base', (-24, 3, 7), (-6, 0, -1), (0, 1, 0), (12, 0.8), 1.1, COLD, soft=(0.4, 0.3))
    add_lamp('base', (-4, 8, 15), (-1, 0, -1), (1, 0, 0), (5.5, 1.5), 4.6, soft=(0.5, 0.5), only=[metal])
    add_lamp('base', (7, -5, 9), (0, 0, -1), (0, 1, 0), (6, 0.7), 4.14, soft=(0.4, 0.3), only=[metal])
    add_lamp('base', (0, 4, 12), (0, 0, -2), (0, 1, 0), (14, 0.5), 1.3, soft=(0.3, 0.3), only=[pipes])
    add_sky(scene, 0.012)
    add_beam(view, cover)
    for thing in scene.objects:
        if thing.lightgroup:   # Cycles need not look for light at the back of a lamp.
            thing.active_material.cycles.emission_sampling = 'FRONT'


def reflected(point, normal, height):
    """The place at this height that the camera sees in a mirror at `point`"""
    to_eye = (EYE - point).normalized()
    ray = normal * (2 * normal.dot(to_eye)) - to_eye
    place = point + ray * ((height - point.z) / ray.z)
    return Vector((place.x, place.y, height))


def reflected_in_hump(cover, side, from_ridge, height):
    """The point on the hump of the left (-1) or right (1) half, so far to the right of its ridge, and what it shows"""
    distance, fall = cover.hump
    here = abs(from_ridge)
    slope = float(np.interp(here + 0.004, distance, fall) - np.interp(here - 0.004, distance, fall)) / 0.008
    normal = Vector((-slope * math.copysign(1, from_ridge), 0, 1)).normalized()
    z = RIDGE_Z + float(np.interp(here, distance, fall))
    point = Vector((side * cover.shape.ridge_x + from_ridge, 0, z))
    return point, reflected(point, normal, height)


def fade(g, s, height, rise, fall, near, far):
    """The brightness of a lamp along the cover: from `near` it rises to 1, and falls to `far` at the far end. `rise`
    and `fall` are places on the cover, where a lamp looks shorter the higher it hangs."""
    y = s * (HALF_LENGTH / (1 + height / DISTANCE))
    return g.lerp(near, 1.0, g.smooth(*rise, y)) * g.lerp(1.0, far, g.smooth(*fall, y))


def add_narrow(cover, side, from_ridge, half_width, strength, only):
    """A long tube that draws a thin line along a hump, so far to the right of its ridge. Gives the center of the
    lamp."""
    def shade(g, s, t):
        return fade(g, s, NARROW_Z, (-5.6, 0.4), (3.0, 9.0), 0.12, 0.45)

    point, center = reflected_in_hump(cover, side, from_ridge, NARROW_Z)
    add_lamp(
        'strip', center, (point.x, center.y, point.z), (0, 1, 0), (HALF_LENGTH, half_width), strength,
        soft=(0, 0.55), shade=shade, only=only)
    return center


def shade_outer_edge(cover, lamp, black):
    """A black board that keeps the narrow light away from the outer edge, so the hump gets dark behind its line"""
    edge = Vector((-(cover.shape.ridge_x + 1.95), 0, -0.9))
    ray = (lamp - edge).normalized()
    corner, across = edge + ray * 9, Vector((-ray.z, 0, ray.x)).normalized() * 9
    long = Vector((0, 60, 0))
    points = [corner - long, corner + long, corner + long + across, corner - long + across]
    add_mesh('board', points, [(0, 1, 2, 3)], black).visible_camera = False


def add_wide(cover, from_ridge, half_width, strength, direction, only):
    """A large lamp whose reflection starts with a clear line on the left hump, and gets darker to the right (1) or to
    the left (-1)"""
    def shade(g, s, t):
        along = fade(g, s, WIDE_Z, (-3.8, 1.4), (2.6, 6.5), 0.02, 0.30)
        start = g.smooth(0.0, 0.06, t * direction + 1.0)
        return along * start * g.lerp(1.0, 0.0, g.smooth(-1.1, 0.55, t * direction))

    _, center = reflected_in_hump(cover, -1, from_ridge, WIDE_Z)
    center.x += direction * half_width
    add_lamp(
        'face', center, (center.x, center.y, 0), (0, 1, 0), (HALF_LENGTH, half_width), strength,
        shade=shade, only=only)


def light_lid(view, cover, lid):
    """The lid of the tall form lies flat, so one lamp fills it with a shade from top to bottom, and one draws a line
    along its round edge."""
    def shade(g, s, t):
        return g.lerp(0.06, 1.0, g.smooth(-0.9, 0.9, t * -1))

    z = cover.shape.lid_z
    bottom, top = (reflected(view.ground(view.width / 2, y, z), Vector((0, 0, 1)), WIDE_Z) for y in (832, 764))
    x, y = (bottom.x + top.x) / 2, (bottom.y + top.y) / 2 + 0.6
    half = (7, (top.y - bottom.y) / 2 + 0.6)
    add_lamp('face', (x, y, WIDE_Z), (x, y, 0), (1, 0, 0), half, 2.4, soft=(0.5, 0.2), shade=shade, only=[lid])
    add_lamp(
        'strip', (-0.8, top.y + 16, 7.0), (-0.8, cover.lid_y, z), (1, 0, 0), (9, 0.5), 20, soft=(0.4, 0.4), only=[lid])


def light_letters(view, cover, letters, rims):
    """The faces of the letters are flat. In `base` a lamp shades them from the far end to the near one. In `strip` a
    bright line lies across them, so light moves over the metal when the page changes the strength of that layer."""
    word, z = cover.word, cover.shape.letter_z
    if view is TALL:
        above_baseline = (ASCENT - DESCENT) / 2 * word.size
        middle = Vector((word.origin[0] + word.width / 2, word.origin[1] + above_baseline, z))
        half_length, half_width = (ASCENT + DESCENT) / 2 * word.size, word.width / 2
        dark, start, end, line_width, line_strength = 0.24, -0.55, 1.05, 0.24, 0.45
    else:
        middle = Vector((-cover.shape.ridge_x, word.origin[1] + word.width / 2, z))
        half_length, half_width = word.width / 2, 0.6 * word.size
        dark, start, end, line_width, line_strength = 0.10, -0.40, 0.95, 0.17, 1.0
    longer = 1.9   # than what the letters show, so s * longer is -1 at their near end and 1 at their far end

    def shade(g, s, t):
        return g.lerp(dark, 1.35, g.smooth(start, end, s * longer))

    def line(g, s, t):
        def bell(center, width):
            away = s * longer - center
            return g.exp(away * away * (-1.0 / width ** 2))
        return 0.95 * bell(-0.58, line_width) + 0.35 * bell(0.75, 0.40)

    # They hang at two heights, because Cycles shows only one of two lamps in the same place.
    for group, height, strength, pattern in (('base', 12.0, 1.0, shade), ('strip', 10.5, line_strength, line)):
        center = reflected(middle, Vector((0, 0, 1)), height)
        half = half_length * (1 + height / DISTANCE) * longer, half_width * (1 + 12.0 / DISTANCE) + 5.0
        add_lamp(
            group, center, (center.x, center.y, 0), (0, 1, 0), half, strength,
            soft=(0.10, 0.5), shade=pattern, only=[letters])

    # The thin edges of the letters lean outwards, so each side of a letter shows another one of these.
    for direction, along, half, strength in (
            ((-0.87, 0.10, 0.50), (0, 1, 0), (9, 4), 2.60), ((0.64, 0.10, 0.76), (0, 1, 0), (9, 3), 2.34),
            ((0, 0.88, 0.47), (1, 0, 0), (7, 4), 2.86), ((0, -0.59, 0.81), (1, 0, 0), (7, 2.5), 1.82)):
        add_lamp(
            'base', middle + Vector(direction) * 13.0, middle, along, half, strength, soft=(0.4, 0.5), only=[rims])


def add_beam(view, cover):
    """The red light on what is around it. The light itself is drawn by grade.py.

    It comes in at the far end, and rises above the edges of the valley until it gets to the plate. The valley of the
    tall form is so narrow that the humps would show it as red triangles, so there it stays below the edges."""
    is_tall = view is TALL
    plate = view.ground(view.valley, 194 if is_tall else 187).y
    rise, slope = (-0.09, 0.10) if is_tall else (0.42, 0.44)
    radius = 0.045 * (1.25 if is_tall else 1)
    ends = [cover.far + 0.18, view.ground(view.valley, view.beam_end).y]
    points, faces = turned([[(radius, y)] * 16 for y in ends])
    points = [(x, y, cover.shelf_z + rise - slope * (y - plate) + up) for x, up, y in points]
    material, g = mt.material('beam')
    glow = g.emission((1.0, 0.030, 0.050), 3.6)
    g.surface(g.shader('ShaderNodeAddShader', {0: g.clear(), 1: glow}))
    beam = add_mesh('beam', points, faces, material)
    beam.lightgroup = 'beam'
    beam.visible_camera = beam.visible_shadow = False
