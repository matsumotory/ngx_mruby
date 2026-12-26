"""The shape of the cover: the height z of its surface over each point (x, y). Needs numpy only, and no files.

The coordinates and their unit are those of view.py. The cover has two halves, beside a valley at x = 0. Along each half
goes a hump: from its ridge the surface falls gently, then steeply, to a flat shelf with ribs and bolts.
"""
import math
from dataclasses import dataclass

import numpy as np

RIDGE_Z = -0.26       # The letters are 0.26 high, so on the ridge of the wide form their faces are at z = 0.
LETTER_HEIGHT = 0.26
LETTER_FOOT = 0.33    # The round foot of a letter is not wider.
RIBS_PER_BOLT = 3     # Every third rib ends at a bolt.
STEEP = 24.0          # the slope of an edge that looks upright. A height over (x, y) cannot be upright.


@dataclass
class Shape:
    """The measures of the cover. An x is a distance from the middle of the valley, a slope is in degrees."""
    ridge_x: float
    gentle: float         # how far from the ridge the gentle slope goes
    shoulder: float       # where the steep slope is reached
    foot: float           # where the shelf starts
    gentle_slope: float
    steep_slope: float
    longer: float         # The steep slope is so much longer on the outer side, so the shelf there is lower.
    nose: float           # the length of the round far end of the hump
    valley_x: float       # the edge of the shelf at the valley
    edge_radius: float
    bulge: float          # The edge goes around the bolts, so much further into the valley.
    corner: float         # the radius of the far corners at the valley, seen from above
    outer_x: float        # the outer edge
    far_shift: float      # Where the shelf is lower, its far edge is further away, so much for each unit. In the tilted
                          # view both shelves then end on one line.
    floor: float          # the bottom of the valley
    rib_x: tuple          # the two ends of a rib
    shorter: float        # A rib behind a bolt starts so much later.
    rib_width: float
    rib_height: float
    rib_pitch: float      # from one rib to the next
    first_rib: float      # the y of one of them
    bolt_x: tuple
    boss_radius: float    # the raised seat of a bolt
    boss_height: float
    lid_z: float = None   # The tall form has a lid across both halves at the near end, and the name on it.
    lid_radius: float = None

    @property
    def letter_z(self):
        """The height of the faces of the letters"""
        return LETTER_HEIGHT + (RIDGE_Z if self.lid_z is None else self.lid_z)


class Cover:
    """The cover, whose humps end at y = `far`. `word` is the Word on it (glyphs.py), `lid_y` the far edge of the lid
    and `lid_bolts` the places of its bolts."""

    def __init__(self, shape, far, word=None, lid_y=None, lid_bolts=()):
        self.shape, self.far, self.word, self.lid_y, self.lid_bolts = shape, far, word, lid_y, lid_bolts
        self.hump, self.outer_hump = hump_profile(shape), hump_profile(shape, shape.longer)
        self.shelf_z, self.outer_shelf_z = shelf_height(shape), RIDGE_Z + self.outer_hump[1][-1]
        self.rib_side = side_profile(shape.rib_height, shape.rib_width * 0.46, shape.rib_width * 0.9, 4)
        self.boss_side = side_profile(shape.boss_height, 0.03, 0.09, 9)
        self.letter_side = side_profile(LETTER_HEIGHT, 0.020, 0.075, 5)
        rows = [(shape.first_rib + number * shape.rib_pitch, number % RIBS_PER_BOLT == 0) for number in range(-30, 30)]
        self.ribs = [(y, has_bolt) for y, has_bolt in rows if y < far - 0.95]
        self.bolt_y = [y for y, has_bolt in rows if has_bolt and y < far - 0.9]

    def height(self, x, y):
        """The surface over a grid of points. All points of a row have the same y."""
        casting = self.casting(np.abs(x), y)
        z = casting.copy()
        self.add_ribs(z, casting, np.abs(x), y)
        self.add_bosses(z, casting, x, y)
        if self.lid_y is not None:
            self.add_lid(z, x, y)
        if self.word:
            self.add_letters(z, x, y)
        return z

    def casting(self, x, y):
        """The surface without what stands on it. x is the distance from the valley."""
        shape, near_bolt = self.shape, np.zeros_like(y)
        for bolt_y in self.bolt_y:
            away = ease(0, shape.rib_pitch * RIBS_PER_BOLT * 0.36, np.abs(y - bolt_y))
            near_bolt = np.maximum(near_bolt, 1 - away)
        # The distance from the edge. Near a corner it is measured from the center of its circle.
        from_valley = x - shape.valley_x + shape.bulge * near_bolt
        from_far_edge = self.far + 0.30 + shape.far_shift * np.maximum(0, self.shelf_z - self.shelf(x)) - y
        in_x, in_y = shape.corner - from_valley, shape.corner - from_far_edge
        in_corner = (in_x > 0) & (in_y > 0)
        inside = np.where(in_corner, shape.corner - np.hypot(in_x, in_y), np.minimum(from_valley, from_far_edge))
        inside = np.minimum(inside, shape.outer_x - x)
        top = rounded_max(self.shelf(x), self.hump_surface(x - shape.ridge_x, y), 0.22)
        return np.maximum(top + drop_at_edge(inside, shape.edge_radius, shape.floor - self.shelf_z), shape.floor)

    def shelf(self, x):
        shape = self.shape
        arch = (np.clip(x, 0.6, 4.2) - 2.4) / 1.8   # What is quite flat does not look like metal.
        inner = self.shelf_z + 0.03 * (np.clip(x, 0, 4) - 1) - 0.05 * arch * arch
        outer = self.outer_shelf_z - 0.10 * np.maximum(0, x - shape.ridge_x - shape.foot - shape.longer)
        is_outer = ease(shape.ridge_x - 1.6, shape.ridge_x + 1.9, x)
        return inner * (1 - is_outer) + outer * is_outer

    def hump_surface(self, from_ridge, y):
        shape = self.shape
        arch = (y - 0.2) / 9.0
        is_outer = ease(-1.2, 1.2, from_ridge)
        # At its far end the hump falls as it does to the side. The exponent gives that end full corners.
        ending = np.maximum(0, y - (self.far - shape.nose)) / shape.nose
        inner, outer = (
            np.interp((np.abs(from_ridge) ** 2.5 + (ending * foot) ** 2.5) ** (1 / 2.5), *profile)
            for foot, profile in ((shape.foot, self.hump), (shape.foot + shape.longer, self.outer_hump)))
        return RIDGE_Z - 0.10 * arch * arch + inner * (1 - is_outer) + outer * is_outer

    def add_ribs(self, z, casting, x, y):
        shape = self.shape
        hump_x = shape.ridge_x - shape.foot
        for rib_y, has_bolt in self.ribs:
            rows = np.abs(y[:, 0] - rib_y) < 0.36
            here, rib_x = casting[rows], x[rows]
            start, end = shape.rib_x[0] + (shape.shorter if has_bolt else 0), shape.rib_x[1]
            rising = np.clip((rib_x - start) / (hump_x - start), 0, 1)
            top = self.shelf(rib_x) + shape.rib_height * (0.70 + 0.30 * rising)
            # A rib runs into the hump with a large rounding.
            rounding = 0.05 + 0.40 * ease(hump_x - 0.5, hump_x + 0.2, rib_x)
            missing = np.maximum(rounded_max(here, top, rounding) - here, 0)
            outline = rounded_box(
                rib_x - (start + end) / 2, y[rows] - rib_y,
                (end - start) / 2, shape.rib_width / 2, shape.rib_width * 0.49)
            z[rows] = np.maximum(z[rows], here + raised(outline, missing, self.rib_side))

    def add_bosses(self, z, casting, x, y):
        shape = self.shape
        for bolt_y in self.bolt_y:
            rows = np.abs(y[:, 0] - bolt_y) < 0.7
            here = casting[rows]
            for bolt_x in (side * bolt_x for side in (-1, 1) for bolt_x in shape.bolt_x):
                missing = np.maximum(self.shelf(abs(bolt_x)) + shape.boss_height - here, 0)
                outline = np.hypot(x[rows] - bolt_x, y[rows] - bolt_y) - shape.boss_radius
                z[rows] = np.maximum(z[rows], here + raised(outline, missing, self.boss_side))

    def add_lid(self, z, x, y):
        shape = self.shape
        edge = drop_at_edge(self.lid_y - y, shape.lid_radius, shape.floor - shape.lid_z)
        np.maximum(z, shape.lid_z + edge, out=z)
        for bolt_x, bolt_y in self.lid_bolts:   # The lid has a round lug for each, which goes beyond its edge.
            outline = np.hypot(x - bolt_x, y - bolt_y) - shape.boss_radius * 0.85
            lug = outline < 0.4
            boss = raised(outline[lug], shape.boss_height * 0.6, self.boss_side)
            z[lug] = np.maximum(z[lug], shape.lid_z + boss)

    def add_letters(self, z, x, y):
        distance = self.word.distance(x, y, LETTER_FOOT)
        near = distance < LETTER_FOOT
        missing = np.maximum(self.shape.letter_z - z[near], 0.01)
        z[near] += raised(distance[near], missing, self.letter_side)


# ---- Profiles ----

def hump_profile(shape, longer=0.0):
    """Distances from the ridge, and how far the surface has fallen there. It turns slowly from the gentle slope to
    the steep one and to the shelf, so the line of light along the hump has no kink."""
    distance = np.linspace(0, 4, 8001)
    gentle = shape.gentle_slope * np.minimum(distance, shape.shoulder) / shape.gentle
    steeper = ease(shape.gentle * 0.86, shape.shoulder, distance)
    ending = ease(shape.shoulder - 0.02 + longer, shape.foot + longer, distance)
    slope = (gentle + (shape.steep_slope - gentle) * steeper) * (1 - ending)
    z = -np.cumsum(np.tan(np.radians(slope))) * (distance[1] - distance[0])
    return distance, z - z[0]


def shelf_height(shape):
    return RIDGE_Z + hump_profile(shape)[1][-1]


def drop_at_edge(inside, radius, lowest):
    """How much the surface falls at a round edge. `inside` is the distance from the edge, negative beyond it."""
    into = np.clip(radius - inside, 0, radius)
    rounding = -(radius - np.sqrt(np.maximum(radius * radius - into * into, 0)))
    return np.where(inside >= 0, rounding, np.maximum(-radius + inside * STEEP, lowest))


def side_profile(height, top_radius, foot_radius, lean):
    """The side of a raised part, with a round edge and a round foot: distances from the outline of its top, and the
    share of the height at each. It leans by some degrees, or the part would not come out of its mold."""
    lean = math.radians(lean)
    turn = math.tan((math.pi / 2 - lean) / 2)
    points = [(-9.0, height)]
    center = -top_radius * turn
    for angle in np.linspace(math.pi / 2, lean, 14):
        points.append((center + top_radius * math.cos(angle), height - top_radius + top_radius * math.sin(angle)))
    center = height * math.tan(lean) + foot_radius * turn
    for angle in np.linspace(math.pi + lean, math.pi * 1.5, 14):
        points.append((center + foot_radius * math.cos(angle), foot_radius + foot_radius * math.sin(angle)))
    points.append((9.0, 0.0))
    distances, heights = np.array(points).T
    return distances, heights / height


def raised(distance, height, profile):
    """How much a part with this side adds to the surface at a distance from its outline"""
    return height * np.interp(distance, *profile)


# ---- Helpers ----

def ease(a, b, x):
    """From 0 at a to 1 at b. The slope and the bend are 0 at both ends, so no line shows in a reflection."""
    t = np.clip((x - a) / (b - a), 0, 1)
    return t * t * t * (t * (t * 6 - 15) + 10)


def rounded_max(a, b, radius):
    """The higher one of two surfaces, with a round corner between them"""
    near = np.maximum(radius - np.abs(a - b), 0) / radius
    return np.maximum(a, b) + near * near * near * radius / 6


def rounded_box(x, y, half_x, half_y, radius):
    """The distance to a rectangle with round corners around (0, 0). Inside it is negative."""
    beside_x = np.abs(x) - half_x + radius
    beside_y = np.abs(y) - half_y + radius
    outside = np.hypot(np.maximum(beside_x, 0), np.maximum(beside_y, 0))
    return outside + np.minimum(np.maximum(beside_x, beside_y), 0) - radius


def spaced(marks, steps):
    """The lines of a grid from the first mark to the last one, with a step for each mark and the next one"""
    lines = [
        np.linspace(start, end, max(1, round((end - start) / step)), endpoint=False)
        for start, end, step in zip(marks, marks[1:], steps)]
    return np.append(np.concatenate(lines), marks[-1])


def cells(shape):
    """The four corners of each cell of a grid, as numbers of its points"""
    numbers = np.arange(shape[0] * shape[1]).reshape(shape)
    return np.stack([numbers[:-1, :-1], numbers[:-1, 1:], numbers[1:, 1:], numbers[1:, :-1]], -1)
