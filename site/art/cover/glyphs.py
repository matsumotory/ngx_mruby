"""The letters of the name: their outlines, which Blender reads from the font of the page, and what the cover needs of
them. Lengths are in em, the size of the font, until a Word gives them a size.

Reads site/src/home-page/fonts/barlow-condensed-600.woff2.
"""
import os

import bpy
import numpy as np

from field import cells

FONT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', '..', 'src', 'home-page', 'fonts', 'barlow-condensed-600.woff2')
X_HEIGHT = 0.511   # of this font. In Blender the size of an em depends on the highest and the lowest glyph.
ASCENT, DESCENT = 0.70, 0.206   # how far the b goes above the baseline, and the g below it
TRACKING = 0.022   # added between two letters
STEPS = 10         # sides for each curve


def outlines(text):
    """For each letter, how far it moves the pen, and its closed contours"""
    curve = bpy.data.curves.new('letters', 'FONT')
    curve.font = bpy.data.fonts.load(FONT)
    letters = bpy.data.objects.new('letters', curve)
    state = bpy.context.evaluated_depsgraph_get()

    def contours(body):
        curve.body = body
        found = [contour(spline.bezier_points) for spline in letters.to_curve(state).splines]
        letters.to_curve_clear()
        return found

    em = max(points[:, 1].max() for points in contours('x')) / X_HEIGHT
    result = []
    for letter in text:
        # The second one of a pair is where the pen is after the first one.
        pair = contours(letter * 2)
        first, second = pair[:len(pair) // 2], pair[len(pair) // 2]
        advance = second[0, 0] - first[0][0, 0]
        result.append((advance / em, [points / em for points in first]))
    bpy.data.objects.remove(letters)
    return result


def contour(knots):
    """The points of a closed curve. A straight side has only its ends."""
    points = []
    t = np.arange(1, STEPS + 1)[:, None] / STEPS
    for a, b in zip(knots, [*knots[1:], knots[0]]):
        start, end = np.array(a.co[:2]), np.array(b.co[:2])
        if a.handle_right_type == 'VECTOR':
            points.append([end])
            continue
        # A curve of the font has one control point, from which Blender makes both handles. It turns some left handles
        # to be in line with the right ones, so only the right ones are exact.
        control = (3 * np.array(a.handle_right[:2]) - start) / 2
        points.append((1 - t) ** 2 * start + 2 * t * (1 - t) * control + t * t * end)
    return np.concatenate(points)


def word_width(glyphs):
    """The width of a word, from its outlines()"""
    return sum(advance + TRACKING for advance, _ in glyphs) - TRACKING


class Word:
    """A word on the cover. Its baseline starts at `origin`, and goes to the right, or away from the reader."""

    def __init__(self, glyphs, size, origin, goes_away):
        self.size, self.origin, self.goes_away = size, origin, goes_away
        self.width = word_width(glyphs) * size
        self.letters = []
        along = 0.0
        for advance, outline in glyphs:
            self.letters.append([points * size + (along, 0) for points in outline])
            along += (advance + TRACKING) * size

    def distance(self, x, y, most):
        """The distance from the letters to points of the cover, negative inside a letter, and not more than `most`"""
        x, y = x - self.origin[0], y - self.origin[1]
        if self.goes_away:
            x, y = y, -x
        result = np.full(x.shape, most)
        for letter in self.letters:
            points = np.concatenate(letter)
            low, high = points.min(0) - most, points.max(0) + most
            near = (x > low[0]) & (x < high[0]) & (y > low[1]) & (y < high[1])
            result[near] = np.minimum(result[near], distance_to(letter, x[near], y[near]))
        return result

    def band(self, step, outer, inner=9.0):
        """The flat surface inside the letters, from `outer` to `inner` from their outlines.

        It is cut out of a grid by the distance, because an outline that is moved inwards would cross itself. Gives
        points, faces, and for each point the direction to the outline and the distance (negative).
        """
        parts, faces, count = [], [], 0
        for letter in self.letters:
            points = np.concatenate(letter)
            low, high = points.min(0) - step * 2, points.max(0) + step * 2
            x, y = np.meshgrid(np.arange(low[0], high[0], step), np.arange(low[1], high[1], step))
            distance = distance_to(letter, x.ravel(), y.ravel()).reshape(x.shape)
            slope_y, slope_x = np.gradient(distance, step)
            # The band is where the last two of these are negative. Cells on its edge are cut there.
            grid = np.stack([x, y, slope_x, slope_y, distance, distance + outer, -distance - inner], -1)
            corners = np.stack([grid[:-1, :-1], grid[:-1, 1:], grid[1:, 1:], grid[1:, :-1]], 2)
            are_in = (corners[..., 5:] < 0).sum(2)
            is_whole = (are_in == 4).all(-1)
            faces += (cells(x.shape)[is_whole] + count).tolist()
            parts.append(grid.reshape(-1, grid.shape[-1]))
            count += x.size
            for cell in corners[(are_in > 0).all(-1) & ~is_whole]:
                polygon = cut(cut(list(cell), 5), 6)
                if len(polygon) > 2:
                    faces.append(range(count, count + len(polygon)))
                    parts.append(np.array(polygon))
                    count += len(polygon)
        points = np.concatenate(parts)
        return self.turned(points[:, :2]) + self.origin, faces, self.turned(points[:, 2:4]), points[:, 4]

    def turned(self, vectors):
        """From the directions of the word (along the line, up) to those of the cover"""
        return np.stack([-vectors[:, 1], vectors[:, 0]], -1) if self.goes_away else vectors


def distance_to(letter, x, y):
    """The distance of points to the outline of a letter, negative inside"""
    start = np.concatenate(letter)
    end = np.concatenate([np.roll(points, -1, 0) for points in letter])
    side = end - start
    length = (side * side).sum(1)
    start, end, side, length = (values[length > 1e-14] for values in (start, end, side, length))
    points = np.stack([x, y], -1)
    result = np.empty(len(points))
    for first in range(0, len(points), 40000):   # A table of all points and all sides would be too large.
        some = points[first:first + 40000]
        away = some[:, None] - start
        along = np.clip((away * side).sum(-1) / length, 0, 1)
        nearest = ((away - along[..., None] * side) ** 2).sum(-1).min(1)
        # From inside, a line in one direction crosses the outline an odd number of times.
        passes = (start[:, 1] <= some[:, 1:]) != (end[:, 1] <= some[:, 1:])
        turn = side[:, 0] * away[..., 1] - side[:, 1] * away[..., 0]
        crossings = (passes & (turn * side[:, 1] > 0)).sum(1)
        result[first:first + 40000] = np.sqrt(nearest) * np.where(crossings % 2, -1, 1)
    return result


def cut(polygon, column):
    """The part of a polygon where this column of its points is negative"""
    result = []
    for a, b in zip(polygon, polygon[1:] + polygon[:1]):
        if a[column] < 0:
            result.append(a)
        if (a[column] < 0) != (b[column] < 0):
            result.append(a + (b - a) * (a[column] / (a[column] - b[column])))
    return result
