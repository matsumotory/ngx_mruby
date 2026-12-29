"""What the film is built with: shapes, paints, light and the picture. The coordinates are those of the engine: x to the
right, y up, z towards the reader, 1 = 241 px of a window that is 900 px high."""

import functools
import json
import math
import os
import sys
import bpy, numpy as np
from mathutils import Matrix, Vector

HERE = os.path.dirname(os.path.abspath(__file__))
ART = os.path.dirname(HERE)
sys.path[:0] = [f'{ART}/{p}' for p in ('engine/blender', 'lib')]
sys.dont_write_bytecode = True
import look, materials as mt, parts, render as ph, scene as st  # noqa: E402
from grade import blurred, tone, write_png  # noqa: E402

UP = st.UPRIGHT
T, RX, RY, RZ = (
    (lambda *v: Matrix.Translation(v)),
    (lambda a: Matrix.Rotation(a, 4, 'X')),
    (lambda a: Matrix.Rotation(a, 4, 'Y')),
    (lambda a: Matrix.Rotation(a, 4, 'Z')),
)
TAU = math.tau


def smooth(a, b, x):
    k = min(1.0, max(0.0, (x - a) / (b - a))) if a != b else float(x >= b)
    return k * k * (3 - 2 * k)


def mix(a, b, k):
    return a + (b - a) * k


def clamp(x, a=0.0, b=1.0):
    return min(b, max(a, x))


# ---- Shapes, as (points, faces) ----


def lathe(profile, segments=96, cap=True):
    """Turned around z from (radius, z)"""
    return parts.turned([[p] * segments for p in profile], end='cap' if cap and profile[-1][0] > 1e-6 else None)


def soft(profile, by):
    """Takes the corners off a profile."""
    out = [profile[0]]
    for before, corner, after in zip(profile, profile[1:], profile[2:]):
        b, c, a = map(np.array, (before, corner, after))
        i, o = c - b, a - c
        li, lo = np.linalg.norm(i), np.linalg.norm(o)
        ni, no = min(by, li * 0.45), min(by, lo * 0.45)
        s, e = c - i / max(li, 1e-9) * ni, c + o / max(lo, 1e-9) * no
        out += [tuple((1 - t) ** 2 * s + 2 * t * (1 - t) * c + t * t * e) for t in (0, 0.33, 0.66, 1)]
    return [*out, profile[-1]]


def ring(outer, inner, z0, z1, by=0.004, segments=96):
    """A ring with soft edges"""
    p = soft([(inner, z0), (outer, z0), (outer, z1), (inner, z1), (inner, z0)], by)
    return parts.turned([[q] * segments for q in p])


def grooved(outer, inner, z0, z1, count, depth, by=0.004):
    """A ring with grooves along its axis"""
    seg = count * 6
    p = soft([(inner, z0), (outer, z0), (outer, z1), (inner, z1), (inner, z0)], by)
    return parts.turned(
        [
            [(r - (depth if r > outer - by * 1.5 and (i * count / seg) % 1 < 0.5 else 0), z) for i in range(seg)]
            for r, z in p
        ]
    )


def prism(outline, z0, z1, by=0.004):
    """A plate from the outline of its front, with its edges cut"""
    o = np.array(outline, float)
    n = len(o)

    def inset(d):
        out = []
        for i in range(n):
            a, b, e = o[i - 1], o[i], o[(i + 1) % n]
            u, v = b - a, e - b
            u, v = u / np.linalg.norm(u), v / np.linalg.norm(v)
            nu, nv = np.array([-u[1], u[0]]), np.array([-v[1], v[0]])
            m = nu + nv
            m /= max(1e-6, m @ m) / 2
            out.append(b + m * d)
        return np.array(out)

    area = sum(o[i - 1][0] * o[i][1] - o[i][0] * o[i - 1][1] for i in range(n))
    s = 1 if area > 0 else -1
    if s < 0:
        o = o[::-1]
    layers = [(0, z0), (0, z1 - by), (by * 0.3, z1 - by * 0.3), (by, z1)]
    pts = [(*q, z) for d, z in layers for q in inset(d)]
    faces = [
        (a * n + i, a * n + (i + 1) % n, (a + 1) * n + (i + 1) % n, (a + 1) * n + i)
        for a in range(len(layers) - 1)
        for i in range(n)
    ]
    faces += [tuple(range((len(layers) - 1) * n, len(layers) * n)), tuple(reversed(range(n)))]
    return pts, faces


def rounded_box(w, h, z0, z1, r, by=0.004, steps=6):
    out = []
    for cx, cy, a0 in (
        (w / 2 - r, h / 2 - r, 0),
        (-w / 2 + r, h / 2 - r, 90),
        (-w / 2 + r, -h / 2 + r, 180),
        (w / 2 - r, -h / 2 + r, 270),
    ):
        out += [
            (cx + r * math.cos(math.radians(a0 + 90 * i / steps)), cy + r * math.sin(math.radians(a0 + 90 * i / steps)))
            for i in range(steps + 1)
        ]
    return prism(out, z0, z1, by)


class Group:
    """An empty that carries things. `at` is its matrix in its parent, or in the engine."""

    def __init__(self, name, parent=None, at=None):
        self.o = bpy.data.objects.new(name, None)
        bpy.context.scene.collection.objects.link(self.o)
        self.root = parent is None
        if parent:
            self.o.parent = parent.o
        self.at(at or Matrix())

    def at(self, matrix):
        self.o.matrix_basis = UP @ matrix if self.root else matrix

    def add(self, shape, material, matrix=None, sharp=35, name='part', light=None):
        points, faces = shape
        thing = parts.add_mesh(name, np.array(points, float), faces, material, sharp)
        thing.parent = self.o
        thing.matrix_basis = matrix or Matrix()
        if light:
            thing.lightgroup = light
        return thing

    def pipe(self, places, radius, material, bend=0.06, light=None, taper=None):
        """Straight pieces with a bend at each place, or with bend=None a cable that hangs freely through all of them"""
        points = [Vector(p) for p in places]
        line = [points[0]] if bend is not None else hanging(points)[:-1]
        for b, c, a in zip(points, points[1:], points[2:]) if bend is not None else ():
            i, o = (c - b), (a - c)
            d = min(bend, i.length * 0.49, o.length * 0.49)
            s, e = c - i.normalized() * d, c + o.normalized() * d
            line += [(1 - t) ** 2 * s + 2 * t * (1 - t) * c + t * t * e for t in np.linspace(0, 1, 13)]
        line.append(points[-1])
        curve = bpy.data.curves.new('pipe', 'CURVE')
        curve.dimensions, curve.bevel_depth, curve.bevel_resolution, curve.use_fill_caps = '3D', radius, 10, True
        s = curve.splines.new('POLY')
        s.points.add(len(line) - 1)
        for k, (p, q) in enumerate(zip(s.points, line)):
            p.co, p.radius = (*q, 1), taper(k / (len(line) - 1)) if taper else 1
        s.use_smooth = True
        curve.materials.append(material)
        o = parts.add_object('pipe', curve)
        o.parent = self.o
        if light:
            o.lightgroup = light
        return o

    def nut(self, at, axis, size, length, material, turn=0.2):
        r = Vector((0, 0, 1)).rotation_difference(Vector(axis)).to_matrix().to_4x4()
        return [
            self.add(
                parts.hexagon_head(size, length / 2, flat=0.97, chamfer=20, top=((0.94, 0), (0.5, 0))),
                material,
                T(*at) @ r @ RX(way) @ RZ(turn),
                24,
                'nut',
            )
            for way in (0, math.pi)
        ]

    def bolt(self, at, size, gold, dark, axis=(0, 0, 1), turn=0.0):
        r = T(*at) @ Vector((0, 0, 1)).rotation_difference(Vector(axis)).to_matrix().to_4x4() @ RZ(turn)
        self.add(
            parts.turned(
                [
                    [p] * 32
                    for p in soft(
                        [(size, 0), (size, size * 0.62), (size * 0.8, size * 0.8), (size * 0.56, size * 0.8)],
                        size * 0.12,
                    )
                ]
            ),
            gold,
            r,
            50,
            'bolt',
        )
        h = [
            [
                (size * 0.56 / math.cos((TAU * i / 48 + math.pi / 6) % (math.pi / 3) - math.pi / 6) * 0.9, z)
                for i in range(48)
            ]
            for z in (size * 0.8, size * 0.3)
        ]
        self.add(parts.turned(h, end='cap'), dark, r, 30, 'bolt')
        self.add(parts.turned([[(size * 0.57, size * 0.8)] * 48, h[0]]), gold, r, 30, 'bolt')

    def text(self, words, size, material, matrix, font='mono', align='CENTER', depth=0.002, spacing=1.0, light=None):
        t = bpy.data.curves.new('text', 'FONT')
        t.body, t.size, t.font = words, size, face(font)
        t.align_x, t.align_y = align, 'CENTER'
        t.extrude, t.space_character, t.resolution_u = depth, spacing, 6
        t.materials.append(material)
        o = parts.add_object('text', t)
        o.parent = self.o
        o.matrix_basis = matrix
        if light:
            o.lightgroup = light
        return o


def hanging(points, n=28):
    """A curve without corners through all the places (Catmull and Rom, with the root of the distance as the time)"""
    p = [points[0] * 2 - points[1], *points, points[-1] * 2 - points[-2]]
    line = []
    for a, b, c, d in zip(p, p[1:], p[2:], p[3:]):
        t = [0.0]
        [t.append(t[-1] + math.sqrt((y - x).length)) for x, y in ((a, b), (b, c), (c, d))]
        for k in range(n):
            u = mix(t[1], t[2], k / n)
            go = lambda x, y, s, e: x * ((e - u) / (e - s)) + y * ((u - s) / (e - s))
            ab, bc, cd = go(a, b, t[0], t[1]), go(b, c, t[1], t[2]), go(c, d, t[2], t[3])
            line.append(go(go(ab, bc, t[0], t[2]), go(bc, cd, t[1], t[3]), t[1], t[2]))
    return [*line, points[-1]]


@functools.lru_cache(None)
def face(name):
    return bpy.data.fonts.load(
        f'{ART}/engine/fonts/' + {'mono': 'ngx-mono-500.woff2', 'plate': 'barlow-condensed-600.woff2'}[name]
    )


# ---- Paints and lights ----


def paints(scheme='midnight'):
    def of(name, tag='', **over):
        own = f'{scheme}/{name}'
        n = {**mt.tuned(name, scheme, tag), **over}
        n['shade'] = n.get('shade', 1.0) * look.DARKER.get(own, 1.0)
        return mt.paint(
            name,
            scheme,
            tag=tag,
            edge=None,
            sparkle=look.SPARKLE,
            double=look.DOUBLE if name == 'armor' else 0.0,
            aside=True,
            body=look.BODY.get(own, look.BODY.get(name, look.BODY[None])),
            **n,
        )

    p = dict(
        gold=of('gold'),
        bright=of('gold', 'bright', rough=0.13),
        navy=of('armor'),
        copper=of('copper'),
        silver=of('silver'),
        steel=of('silver', 'steel', shade=0.55, rough=0.26),
        frame=of('frame'),
        blade=of('silver', 'blade', shade=0.20, rough=0.30),
        black=of('black'),
        rubber=of('rubber'),
        trim=of('trim'),
    )
    p['dark'] = plain('dark', (0.003, 0.003, 0.004), 0.6)
    p['ink'] = plain('ink', (0.70, 0.69, 0.66), 0.5)
    p['goldink'] = plain('goldink', (0.62, 0.43, 0.10), 0.45)
    p['glass'] = glass()
    p['clear'] = glass(0.012, 0.95)
    return p


def plain(name, color, roughness):
    m, g = mt.material(name)
    g.surface(g.principled(base_color=color, roughness=roughness))
    return m


def glass(straight=0.03, through=0.9):
    m, g = mt.material('glass')
    f = g.abs(g.dot(g.normal, g.incoming))
    c = g.math('POWER', through, 1.0 / g.max(f, 0.16))
    g.surface(
        g.mix_shader(
            g.shader('ShaderNodeBsdfTransparent', {'Color': g.pack(c, c, c)}),
            g.shader('ShaderNodeBsdfAnisotropic', {'Color': (1, 1, 1), 'Roughness': 0.04}),
            straight + 0.95 * (1.0 - f) ** 4.6,
        )
    )
    return m


class Lamp:
    """Glass that shines white, for what is open, or red, for what a rule has stopped: set(white, red)"""

    def __init__(self, name, base=(0.05, 0.05, 0.058)):
        self.m, g = mt.material(name)
        self.v = [g.node('ShaderNodeValue') for _ in range(2)]
        body = g.principled(base_color=base, roughness=0.12, specular_ior_level=0.6)
        for v, color in zip(self.v, ((1.0, 0.90, 0.76), (1.0, 0.018, 0.035))):
            v.outputs[0].default_value = 0.0
            body = g.add_shader(body, g.emission(color, mt.Val(g, v.outputs[0])))
        g.surface(body)

    def set(self, white, red=0.0):
        for v, s in zip(self.v, (white, red)):
            v.outputs[0].default_value = s


class Glow:
    """A material that shines, whose strength and color change: set(strength)"""

    def __init__(self, name, color, base=None, rough=0.12, tail=False):
        self.m, g = mt.material(name)
        self.m['clear'] = base is None  # One sees through it where it does not shine.
        self.v = g.node('ShaderNodeValue')
        self.v.outputs[0].default_value = 0.0
        s = mt.Val(g, self.v.outputs[0])
        if tail:
            s = s * g.smooth(0.0, 1.0, g.attribute('along')) ** 2.0
        light = g.emission(color, s)
        body = g.principled(base_color=base, roughness=rough, specular_ior_level=0.6) if base else g.clear()
        g.surface(g.add_shader(body, light))

    def set(self, strength):
        self.v.outputs[0].default_value = strength
