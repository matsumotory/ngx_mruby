"""The back of the large wheel: seven pockets with a tool in each, their irises, and the plugs of two clients"""

from kit import *

TOOLS = ['search', 'fetch', 'write', 'list', 'export', 'archive', 'purge']
WHERE = {
    'search': 0,
    'fetch': 1,
    'write': 6,
    'list': 2,
    'export': 5,
    'archive': 3,
    'purge': 4,
}  # places, clockwise from the top
R0, HOLE = 0.735, 0.108
angle_of = lambda name: math.pi / 2 - TAU * WHERE[name] / 7


def holed(count, inner, outer, center, hole, z0, z1, gap=0.012, rays=72):
    """The parts of a ring with a round hole in each: a list of shapes"""
    shapes = []
    for s in range(count):
        mid = math.pi / 2 - TAU * s / count
        c = np.array([center * math.cos(mid), center * math.sin(mid)])
        half = math.pi / count - gap

        def reach(a):
            d = np.array([math.cos(a), math.sin(a)])
            best = 9.0
            for rad in (outer, inner):
                b = c @ d
                q = b * b - (center**2 - rad**2)
                if q < 0:
                    continue
                for t in ((-b + math.sqrt(q)), (-b - math.sqrt(q))):
                    if 1e-6 < t < best and (rad == inner or t > 0):
                        best = t
            for side in (mid - half, mid + half):
                n = np.array([-math.sin(side), math.cos(side)])
                u = d @ n
                if abs(u) > 1e-9 and 1e-6 < (t := -(c @ n) / u) < best:
                    best = t
            return c + d * best

        e = 0.006
        corners = [
            math.atan2(r * math.sin(mid + k) - c[1], r * math.cos(mid + k) - c[0])
            for r in (outer, inner)
            for k in (-half, half)
        ]
        angles = sorted({round(TAU * i / rays - math.pi, 6) for i in range(rays)} | {round(a, 6) for a in corners})
        n = len(angles)
        rim = np.array([reach(a) for a in angles])
        inn = np.array([c + hole * np.array([math.cos(a), math.sin(a)]) for a in angles])
        away = rim - c
        rim2 = c + away * (1 - e / np.linalg.norm(away, axis=1))[:, None]
        pts = (
            [(*p, z0) for p in rim]
            + [(*p, z1 - e) for p in rim]
            + [(*p, z1) for p in rim2]
            + [(*p, z1) for p in inn]
            + [(*p, z0) for p in inn]
        )
        shapes.append(
            (
                pts,
                [
                    (k * n + i, k * n + (i + 1) % n, (k + 1) * n + (i + 1) % n, (k + 1) * n + i)
                    for k in range(4)
                    for i in range(n)
                ],
            )
        )
    return shapes


def sector(r0, r1, a0, a1, z0, z1, steps=20):
    out = [(r1 * math.cos(a), r1 * math.sin(a)) for a in np.linspace(a0, a1, steps)] + [
        (r0 * math.cos(a), r0 * math.sin(a)) for a in np.linspace(a1, a0, steps)
    ]
    n = len(out)
    pts = [(*p, z) for z in (z0, z1) for p in out]
    h = steps
    faces = [(i, (i + 1) % n, n + (i + 1) % n, n + i) for i in range(n)]
    for z in (0, n):
        faces += [(z + i, z + i + 1, z + n - 2 - i, z + n - 1 - i) for i in range(h - 1)]
    return pts, faces


def build(rig):
    p = rig.p
    m = Group('magazine', at=T(0, 0, -0.665) @ RY(math.pi))
    a = dict(group=m, pockets={}, tools={}, plugs={})
    for s in holed(7, 0.452, 1.010, R0, HOLE + 0.050, 0, 0.030):
        m.add(s, p['navy'], sharp=30)
    m.add(ring(1.030, 1.006, -0.01, 0.040, 0.004, 160), p['gold'])
    m.add(ring(0.456, 0.440, -0.01, 0.044, 0.004, 128), p['gold'])
    m.add(lathe([(1.02, -0.012), (0.02, -0.012)], 160), p['frame'])
    names = [
        (
            R0 * math.cos(angle_of(n)),
            R0 * math.sin(angle_of(n)) + (0.222 if WHERE[n] == 0 else -0.232),
            0.058 + 0.0205 * len(n),
        )
        for n in TOOLS
    ]
    for i in range(14):
        t = TAU * i / 14
        if not any(
            abs(0.972 * math.cos(t) - x) < w + 0.035 and abs(0.972 * math.sin(t) - y) < 0.065 for x, y, w in names
        ):
            m.bolt((0.972 * math.cos(t), 0.972 * math.sin(t), 0.030), 0.015, p['gold'], p['dark'], turn=i)
    # The middle: the socket for a plug
    m.add(ring(0.400, 0.318, -0.01, 0.075, 0.010, 128), p['navy'])
    m.add(grooved(0.408, 0.392, 0.020, 0.050, 120, 0.006), p['gold'])
    m.add(ring(0.322, 0.300, -0.01, 0.083, 0.004, 128), p['bright'])
    m.add(lathe([(0.302, 0.080), (0.302, -0.10), (0.02, -0.10)], 96), p['black'])
    for i in range(7):
        t = math.pi / 2 - TAU * i / 7
        q = RZ(t)
        m.add(ring(0.030, 0.020, -0.004, 0.004, 0.001, 32), p['gold'], q @ T(0.21, 0, -0.092))
        m.add(lathe(soft([(0.017, 0), (0.017, 0.05), (0.0001, 0.05)], 0.006), 24), p['bright'], q @ T(0.21, 0, -0.10))
    for name in TOOLS:
        t = angle_of(name)
        q = RZ(t)
        x, y = R0 * math.cos(t), R0 * math.sin(t)
        o = Group(f'pocket-{name}', m, T(x, y, 0))
        o.add(grooved(HOLE + 0.066, HOLE + 0.036, 0.010, 0.058, 72, 0.005), p['gold'])
        o.add(ring(HOLE + 0.040, HOLE, 0.010, 0.066, 0.008, 96), p['silver'])
        lamp = Lamp(f'pocket-{name}')
        o.add(ring(HOLE + 0.080, HOLE + 0.066, 0.020, 0.046, 0.003, 96), lamp.m, light='light')
        o.add(lathe([(HOLE + 0.002, 0.050), (HOLE + 0.002, -0.62), (0.01, -0.62)], 72), p['black'])
        inside = Glow(f'inside-{name}', (1.0, 0.93, 0.84))
        o.add(ring(HOLE - 0.002, HOLE - 0.016, -0.115, -0.085, 0.002, 72), inside.m, light='light')
        blades = []
        for i in range(8):
            b = Group(f'blade-{name}-{i}', o)
            blades.append(b)
            # A crescent around the hole when it is open. Its pin is at one end, on the ring.
            b.add(
                sector(HOLE - 0.002, HOLE + 0.062, -0.12, 1.95, 0, 0.0034, 28), p['blade'], T(-(HOLE + 0.030), 0, 0), 20
            )
        # the light guide from the socket to the pocket, and the rod of its lock
        guide = Lamp(f'guide-{name}')
        call = Glow(f'call-{name}', (1.0, 0.97, 0.92))
        m.add(
            lathe([(0.0125, 0), (0.0125, 0.150), (0.0001, 0.150)], 24),
            guide.m,
            q @ T(0.408, 0, 0.044) @ RY(math.pi / 2),
            light='light',
        )
        m.add(lathe([(0.017, 0), (0.017, 0.150)], 32, cap=False), p['clear'], q @ T(0.408, 0, 0.044) @ RY(math.pi / 2))
        m.add(
            lathe([(0.0085, 0), (0.0085, 0.152), (0.0001, 0.152)], 24),
            call.m,
            q @ T(0.408, 0, 0.044) @ RY(math.pi / 2),
            light='light',
        )
        for s in (-1, 1):
            m.add(
                lathe([(0.007, 0), (0.007, 0.152)], 16), p['bright'], q @ T(0.406, s * 0.030, 0.040) @ RY(math.pi / 2)
            )
        for r in (0.425, 0.545):
            m.add(rounded_box(0.016, 0.086, 0.026, 0.066, 0.006, 0.003), p['gold'], q @ T(r, 0, 0))
        w = 0.058 + 0.0205 * len(name)
        h = 0.222 if WHERE[name] == 0 else -0.232
        o.add(rounded_box(w + 0.03, 0.068, 0.030, 0.040, 0.012, 0.003), p['black'], T(0, h, 0))
        o.add(rounded_box(w + 0.042, 0.080, 0.026, 0.034, 0.016, 0.003), p['gold'], T(0, h, 0))
        o.text(name, 0.062, p['ink'], T(0, h - 0.004, 0.0405), 'plate', depth=0.0008, spacing=1.06)
        tool = Group(f'tool-{name}', o)
        make_tool(tool, name, p)
        a['pockets'][name] = dict(blades=blades, lamp=lamp, guide=guide, call=call, inside=inside)
        a['tools'][name] = tool
    for client, body, lugs in (
        ('reader', 'silver', ('search', 'fetch')),
        ('writer', 'gold', ('search', 'fetch', 'write')),
    ):
        q = Group(f'plug-{client}', m)
        a['plugs'][client] = q
        q.add(
            lathe(
                soft(
                    [
                        (0.10, -0.09),
                        (0.292, -0.09),
                        (0.292, 0.10),
                        (0.312, 0.11),
                        (0.312, 0.26),
                        (0.290, 0.275),
                        (0.262, 0.300),
                        (0.262, 0.312),
                        (0.02, 0.312),
                    ],
                    0.012,
                ),
                128,
            ),
            p[body],
        )
        q.add(grooved(0.322, 0.306, 0.125, 0.245, 90, 0.008), p['black'])
        q.add(ring(0.270, 0.236, 0.300, 0.322, 0.005, 128), p['bright'])
        q.add(lathe(soft([(0.236, 0.314), (0.02, 0.314)], 0.001), 96), p['black'])
        q.text(client, 0.112, g_ink(p), T(0, -0.004, 0.3155), 'plate', depth=0.001, spacing=1.05)
        for n in lugs:
            q.add(rounded_box(0.060, 0.050, -0.075, 0.012, 0.010, 0.004), p['bright'], RZ(angle_of(n)) @ T(0.306, 0, 0))
        c = Glow(f'cable-{client}', (1.0, 0.97, 0.92))
        q.cable = c
        # The cable leaves between two pockets at the lower left.
        d = Vector((math.cos(math.radians(219)), math.sin(math.radians(219)), 0))
        way = [
            (0, 0, 0.17),
            d * 0.44 + Vector((0, 0, 0.17)),
            d * 1.05 + Vector((0, 0, 0.30)),
            d * 1.7 + Vector((-0.5, 0, 0.55)),
            d * 2.6 + Vector((-2.2, 0.3, 0.9)),
            d * 3.4 + Vector((-5.5, 0.95, 1.0)),
            d * 4 + Vector((-10, 1.3, 0.8)),
        ]
        one, two = q.pipe(way, 0.013, c.m, None, light='light'), q.pipe(way, 0.042, p['clear'], None)
        one.visible_glossy = two.visible_glossy = False
        line = hanging([Vector(w) for w in way])
        went = 0.0
        for u, v in zip(line, line[1:]):  # gold sleeves on the glass, as on the pipes
            if went < 0.62 <= went + (v - u).length:
                q.add(
                    ring(0.054, 0.040, -0.035, 0.035, 0.005, 48),
                    p['gold'],
                    T(*v) @ Vector((0, 0, 1)).rotation_difference(v - u).to_matrix().to_4x4(),
                ).visible_glossy = False
                went = 0.0
            else:
                went += (v - u).length
        at = d * 0.33 + Vector((0, 0, 0.17))
        r = Vector((0, 0, 1)).rotation_difference(d).to_matrix().to_4x4()
        q.add(ring(0.072, 0.040, 0, 0.07, 0.006, 48), p['gold'], T(*at) @ r)
        q.nut(tuple(d * 0.43 + Vector((0, 0, 0.17))), tuple(d), 0.070, 0.06, p['gold'])
    a['all'] = [o for o in m.o.children_recursive if o.type != 'EMPTY']
    return a


def g_ink(p):
    return p['ink']


def make_tool(t, name, p):
    """A tool that lies along z, with its point at .30"""
    s, k, gold, br = p['silver'], p['steel'], p['gold'], p['bright']
    t.add(lathe(soft([(0.084, -0.30), (0.084, -0.10), (0.070, -0.09), (0.070, -0.02), (0.0001, -0.02)], 0.006), 72), k)
    t.add(grooved(0.090, 0.070, -0.20, -0.13, 48, 0.005), gold)
    t.add(ring(0.076, 0.050, -0.075, -0.055, 0.003, 72), br)
    if name == 'search':
        t.add(
            lathe(
                soft(
                    [
                        (0.058, -0.03),
                        (0.058, 0.10),
                        (0.078, 0.13),
                        (0.078, 0.235),
                        (0.070, 0.245),
                        (0.064, 0.245),
                        (0.064, 0.20),
                        (0.02, 0.20),
                    ],
                    0.005,
                ),
                96,
            ),
            s,
        )
        t.add(ring(0.083, 0.070, 0.150, 0.170, 0.003, 96), gold)
        t.add(ring(0.083, 0.070, 0.205, 0.222, 0.003, 96), br)
        t.add(
            lathe([(0.063 * math.cos(a), 0.212 + 0.052 * math.sin(a)) for a in np.linspace(0, 1.55, 16)], 64),
            p['clear'],
        )
        t.add(lathe([(0.060, 0.205), (0.030, 0.19), (0.02, 0.19)], 48), p['dark'])
    elif name == 'fetch':
        t.add(lathe(soft([(0.052, -0.03), (0.052, 0.06), (0.074, 0.075), (0.074, 0.115), (0.02, 0.115)], 0.005), 72), s)
        t.add(ring(0.079, 0.060, 0.085, 0.102, 0.003, 72), gold)
        for i in range(3):
            f = RZ(TAU * i / 3 + 0.5)
            t.add(
                prism(
                    [
                        (0.030, 0.10),
                        (0.074, 0.10),
                        (0.098, 0.19),
                        (0.080, 0.275),
                        (0.036, 0.315),
                        (0.026, 0.300),
                        (0.058, 0.262),
                        (0.066, 0.195),
                    ],
                    -0.016,
                    0.016,
                    0.005,
                ),
                br,
                f @ RX(math.pi / 2),
            )
            t.bolt((0, 0, 0), 0.001, gold, p['dark'])
            t.add(
                lathe([(0.012, -0.020), (0.012, 0.020), (0.001, 0.020)], 20),
                gold,
                f @ T(0.066, 0, 0.125) @ RX(math.pi / 2),
            )
    elif name == 'write':
        t.add(
            lathe(
                soft(
                    [
                        (0.055, -0.03),
                        (0.055, 0.075),
                        (0.066, 0.085),
                        (0.066, 0.15),
                        (0.052, 0.17),
                        (0.020, 0.285),
                        (0.006, 0.325),
                        (0.0008, 0.33),
                    ],
                    0.003,
                ),
                72,
            ),
            gold,
        )
        t.add(grooved(0.070, 0.050, 0.090, 0.142, 40, 0.005), k)
        t.add(ring(0.054, 0.040, 0.168, 0.178, 0.002, 64), br)
        t.add(
            rounded_box(0.0025, 0.10, 0, 0.002, 0.001, 0.0004), p['dark'], T(0, -0.033, 0.235) @ RX(math.radians(-71))
        )
    elif name == 'list':
        prof = [(0.050, -0.03)]
        for i, r in enumerate((0.076, 0.064, 0.052, 0.040, 0.028)):
            prof += [(r, 0.02 + 0.055 * i), (r, 0.070 + 0.055 * i)]
        t.add(lathe(soft([*prof, (0.002, 0.325)], 0.003), 72), br)
        [
            t.add(
                lathe([(0.079 - 0.012 * i, 0.040 + 0.055 * i), (0.079 - 0.012 * i, 0.050 + 0.055 * i)], 64, cap=False),
                k,
            )
            for i in range(4)
        ]
    elif name == 'export':
        t.add(
            lathe(
                soft(
                    [
                        (0.054, -0.03),
                        (0.054, 0.10),
                        (0.082, 0.16),
                        (0.034, 0.30),
                        (0.026, 0.30),
                        (0.026, 0.20),
                        (0.001, 0.20),
                    ],
                    0.004,
                ),
                72,
            ),
            s,
        )
        t.add(ring(0.086, 0.070, 0.150, 0.172, 0.003, 72), gold)
    elif name == 'archive':
        t.add(lathe(soft([(0.040, -0.03), (0.040, 0.16), (0.001, 0.16)], 0.004), 48), s)
        t.add(rounded_box(0.150, 0.150, 0.16, 0.235, 0.014, 0.006), k)
        t.add(rounded_box(0.120, 0.120, 0.235, 0.25, 0.010, 0.003), br)
    else:
        t.add(lathe(soft([(0.050, -0.03), (0.050, 0.30), (0.001, 0.30)], 0.004), 48), k)
        for i in range(6):
            t.add(
                prism([(0.040, 0), (0.088, 0.012), (0.082, 0.036), (0.040, 0.030)], 0.06, 0.30, 0.004),
                br,
                RZ(TAU * i / 6),
            )


def pose(a, s):
    get = s.get
    shown = get('shown', True)
    for o in a['all']:
        o.hide_render = not shown
    if not shown:
        return
    get = s.get
    opened = get('iris', {})
    lamps = get('allowed', {})
    out = get('tools', {})
    guides = get('guides', {})
    calls = get('calls', {})
    for name, k in a['pockets'].items():
        o = opened.get(name, 0.0)
        for i, b in enumerate(k['blades']):
            b.at(RZ(TAU * i / 8) @ T(HOLE + 0.030, 0, 0.004 + 0.0042 * i) @ RZ(mix(0.98, 0.0, o)))
        red = get('refused', {}).get(name, 0.0)
        k['lamp'].set(lamps.get(name, 0.0), red)
        k['guide'].set(guides.get(name, 0.0), 0.5 * red)
        k['call'].set(calls.get(name, 0.0))
        k['inside'].set(1.6 * smooth(0.2, 1, o) + get('passed', {}).get(name, 0.0))
        e = out.get(name, 0.0)
        a['tools'][name].at(T(0, 0, mix(-0.40, 0.20, e)) @ RZ(e * 1.2 + get('spin', {}).get(name, 0.0)))
    for client, q in a['plugs'].items():
        z = get('plugs', {}).get(client, 1.0)
        visible = z < 0.999
        # Straight out of the socket first, and then away to where its cable comes from
        aside = 3.0 * smooth(0.16, 1.0, z) ** 1.25
        q.at(T(-0.777 * aside, -0.629 * aside, 1.75 * z**0.8) @ RZ(-0.7 * smooth(0.1, 1, z)))
        q.cable.set(get('cables', {}).get(client, 0.0))
        for o in q.o.children:
            o.hide_render = not visible
