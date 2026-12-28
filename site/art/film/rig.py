"""The engine of the film with the mechanisms inside it, and what it does at a moment: Rig().pose(state)"""

from kit import *
import magazine

ANGLES = [135, 45, 225, 315]  # of the arms: upper left, upper right, lower left, lower right
FIRST, STEP, THICK, FINS = 0.622, (1.128 - 0.622) / 16, 0.0118, 16
EXT = 0.95  # how far the head of an arm moves out
Y0, REACH = 0.615, 1.185  # where the used tokens start, and how long 200 of them are
arm = lambda k: RZ(math.radians(ANGLES[k] - 90))
INTAKE = T(0, 1.603, 0.045) @ RX(0.61 - math.pi / 2)
OUT = RX(-math.pi / 2)  # turns z to y


def spread(y, stepped=True):
    if y <= FIRST - 0.002:
        return 0.0
    if y >= 1.120:
        return 1.0
    i = math.floor((y - FIRST) / STEP + 1e-3)
    r, t = (y - FIRST) / STEP - i, THICK / STEP
    return (
        (y - FIRST) / (1.128 - FIRST)
        if not stepped
        else (i / FINS if r <= t * 1.05 else (i + (r - t) / (1 - t)) / FINS)
    )


class Rig:
    def __init__(self, scheme='midnight', form='pc'):
        self.scene = parts.new_scene()
        self.form = form
        self.studio = json.load(open(mt.work('studio.json')))
        self.p = paints(scheme)
        self.e = st.load(mt.work('engine.glb'), ph.paint_of(scheme, 0))
        self.engine = [o for n, o in self.e.items() if n != 'gem']
        for o in self.engine:
            o.visible_transmission = False
        self.own = []  # what is not of the engine
        before = set(self.scene.objects)
        self.light_glows()
        self.stretch(0)
        self.meter = self.build_meter()
        self.build_hub()
        self.build_flows()
        self.magazine = magazine.build(self)
        self.bars, self.bar_at, self.bar_from = {}, {}, {}
        self.bars_wanted()
        self.own = [o for o in self.scene.objects if o not in before and o.type in ('MESH', 'CURVE', 'FONT')]
        self.light()
        self.traces = [s for m in bpy.data.materials if m.name.startswith('armor.decal') for s in trace(m)]

    # ---- light ----

    def light_glows(self):
        W, R, A = (1.0, 0.97, 0.92), (1.0, 0.018, 0.035), (1.0, 0.50, 0.09)
        self.g = dict(
            request=Glow('request', W),
            tail=Glow('tail', W, tail=True),
            amber=Glow('amber', A),
            new=Glow('new', (1.0, 0.62, 0.20)),
            limit=Glow('limit', R, (0.16, 0.002, 0.008)),
            code=Glow('code', (1.0, 0.96, 0.90)),
            fresh=Glow('fresh', (1.0, 0.97, 0.92)),
            hot=Glow('hot', (1.0, 0.05, 0.07)),
            port_a=Glow('port_a', W),
            port_b=Glow('port_b', W),
            red=Glow('red', R),
            spark=Glow('spark', W),
        )

    def light(self):
        eng, new = self.engine, self.own
        behind = [o for o in eng if o.name.startswith(('wheel', 'pipe', 'frame'))]
        for l in look.LAMPS:
            l.setdefault('only', 'engine')
        gold = [o for o in new if o.data.materials and o.data.materials[0].name.startswith(('gold', 'bright'))]
        st.lamps(
            {
                'engine': eng + new,
                'gear': behind,
                'rest': [o for o in eng if o not in behind] + new,
                'lower': [
                    o for o in eng if o.name == 'body' or (o.name.endswith(('-2', '-3')) and 'petal' not in o.name)
                ],
                'ring': [self.e['ring'], *gold],
            }
        )
        near = bpy.data.collections.new('near')
        for o in eng + new:
            near.objects.link(o)
        for o in self.scene.objects:
            if o.name.startswith('light.') and not o.light_linking.receiver_collection:
                o.light_linking.receiver_collection = near
        for name, c, n, along, half, strength in (
            ('rear-top', (-1.2, 3.4, -4.6), (0.12, -0.62, 0.78), (1, 0, 0), (2.6, 0.8), 5.5),
            ('rear-side', (-4.6, 0.4, -3.2), (0.86, 0, 0.5), (0, 1, 0), (2.2, 0.5), 7.0),
            ('rear-low', (2.6, -2.2, -4.4), (-0.4, 0.45, 0.8), (1, 0, 0), (1.6, 0.5), 2.2),
            ('rear-flat', (-1.7, 0.5, -6.0), (0.25, -0.05, 0.97), (1, 0, 0), (1.6, 1.2), 1.1),
        ):
            given = dict(
                center=c,
                normal=n,
                along=along,
                half=half,
                strength=strength,
                color=(1, 0.985, 0.96),
                soft=0.4,
                only='near',
            )
            _, u, q = st.axes_of(given)
            o = st.shine(
                f'light.{name}',
                st.rectangle(name, c, u * half[0], q * half[1]),
                'rear',
                ('diffuse', 'glossy', 'transmission'),
                functools.partial(st.light_of, given),
                'FRONT',
            )
            o.light_linking.receiver_collection = near
        st.sky()
        v = self.studio['views']['see-pc']
        # A round wall whose band of light is always behind the engine, wherever the camera is
        wide = 9.0 if self.form == 'pc' else 14.0  # the camera of a tall picture goes further back

        def around(g):
            x, y, z = st.place(g)
            high = (y + 1.18) * (9.0 / wide)
            self.behind = g.node('ShaderNodeCombineXYZ')
            self.behind.inputs[2].default_value = -1.0
            way = g.math('DIVIDE', x, wide), g.math('DIVIDE', z, wide)
            split = g.node('ShaderNodeSeparateXYZ')
            g.tree.links.new(self.behind.outputs[0], split.inputs[0])
            along = way[0] * mt.Val(g, split.outputs[0]) + way[1] * mt.Val(g, split.outputs[2])
            across = way[0] * mt.Val(g, split.outputs[2]) - way[1] * mt.Val(g, split.outputs[0])
            width = g.lerp(0.24, 0.50, g.math('GREATER_THAN', high, 0.0))
            side = g.exp((across + 0.12) * (across + 0.12) * -9.0) * g.smooth(-0.2, 0.5, along)
            light = 0.150 * g.exp(high * high * -1.0 / width) + 0.020 * g.exp(g.max(high, 0.0) / -1.5) + 0.0035
            return g.emission(st.ROOM, light * g.lerp(0.13, 1.0, side) + 0.0012)

        disk = parts.turned([[(wide, 0)] * 180, [(0.001, 0)] * 180])
        self.stage = parts.add_mesh('stage', np.array(disk[0]), disk[1], None)
        self.stage.matrix_world = UP @ T(0, self.studio['floor'], 0) @ RX(-math.pi / 2)
        o = st.shine(
            'round',
            st.turned('round', [(wide, -wide), (wide, 2.2 * wide)], 180),
            'studio',
            ('camera', 'glossy'),
            around,
            'NONE',
            RX(-math.pi / 2),
        )
        self.round = o
        o.lightgroup = 'studio'
        self.room = [
            st.wall(v['band']),
            st.floor(self.studio['floor']),
            st.red_light(self.studio['floor'], self.studio['outlet'], eng),
        ]
        st.ruby(self.e['gem'], (0, 0, self.studio['ruby']['z']), self.studio['ruby']['radius'], v['camera'], eng + new)
        self.stage.data.materials.clear()
        self.stage.data.materials.append(self.room[1].data.materials[0])
        for o in self.scene.objects:
            if o.lightgroup in {l['name'] for l in look.LAMPS} | {'wall'}:
                o.lightgroup = 'studio'
            elif o.lightgroup in ('room', 'lamp', 'beam'):
                o.lightgroup = 'ruby'  # `cup` and `fire`, what it lights up when it is bright, stay for themselves (grade() in timeline.py)
        self.scene.world.lightgroup = 'studio'
        self.dimmers = {'front': [], 'rear': [], 'beam': [], 'round': []}
        for o in self.scene.objects:
            if o.lightgroup == 'rear':
                o.lightgroup, kind = 'studio', 'rear'
            elif o.name == 'round':
                kind = 'round'
            elif o.lightgroup == 'studio' and o.type == 'MESH' and (o.name.startswith('light.') or o.name == 'wall'):
                kind = 'front'
            elif o.name in ('beam', 'floor.spot'):
                kind = 'beam'
            elif o.name == 'round':
                kind = 'round'
            else:
                continue
            self.dimmers[kind] += dimmer(o.data.materials[0])
        beam = self.scene.objects.get('beam')
        if beam:
            beam.visible_camera = True

    # ---- the arms ----

    def stretch(self, k):
        """Gives the pieces of an arm a second shape, in which its head is far out and its fins stand apart"""
        for name in ('bank', 'frame-bank', 'rod-a', 'rod-b', 'pipe'):
            o = self.e[f'{name}-{k}']
            o.data = o.data.copy()
            m = o.data
            co = np.empty(len(m.vertices) * 3, np.float32)
            m.vertices.foreach_get('co', co)
            co = co.reshape(-1, 3)
            if name in ('frame-bank', 'bank'):
                import bmesh

                b = bmesh.new()
                b.from_mesh(m)
                gone = []
                names = [x.name.split('.')[0] if x else '' for x in m.materials]
                for f in b.faces:
                    ys = [v.co.y for v in f.verts]
                    lo, hi = min(ys), max(ys)
                    near = max(math.hypot(v.co.x, v.co.z) for v in f.verts)
                    if name == 'frame-bank' and 0.60 < lo and hi < 1.14 and 0.012 < hi - lo < 0.034:
                        gone.append(f)  # the wall between the fins
                    if name == 'bank' and names[f.material_index].startswith('copper') and near < 0.16 and hi < 0.85:
                        gone.append(f)  # the sleeve
                bmesh.ops.delete(b, geom=gone, context='FACES')
                b.to_mesh(m)
                b.free()
                m.shade_smooth()
                co = np.empty(len(m.vertices) * 3, np.float32)
                m.vertices.foreach_get('co', co)
                co = co.reshape(-1, 3)
            o.shape_key_add(name='Basis')
            key = o.shape_key_add(name='out')
            moved = co.copy()
            fins = (np.abs(co[:, 0]) < 0.33) & (np.abs(co[:, 2]) < 0.33) & (name in ('frame-bank', 'bank'))
            if name == 'frame-bank':  # the fins open to the reader
                front = fins & (co[:, 1] > 0.60) & (co[:, 1] < 1.14) & (co[:, 2] > -0.06)
                moved[front, 2] = -0.06 + (co[front, 2] + 0.06) * 0.06
            if name == 'bank':
                tips = (
                    fins
                    & (co[:, 1] > 0.612)
                    & (co[:, 1] < 1.14)
                    & (co[:, 2] > -0.06)
                    & (np.abs(co[:, 0]) + np.abs(co[:, 2]) > 0.30)
                )
                moved[tips, 2] = -0.06 + (co[tips, 2] + 0.06) * 0.06
                ties = (
                    (np.abs(np.abs(co[:, 0]) - 0.15) < 0.016)
                    & (np.abs(np.abs(co[:, 2]) - 0.15) < 0.016)
                    & (co[:, 1] > 0.55)
                    & (co[:, 1] < 1.32)
                )
                moved[ties, 0] = co[ties, 0] + np.sign(co[ties, 0]) * 0.052
                moved[ties & (co[:, 2] > 0), 2] = co[ties & (co[:, 2] > 0), 2] - 0.10
            if name.startswith('rod'):
                moved[:, 0] = np.sign(co[:, 0]) * (0.215 + (np.abs(co[:, 0]) - 0.10) * 0.3) + (
                    co[:, 0] - np.sign(co[:, 0]) * np.abs(co[:, 0])
                )
            moved[:, 1] += [EXT * spread(float(y), bool(f)) for y, f in zip(co[:, 1], fins)]
            key.data.foreach_set('co', moved.ravel())
            o['out'] = 1

    def build_meter(self):
        """Inside the arm: a glass tube, the used tokens as gold washers, their light, and the limit"""
        p, g = self.p, self.g
        m = Group('meter', at=arm(0))
        a = {}
        a['tube'] = m.add(lathe([(0.150, 0), (0.150, 1)], 96, cap=False), p['clear'], name='tube')
        a['core'] = m.add(lathe([(0.030, 0), (0.030, 1), (0.0001, 1)], 32), g['amber'].m, name='amber', light='light')
        washer = lathe(
            soft([(0.045, 0), (0.134, 0), (0.134, 0.0215), (0.045, 0.0215), (0.045, 0)], 0.0045), 96, cap=False
        )
        apart = {9, 18, 29}  # counted from the hub: the last washer of an answer is a dark one
        a['washers'] = [m.add(washer, p['bright'], name='washer') for i in range(48)]
        for i, w in enumerate(a['washers']):
            w.data = a['washers'][0].data
        a['dark'] = m.add(washer, p['black'], name='washer-dark').data
        a['apart'] = apart
        bpy.data.objects.remove([o for o in m.o.children if o.data is a['dark']][0])
        a['head'] = m.add(
            lathe(
                soft(
                    [(0.137, 0), (0.137, 0.030), (0.100, 0.044), (0.050, 0.044), (0.050, 0.030), (0.020, 0.030)], 0.005
                ),
                96,
            ),
            p['silver'],
            name='washer-head',
        )
        a['new'] = m.add(lathe([(0.037, 0), (0.037, 1), (0.0001, 1)], 32), g['new'].m, name='amber-new', light='light')
        r = a['limit'] = Group('limit', m)
        r.add(grooved(0.205, 0.152, -0.030, -0.010, 80, 0.006), p['gold'], OUT)
        r.add(grooved(0.205, 0.152, 0.010, 0.030, 80, 0.006), p['gold'], OUT)
        r.add(ring(0.198, 0.150, -0.010, 0.010, 0.003), g['limit'].m, OUT, light='ruby')
        r.add(ring(0.147, 0.120, -0.004, 0.004, 0.001), g['limit'].m, OUT, light='ruby')
        s = a['stop'] = Group('stop', m)
        s.add(
            lathe(
                soft([(0.134, 0), (0.134, 0.05), (0.085, 0.075), (0.03, 0.075), (0.03, 0.40), (0.0001, 0.40)], 0.006)
            ),
            p['silver'],
            OUT,
        )
        a['group'] = m
        return a

    # ---- the hub ----

    def build_hub(self):
        p, g = self.p, self.g
        spark = Group('spark', at=T(0, 0, 0.318))
        q = spark.add(
            lathe([(0.034 * math.cos(a), 0.020 * math.sin(a)) for a in np.linspace(-1.5, 1.5, 14)], 24),
            g['spark'].m,
            light='light',
            name='spark',
        )
        q.visible_camera = q.visible_diffuse = q.visible_shadow = False
        self.bridge = b = Group('bridge')
        # A bridge that turns around the ruby with the copper gear, and carries the light over to one outlet
        b.add(
            prism(
                [(0.318, -0.070), (0.500, -0.052), (0.545, -0.030), (0.545, 0.030), (0.500, 0.052), (0.318, 0.070)],
                0.262,
                0.318,
                0.006,
            ),
            p['navy'],
        )
        b.add(
            prism([(0.330, -0.046), (0.552, -0.034), (0.552, 0.034), (0.330, 0.046)], 0.318, 0.330, 0.004), p['bright']
        )
        b.add(
            lathe(soft([(0.024, 0), (0.024, 0.235), (0.0001, 0.235)], 0.002), 48),
            g['request'].m,
            T(0.322, 0, 0.340) @ RY(math.pi / 2),
            light='light',
            name='bridge-light',
        )
        b.add(lathe([(0.030, 0), (0.030, 0.232)], 48, cap=False), p['clear'], T(0.322, 0, 0.340) @ RY(math.pi / 2))
        for x in (0.332, 0.430, 0.528):
            b.add(ring(0.040, 0.029, -0.008, 0.008, 0.003, 48), p['gold'], T(x, 0, 0.340) @ RY(math.pi / 2))
        for s in (-1, 1):
            for x in (0.36, 0.50):
                b.bolt((x, s * 0.036, 0.330), 0.0085, p['gold'], p['dark'])
        self.guides = []
        for i in range(4):
            q = Group(f'guide-{i}', at=RZ(math.radians(ANGLES[i])))
            w = Glow(f'guide-{i}', (1.0, 0.97, 0.92))
            self.guides.append(w)
            q.add(
                lathe([(0.017, 0), (0.017, 0.215), (0.0001, 0.215)], 32),
                w.m,
                T(0.326, 0, 0.300) @ RY(math.pi / 2),
                light='light',
            )
            q.add(lathe([(0.024, 0), (0.024, 0.215)], 40, cap=False), p['clear'], T(0.326, 0, 0.300) @ RY(math.pi / 2))
            q.add(
                prism(
                    [(0.318, -0.044), (0.520, -0.044), (0.540, -0.024), (0.540, 0.024), (0.520, 0.044), (0.318, 0.044)],
                    0.252,
                    0.272,
                    0.005,
                ),
                p['frame'],
            )
            for x in (0.348, 0.505):
                q.add(ring(0.034, 0.023, -0.010, 0.010, 0.003, 40), p['gold'], T(x, 0, 0.300) @ RY(math.pi / 2))
                [q.bolt((x, s * 0.034, 0.272), 0.0065, p['gold'], p['dark']) for s in (-1, 1)]
        self.outlets = {}
        for name, angle in (
            (('a', 17), ('b', -17)) if self.form == 'pc' else (('a', 90), ('b', -90))
        ):  # a fork to the right, or up and down
            o = Group(f'outlet-{name}')
            q = Group(f'pipe-{name}', o)
            self.outlets[name] = (o, q, math.radians(angle))
            o.at(RZ(math.radians(angle)))
            glow = g[f'port_{name}'].m
            q.add(
                lathe([(0.052, 0), (0.052, 3.0)], 64, cap=False),
                p['clear'],
                T(0.74, 0, 0.16) @ RY(math.pi / 2),
                name='tube',
            )
            q.add(
                lathe([(0.034, 0), (0.034, 3.0)], 48, cap=False),
                glow,
                T(0.74, 0, 0.16) @ RY(math.pi / 2),
                light='light',
                name='flow',
            )
            q.add(grooved(0.082, 0.050, 0, 0.060, 48, 0.005), p['gold'], T(0.700, 0, 0.16) @ RY(math.pi / 2))
            q.nut((0.80, 0, 0.16), (1, 0, 0), 0.088, 0.060, p['gold'])
            q.add(ring(0.078, 0.050, 0, 0.018, 0.004), p['rubber'], T(0.842, 0, 0.16) @ RY(math.pi / 2))
            q.add(ring(0.070, 0.050, 0, 0.20, 0.006), p['navy'], T(0.95, 0, 0.16) @ RY(math.pi / 2))
            q.add(ring(0.074, 0.050, 0, 0.012, 0.003), p['bright'], T(0.944, 0, 0.16) @ RY(math.pi / 2))
            q.add(ring(0.074, 0.050, 0, 0.012, 0.003), p['bright'], T(1.144, 0, 0.16) @ RY(math.pi / 2))
            plate = Group(f'plate-{name}', q, T(1.06, 0, 0.240) @ RZ(-math.radians(angle)))
            word = f'api_{name}'
            g[f'name_{name}'] = Glow(f'name_{name}', (1.0, 0.95, 0.86), (0.62, 0.60, 0.55), 0.5)
            plate.add(rounded_box(0.400, 0.138, 0, 0.018, 0.020, 0.005), p['black'])
            plate.add(rounded_box(0.420, 0.158, -0.010, 0.008, 0.026, 0.005), p['gold'])
            plate.text(word, 0.132, g[f'name_{name}'].m, T(0, -0.007, 0.0185), 'plate', depth=0.001, spacing=1.08)
            for sx in (-1, 1):
                plate.bolt((sx * 0.180, 0, 0.018), 0.0085, p['gold'], p['dark'])
            for x in (1.75, 2.5):
                q.add(ring(0.066, 0.050, 0, 0.03, 0.004), p['gold'], T(x, 0, 0.16) @ RY(math.pi / 2))

    # ---- requests and answers, as light ----

    def build_flows(self):
        """Pieces of light. One in a pipe is a rod from a to b; one in the air is a comet that flies into an intake."""
        self.flows, rod = {}, lathe([(1, 0), (1, 1), (0.0001, 1)], 24)
        for name, group, r, color in (
            ('in', self.meter['group'], 0.026, 'W'),
            ('back', self.meter['group'], 0.029, 'A'),
            ('a', self.outlets['a'][0], 0.032, 'W'),
            ('b', self.outlets['b'][0], 0.032, 'W'),
            ('b-back', self.outlets['b'][0], 0.034, 'A'),
        ):
            g = Glow(f'flow-{name}', (1.0, 0.97, 0.92) if color == 'W' else (1.0, 0.56, 0.14))
            q = Group(f'flow-{name}', group)
            q.add(rod, g.m, light='light', name=f'flow-{name}')
            self.flows[name] = (q, g, r)
        self.comets = []
        n, seg = 40, 24
        pts, faces = [], []
        for i in range(n):
            u = i / (n - 1)
            r = (
                0.030 * math.sqrt(max(0, 1 - ((u - 0.88) / 0.12) ** 2))
                if u > 0.88
                else 0.030 * (u / 0.88) ** 1.3 + 0.0002
            )
            pts += [
                (max(r, 0.0002) * math.cos(TAU * k / seg), max(r, 0.0002) * math.sin(TAU * k / seg), u - 1)
                for k in range(seg)
            ]
        faces = [
            (i * seg + k, i * seg + (k + 1) % seg, (i + 1) * seg + (k + 1) % seg, (i + 1) * seg + k)
            for i in range(n - 1)
            for k in range(seg)
        ]
        for i in range(12):
            g = Glow(f'comet-{i}', (1.0, 0.97, 0.92), tail=True)
            q = Group(f'comet-{i}')
            o = q.add((pts, faces), g.m, light='light', name='comet')
            o.data.attributes.new('along', 'FLOAT', 'POINT').data.foreach_set(
                'value', [i // seg / (n - 1) for i in range(n * seg)]
            )
            self.comets.append((q, g, o))
        self.embers = []  # what a closed intake throws back
        for i in range(8):
            g = Glow(f'ember-{i}', (1.0, 0.10, 0.06), tail=True)
            q = Group(f'ember-{i}')
            o = q.add((pts, faces), g.m, light='light', name='comet')
            o.data.attributes.new('along', 'FLOAT', 'POINT').data.foreach_set(
                'value', [i // seg / (n - 1) for i in range(n * seg)]
            )
            self.embers.append((q, g, o))
        self.splash = (
            q := Group('splash'),
            g := Glow('splash', (1.0, 0.72, 0.60)),
            q.add(ring(0.118, 0.104, -0.004, 0.004, 0.001, 96), g.m, light='light', name='splash'),
        )

    def place_flows(self, flows, comets, embers=(), splash=(0, 0)):
        for name, (q, g, r) in self.flows.items():
            a, b, strength = flows.get(name, (0, 0, 0))
            a, b = min(a, b), max(a, b)
            hidden = b - a < 1e-3 or strength <= 0
            if name in ('in', 'back'):
                q.at(T(0, a, 0) @ OUT @ Matrix.Diagonal((r, r, max(b - a, 1e-3), 1)))
            else:
                q.at(
                    T(a, 0, 0.16 if a > 0.60 else 0.30) @ RY(math.pi / 2) @ Matrix.Diagonal((r, r, max(b - a, 1e-3), 1))
                )
            g.set(strength)
            [setattr(o, 'hide_render', hidden) for o in q.o.children]
        q, g, o = self.splash
        size, strength = splash
        o.hide_render = strength <= 0
        q.at(
            arm(0)
            @ T(0, EXT * self.ext[0], 0)
            @ INTAKE
            @ T(0, 0, 0.30 + 0.10 * size)
            @ Matrix.Diagonal((1 + size, 1 + size, 1, 1))
        )
        g.set(strength)
        for i, (q, g, o) in enumerate(self.embers):
            o.hide_render = i >= len(embers) or embers[i][2] <= 0
            if o.hide_render:
                continue
            way, distance, strength, length, thick = embers[i]
            place = arm(0) @ T(0, EXT * self.ext[0], 0) @ INTAKE
            start = place @ Vector((0, 0, 0.26))
            way = (place.to_3x3() @ Vector(way)).normalized()
            r = way.to_track_quat('Z', 'Y').to_matrix().to_4x4()
            q.at(T(*(start + way * distance)) @ r @ Matrix.Diagonal((thick, thick, length, 1)))
            g.set(strength)
        for i, (q, g, o) in enumerate(self.comets):
            k, distance, strength, length, bend, far, thick = (
                (*comets[i], 1.2)[:7] if i < len(comets) else (0, 9, 0, 1, None, 7, 1)
            )
            o.hide_render = strength <= 0
            if strength <= 0:
                continue
            # It comes along the axis of an intake, `distance` out from its foot. `bend` moves the far part of the way
            # aside.
            place = arm(k) @ T(0, EXT * self.ext[k], 0) @ INTAKE

            # Or it comes straight from the place `bend`, and turns into the axis just before the mouth.
            def on(d):
                if far is None:
                    a = 0.36 * (1 - math.exp(-d / 0.36))
                    p = place @ Vector((0, 0, a))
                    return p + (Vector(bend) - place.to_translation()).normalized() * (d - a)
                return place @ Vector((0, 0, d)) + (Vector(bend) * smooth(0.3, far, d) if bend else Vector())

            head, tail = on(distance), on(distance + length)
            way = (head - tail).normalized()
            r = way.to_track_quat('Z', 'Y').to_matrix().to_4x4()
            q.at(T(*head) @ r @ Matrix.Diagonal((thick, thick, (head - tail).length, 1)))
            g.set(strength)

    # ---- a line of Ruby on type wheels ----

    def code_bar(self, name, lines, at, pitch=0.056, size=0.083, red=(), come=None):
        """`lines` are the states of the line. A wheel turns only when its letter changes, and the new letter is brighter
        than the others. Those of the wheels `red` have the color of the limit."""
        p, g = self.p, self.g
        n = max(map(len, lines))
        lines = [l.ljust(n) for l in lines]
        faces = 10
        h = 0.092 * max(1, size / 0.083)
        R = h / 2 / math.tan(math.pi / faces)
        bar = Group(name, at=at)
        w = n * pitch
        wheels = []
        outline = [
            (
                R / math.cos(math.pi / faces) * math.cos(TAU * (i + 0.5) / faces),
                R / math.cos(math.pi / faces) * math.sin(TAU * (i + 0.5) / faces),
            )
            for i in range(faces)
        ]
        shape = prism(outline, -pitch / 2 + 0.0015, pitch / 2 - 0.0015, 0.003)
        for c in range(n):
            wheel = Group(f'{name}-{c}', bar)
            wheel.add(shape, p['black'], RY(math.pi / 2), 25)
            order, seen = [], []
            for l in lines:
                if not seen or l[c] != seen[-1]:
                    seen.append(l[c])
                order.append(len(seen) - 1)
            for f, letter in enumerate(seen[:faces]):
                if letter != ' ':
                    wheel.text(
                        letter,
                        size,
                        g['hot' if c in red else 'fresh' if f else 'code'].m,
                        RX(-TAU * f / faces) @ T(0, -0.004, R + 0.0004),
                        depth=0.0008,
                        light='light',
                    )
            wheels.append((wheel, order))
            wheel.letters = [
                (f, o)
                for f, o in zip(
                    [f for f, l in enumerate(seen[:faces]) if l != ' '],
                    [o for o in wheel.o.children if o.type == 'FONT'],
                )
            ]
        # Its housing: a hood above, a lip below, two ends with a knob, and a window in front
        depth = -0.17
        edge = h / 2 - 0.006
        for s in (-1, 1):
            bar.add(
                prism(
                    [
                        (R + 0.032, s * edge),
                        (R + 0.032, s * (edge + 0.030)),
                        (R - 0.010, s * (edge + 0.058)),
                        (depth, s * (edge + 0.058)),
                        (depth, s * edge),
                    ][::s],
                    -w / 2 - 0.03,
                    w / 2 + 0.03,
                    0.005,
                ),
                p['navy'],
                Matrix(((0, 0, 1, 0), (0, 1, 0, 0), (1, 0, 0, 0), (0, 0, 0, 1))),
            )
            bar.add(
                rounded_box(w + 0.03, 0.0075, R + 0.026, R + 0.036, 0.003, 0.002),
                p['bright'],
                T(0, s * (edge + 0.004), 0),
            )
            bar.add(
                rounded_box(0.066, 2 * edge + 0.128, depth, R + 0.046, 0.014, 0.007),
                p['navy'],
                T(s * (w / 2 + 0.046), 0, 0),
            )
            bar.add(
                rounded_box(0.078, 2 * edge + 0.140, R - 0.02, R + 0.004, 0.018, 0.004),
                p['gold'],
                T(s * (w / 2 + 0.046), 0, 0),
            )
            turn = T(s * (w / 2 + 0.080), 0, -0.03) @ RY(s * math.pi / 2)
            bar.add(grooved(0.062, 0.012, 0, 0.050, 44, 0.005), p['gold'], turn)
            bar.add(
                lathe(soft([(0.040, 0), (0.040, 0.064), (0.030, 0.072), (0.0001, 0.072)], 0.006)), p['bright'], turn
            )
            for y in (-1, 1):
                bar.bolt((s * (w / 2 + 0.046), y * (edge + 0.036), R + 0.046), 0.010, p['gold'], p['dark'])
        bar.add(rounded_box(w + 0.05, 2 * edge + 0.10, depth - 0.012, depth, 0.01, 0.004), p['frame'], T(0, 0, 0))
        self.bars[name] = (bar, wheels, faces, pitch)
        self.bar_at[name], self.bar_from[name] = at, come or T(0, -1.2, 0)
        return bar

    def set_line(self, name, state, spin=0.0):
        """state: 0 to len - 1, in between while the wheels turn"""
        bar, wheels, faces, pitch = self.bars[name]
        for c, (wheel, order) in enumerate(wheels):
            i = min(int(state), len(order) - 1)
            j = min(i + 1, len(order) - 1)
            k = smooth(0, 1, state - i)
            at = mix(order[i], order[j], k)
            wheel.at(T(((c + 0.5) - len(wheels) / 2) * pitch, 0, 0) @ RX(TAU * at / faces))
            wheel.shown = {f for f, _ in wheel.letters if abs(f - at) < 0.98}

    def bars_wanted(self):
        pc = self.form == 'pc'
        self.code_bar(
            'route',
            ['"model-a" => "api_a"', '"model-a" => "api_b"'],
            T(0, -0.94, 0.86) if pc else T(0, -1.33, 0.86),
        )
        self.code_bar(
            'tokens',
            ['"tokens" =>    ', '"tokens" => 200'],
            arm(0) @ T(0, 0.44 if pc else 0.47, 0.66),
            come=T(0, -0.9, -0.4),
            pitch=0.060 if pc else 0.052,
            size=0.088 if pc else 0.078,
            red=(12, 13, 14),
        )
        if pc:
            self.code_bar(
                'tools',
                ['"reader" => %w[search fetch]', '"writer" => %w[search fetch write]'],
                T(-0.10, -1.25, -1.06),
            )
        else:  # On a narrow picture the line stands on two bars, so that its letters are large enough.
            self.code_bar(
                'tools',
                ['"reader" =>           ', '"writer" =>           '],
                T(-0.02, -1.24, -1.10),
                pitch=0.066,
                size=0.098,
            )
            self.code_bar(
                'tools-2',
                ['%w[search fetch]', '%w[search fetch write]'],
                T(-0.02, -1.47, -1.10),
                pitch=0.066,
                size=0.098,
            )

    # ---- a moment ----

    def pose(self, s):
        e = self.e
        get = s.get
        crank, run = get('crank', 0.0), get('run', 0.0)
        opened = get('open', 0.0)
        ext = [get('ext', 0.0), 0, 0, 0]
        self.ext = ext
        put = lambda name, m: setattr(e[name], 'matrix_world', UP @ m)
        put('wheel', T(0, 0, get('wheel_out', 0.0)) @ RZ(math.pi / 24 - crank))
        put('rotor', RZ(get('bridge', 0.0) if opened > 0.01 else crank * 0.5))
        for k in range(8):
            second = k % 2
            turned = get('petals')[k] if get('petals') else smooth(0, 1, clamp(opened * 1.28 - (0.28 if second else 0)))
            m = (
                RZ(-k * TAU / 8)
                @ T(0, 0.548, 0.318 + (0.052 if second else 0.012) * turned)
                @ RX(-0.40 - turned * 2.02)
            )
            put(f'petal-{k}', m)
            put(f'frame-petal-{k}', m)
        power = min(1, run * 1.4)
        throttles = get('throttles', [0, 0, 0, 0])
        for k in range(4):
            phase = [0, 1, 3, 2][k] * math.pi / 2
            out = EXT * ext[k]
            place = (
                arm(k)
                @ T(
                    0.0022 * power * math.sin(crank * 12 + phase * 1.7), 0.005 * power * math.sin(crank * 16 + phase), 0
                )
                @ RZ(0.0018 * power * math.sin(crank * 12 + phase))
            )
            lift = lambda o: 0.042 * power * (0.5 - 0.5 * math.cos(crank * 8 + o + phase))
            for n, m in (
                ('bank', place),
                ('frame-bank', place),
                ('pipe', place),
                ('rod-a', place @ T(0, lift(0), 0)),
                ('rod-b', place @ T(0, lift(math.pi), 0)),
            ):
                put(f'{n}-{k}', m)
                if 'out' in e[f'{n}-{k}']:
                    e[f'{n}-{k}'].data.shape_keys.key_blocks['out'].value = ext[k]
            i = place @ T(0, out, 0) @ INTAKE
            put(f'trumpet-{k}', i @ T(0, 0, 0.022 * throttles[k]))
            put(f'valve-{k}', i @ T(0, 0, 0.115) @ RX(0.16 + 1.25 * throttles[k]))
        # the meter
        m, fill = self.meter, get('fill', 0.0)
        long = max(0.02, 0.50 + EXT * ext[0])
        front = Y0 + fill * REACH
        m['tube'].matrix_basis = T(0, 0.60, 0) @ OUT @ Matrix.Diagonal((1, 1, long, 1))
        shown = ext[0] > 0.02
        # The first washers are the furthest out.
        for i, w in enumerate(m['washers']):
            y = front - (i + 1) * 0.0296 - 0.030
            w.matrix_basis = T(0, y, 0) @ OUT
            w.hide_render = not (shown and y > Y0 - 0.03 and y < 0.60 + long - 0.02)
            d = m['dark'] if i in (10, 19, 30) else m['washers'][0].data
            if i and w.data is not d:
                w.data = d
        m['head'].matrix_basis = T(0, front - 0.030, 0) @ OUT
        m['head'].hide_render = not shown or fill < 0.01
        a, b = get('newest', (0, 0))
        a, b = Y0 + a * REACH, Y0 + b * REACH
        m['new'].matrix_basis = T(0, a, 0) @ OUT @ Matrix.Diagonal((1, 1, max(0.001, b - a - 0.03), 1))
        m['new'].hide_render = not shown or b <= a
        m['core'].matrix_basis = T(0, 0.58, 0) @ OUT @ Matrix.Diagonal((1, 1, max(0.001, front - 0.62), 1))
        m['core'].hide_render = not shown
        at = Y0 + REACH * get('limit_at', 1.0)
        push = get('push', 0.0) * 0.055
        m['limit'].at(T(0, at if shown else 0.9, 0))
        m['stop'].at(T(0, at + 0.004 + push, 0))
        for o in (*m['limit'].o.children, *m['stop'].o.children, m['tube']):
            o.hide_render = not shown
        # the hub
        self.bridge.at(RZ(get('bridge', 0.0)))
        deploy = get('deploy', 0.0)
        for o in self.bridge.o.children:
            o.hide_render = opened < 0.02
        for name, (o, q, a) in self.outlets.items():
            q.at(T(3.4 * (1 - deploy), 0, 0))  # It comes from outside, and docks to the hub.
            for c in q.o.children_recursive:
                c.hide_render = deploy < 0.01
        for kind, value in {**dict(front=1.0, rear=0.0, beam=1.0, round=1.0), **get('dim', {})}.items():
            for socket in self.dimmers[kind]:
                socket.default_value = value
        turned = 17.0 < get('t', 0.0) < 108.65
        self.room[0].visible_camera = self.room[0].visible_glossy = not turned
        self.round.hide_render = self.stage.hide_render = not turned
        self.room[1].hide_render = turned
        a = math.radians(get('azimuth', 0.0))
        self.behind.inputs[0].default_value, self.behind.inputs[2].default_value = math.sin(a), -math.cos(a)
        for socket in self.traces:
            socket.default_value = get('trace', 0.0)
        for i, w in enumerate(self.guides):
            w.set(get('guide', [0, 0, 0, 0])[i])
        for name, strength in {
            **dict(
                request=0, tail=0, amber=0.0, new=0, spark=0, limit=0.25, code=1.0, fresh=2.0, hot=2.0, port_a=0, port_b=0, red=0
            ),
            **get('glow', {}),
        }.items():
            self.g[name].set(strength)
        for name, value in get('lines', {}).items():
            self.set_line(name, value)
        magazine.pose(self.magazine, get('back', dict(shown=False)))
        self.place_flows(get('flows', {}), get('comets', []), get('embers', []), get('splash', (0, 0)))
        view = get('view')
        for name, (bar, wheels, faces, pitch) in self.bars.items():
            here = get('bars', {}).get(name, 0.0)
            place = self.bar_at[name] @ self.bar_from[name].lerp(Matrix(), smooth(0, 1, here))
            if view:  # on a gimbal: it looks at the camera, but not quite, so one sees its depth
                eye, roll = Vector(view['eye']), view['roll']
                at = place.to_translation()
                z = (eye - at).normalized()
                x = Vector((0, 1, 0)).cross(z).normalized()
                y = z.cross(x)
                c_, n_ = math.cos(roll), math.sin(roll)
                x, y = x * c_ + y * n_, y * c_ - x * n_
                place = (
                    T(*at)
                    @ Matrix(((x.x, y.x, z.x, 0), (x.y, y.y, z.y, 0), (x.z, y.z, z.z, 0), (0, 0, 0, 1)))
                    @ RX(0.13)
                    @ RY(-0.05)
                )
            bar.at(place)
            for o in bar.o.children_recursive:
                o.hide_render = here < 0.01
            for wheel, _ in wheels:
                for f, o in wheel.letters:
                    o.hide_render = here < 0.01 or f not in getattr(wheel, 'shown', {0})


def dimmer(material):
    """Puts a factor before the strength of every light of a material, and gives its sockets"""
    tree, found = material.node_tree, []
    for n in [n for n in tree.nodes if n.type == 'EMISSION']:
        i = n.inputs['Strength']
        m = tree.nodes.new('ShaderNodeMath')
        m.operation = 'MULTIPLY'
        if i.is_linked:
            tree.links.new(i.links[0].from_socket, m.inputs[0])
        else:
            m.inputs[0].default_value = i.default_value
        m.inputs[1].default_value = 1.0
        tree.links.new(m.outputs[0], i)
        found.append(m.inputs[1])
    return found


def trace(material):
    """The painted lines of an armor plate can shine: adds the light and gives the socket with its strength"""
    tree = material.node_tree
    image = next((n for n in tree.nodes if n.type == 'TEX_IMAGE' and 'atlas' in n.image.name), None)
    out = next(n for n in tree.nodes if n.type == 'OUTPUT_MATERIAL' and n.is_active_output)
    if not image:
        return []
    split, m, e, a = (
        tree.nodes.new('ShaderNodeSeparateColor'),
        tree.nodes.new('ShaderNodeMath'),
        tree.nodes.new('ShaderNodeEmission'),
        tree.nodes.new('ShaderNodeAddShader'),
    )
    m.operation = 'MULTIPLY'
    m.inputs[1].default_value = 0.0
    e.inputs['Color'].default_value = (1.0, 0.10, 0.12, 1)
    tree.links.new(image.outputs['Color'], split.inputs[0])
    tree.links.new(split.outputs[1], m.inputs[0])
    tree.links.new(m.outputs[0], e.inputs['Strength'])
    old = out.inputs['Surface'].links[0].from_socket
    tree.links.new(old, a.inputs[0])
    tree.links.new(e.outputs[0], a.inputs[1])
    tree.links.new(a.outputs[0], out.inputs['Surface'])
    return [m.inputs[1]]
