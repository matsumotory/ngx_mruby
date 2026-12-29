"""What everything does at the time t, 0 to END. state(t, form) is for Rig.pose, camera(t, form) for Shooter.aim, and
grade(t, form) for develop. `form` is `pc` for a wide window and `phone` for a tall one."""

from kit import *

END = 120.0
ANSWER = 122.6  # until then the ruby answers the reader who hands over an ask


def keys(t, *points):
    """Smooth between (time, value). A third entry 'snap' makes the way to that point fast at first, with a small swing
    after it."""
    if t <= points[0][0]:
        return points[0][1]
    for a, b in zip(points, points[1:]):
        if t < b[0]:
            k = (t - a[0]) / (b[0] - a[0])
            if len(b) > 2:
                k = (
                    1 - math.exp(-6.5 * k) * math.cos(9 * k)
                    if b[2] == 'snap'
                    else k if b[2] == 'line' else k * k if b[2] == 'in' else 1 - (1 - k) ** 2
                )
            else:
                k = k * k * (3 - 2 * k)
            return (
                a[1] + (b[1] - a[1]) * k
                if not isinstance(a[1], tuple)
                else tuple(p + (q - p) * k for p, q in zip(a[1], b[1]))
            )
    return points[-1][1]


def bump(t, a, b, rise=0.25, fall=0.5):
    """0, up to 1 at the start of a..b, and down at its end"""
    return smooth(a, a + rise, t) * (1 - smooth(b - fall, b, t))


def crank(t):
    """How far the shaft has turned"""
    total, n = 0.0, int(t * 4)
    for i in range(n + 1):
        total += run(i / 4) * 0.25
    return total * 0.55


def run(t):
    return keys(
        t,
        (6, 0),
        (12, 0.10),
        (24, 0.10),
        (30, 0.03),
        (68, 0.03),
        (74, 0.30),
        (79, 0.03),
        (97, 0.03),
        (101, 0.8),
        (108, 1.0),
        (113, 0.8),
        (118, 0.18),
        (120, 0.18),
    )


def ratchet(a, b, t, steps=4):
    """From 0 to 1 in some strokes, each with a stop after it"""
    k = clamp((t - a) / (b - a)) * steps
    n = min(int(k), steps - 1)
    return (n + smooth(0.05, 0.62, k - n)) / steps


def segment(t, t0, t1, a, b, length):
    """A piece of light that goes from a to b between t0 and t1 with a tail: (tail, head)"""
    k = (t - t0) / (t1 - t0)
    way = b - a
    head = a + way * k * (1 + length)
    tail = head - way * length
    lo, hi = min(a, b), max(a, b)
    return (min(hi, max(lo, tail)), min(hi, max(lo, head)))


ANSWERS = (
    0,
    10 / 40,
    19 / 40,
    30 / 40,
    42 / 40,
)  # how full the meter is after each answer: the last one goes over the limit


def state(t, form):
    pc = form == 'pc'
    k = keys
    A, B = (math.radians(17), math.radians(-17)) if pc else (math.pi / 2, -math.pi / 2)
    HEAD, ROOT = 2.12, 0.58
    F = ANSWERS
    view = camera(t, form)
    s = dict(
        t=t,
        azimuth=view['azimuth'],
        view=view,
        run=run(t),
        crank=crank(t),
        open=k(t, (17.2, 0), (23.6, 1)),
        deploy=k(t, (19.4, 0), (23.8, 0.94), (24.1, 0.94), (24.5, 1, 'in'), (69.0, 1), (72.4, 0, 'in')),
    )
    if t > 98:
        s['petals'] = [
            1 - keys(t, (100.9 + 0.60 * i, 0), (102.1 + 0.60 * i, 1, 'in')) for i in (5, 2, 7, 4, 1, 6, 3, 0)
        ]
        s['open'] = max(s['petals'])
    s['bridge'] = k(t, (34.2, A), (38.4, B, 'snap'), (97, B), (99, A))
    s['ext'] = k(t, (45.4, 0), (50.0, 1), (76, 1), (81.5, 0))
    s['throttles'] = [
        k(t, (7.8, 0), (10.6, 1), (62.05, 1), (62.7, 0, 'snap'), (98, 0), (100, 1), (115, 1), (119, 0.35)),
        *[k(t, (7.8 + i, 0), (10.6 + i, 1), (115, 1), (119, 0.35)) for i in (0.4, 0.8, 1.1)],
    ]
    # the limit comes from the hub to its place while the wheels turn from 0 to 200
    s['limit_at'] = k(t, (50.0, 0.10), (52.0, 1))
    fills = ((51.5, 52.7), (54.4, 55.6), (57.6, 58.8), (60.9, 62.0))
    s['fill'] = sum((F[i + 1] - F[i]) * ratchet(*fills[i], t) for i in range(4)) * (1 - smooth(78, 81, t))
    n = sum(t > a for a, _ in fills)
    s['newest'] = (F[n - 1], s['fill']) if n else (0, 0)
    s['push'] = k(t, (61.9, 0), (62.4, 1, 'snap'), (78, 1), (80, 0))
    gem = max(
        bump(t, 26.0, 29.6, 0.4, 2.4),
        bump(t, 41.0, 44.7, 0.4, 2.4),
        0.5 * bump(t, 33.6, 38.6, 0.8, 1.0),
        0.55 * bump(t, 92.0, 97.5, 0.6, 2.0),
        1.7 * bump(t, 108.6, 113.2, 0.22, 3.4),
        1.9 * bump(t, 120.1, 122.5, 0.14, 1.9),
    )
    fresh = max([bump(t, a, b + 1.9, 0.3, 1.7) for a, b in fills])
    on = k(t, (48.2, 0), (49.4, 1), (77, 1), (80, 0))
    s['glow'] = dict(
        request=4.2 * max(bump(t, 26.4, 29.8), bump(t, 41.5, 44.9)),
        amber=2.6 * on + 5 * fresh,
        new=11 * fresh,
        limit=0.5 + 3.4 * bump(t, 49.8, 53.2, 0.4, 1.0) + 5.5 * k(t, (61.9, 0), (62.3, 1), (77, 1), (80, 0)),
        code=0.62,
        fresh=3.4,
        hot=2.8,
        port_a=0,
        port_b=0,
        name_a=0.10 + 1.5 * k(t, (24.6, 0), (25.6, 1), (33.4, 1), (34.6, 0)),
        name_b=0.10 + 1.5 * k(t, (37.6, 0), (38.6, 1), (47, 1), (49, 0)),
    )
    s['glow']['spark'] = 60 * max(
        bump(t, 26.1, 28.6, 0.25, 1.6),
        bump(t, 41.1, 43.7, 0.25, 1.6),
        0.6 * bump(t, 108.6, 112, 0.2, 2.6),
        1.1 * bump(t, 120.1, 121.8, 0.14, 1.4),
    )
    s['trace'] = 2.2 * max(
        bump(t, 26.1, 29.4, 0.4, 2.4), bump(t, 41.1, 44.6, 0.4, 2.4), 0.8 * bump(t, 33.4, 39.0, 0.8, 1.2)
    ) + 4.6 * keys(
        t,
        (106.4, 0),
        (108.5, 0.60),
        (108.8, 1.6, 'line'),
        (111, 0.8),
        (115, 0.2),
        (120.1, 0.2),
        (120.35, 1.4, 'line'),
        (122.5, 0.2),
    )
    s['gem'] = gem
    s['guide'] = [5.5 * max(bump(t, 25.4, 27.6, 0.3, 1.2), bump(t, 40.4, 42.6, 0.3, 1.2)), 0, 0, 0]
    if t > 99:
        s['guide'] = [0, 0, 0, 0]
    # requests and answers in pipes
    f = {}
    for t0, t1 in ((24.4, 26.0), (39.4, 41.0), (52.6, 53.7), (55.8, 56.9), (59.1, 60.2)):
        if t0 < t < t1:
            a, b = segment(t, t0, t1, HEAD if s['ext'] > 0.5 else 1.35, ROOT, 0.5)
            f['in'] = (a, b, 9.0)
    for name, t0, t1 in (('a', 26.8, 31.0), ('b', 41.9, 45.2)):
        if t0 < t < t1:
            f[name] = (
                mix(0.74, 3.7, clamp((t - t1 + 1.1) / 1.1) ** 1.4),
                mix(0.74, 3.7, clamp((t - t0) / 0.6) ** 1.3),
                5.0,
            )
    if 45.9 < t < 48.9:
        a, b = segment(t, 45.9, 48.8, 3.7, 0.74, 0.9)
        f['b-back'] = (a, b, 5.0)
    s['flows'] = f
    # requests on their way into an intake: (arm, distance, strength, length, bend)
    c = []
    side = (-3.2, -2.0, 0.6) if pc else (0.8, 2.6, 0.4)

    def fly(k_, t0, t1, far=5.5, stop=None, length=1.1, bend=None, strength=7.0, power=1.15):
        if t < t0:
            return
        if stop is None:
            if t < t1:
                c.append(
                    (
                        k_,
                        mix(far, 0.10, ((t - t0) / (t1 - t0)) ** power),
                        strength * smooth(0, 0.12, (t - t0) / (t1 - t0)),
                        length,
                        bend,
                        max(far, 1.0) if far > 2.5 else 3.4,
                    )
                )
        else:
            q = clamp((t - t0) / (t1 - t0))
            c.append(
                (
                    k_,
                    mix(far, stop, q**1.15),
                    strength * (1 - 0.72 * smooth(t1 + 3.0, t1 + 8, t)) * (1 - smooth(96, 98, t)),
                    mix(length, 0.16, smooth(t1 - 0.15, t1 + 0.25, t)),
                    bend,
                    max(far, 1.0),
                )
            )

    fly(0, 8.4, 11.6, 6, bend=side)
    fly(0, 11.2, 14.0, 6, bend=side)
    fly(0, 13.8, 16.2, 5.5, bend=side)
    side = (0.9, 0.5, 0.3) if pc else (0, 1.2, 0)
    fly(0, 51.2, 52.6, 5, bend=side)
    fly(0, 54.4, 55.8, 5, bend=side)
    fly(0, 57.7, 59.1, 5, bend=side)
    fly(0, 63.5, 65.2, 5, stop=0.20, bend=side) if t < 65.2 else None
    # What the closed intake throws back is gone when the film slows down for the words (PLAY in pace.mjs). Something that
    # flies while the time gets slower looks like a picture that jerks.
    if 65.2 <= t < 66.25:
        q = t - 65.2
        there = 1 - smooth(0.6, 1.0, q)
        s['splash'] = (1.5 * (1 - math.exp(-3.2 * q)), 9 * math.exp(-4.5 * q) * there)
        s['embers'] = [((0.16, 0.05, 1), 0.15 + 2.6 * q**0.85, 7 * there, 0.55 + 0.35 * min(q, 1), 1.5)] + [
            (
                (math.cos(a) * w, math.sin(a) * w, 1),
                0.05 + 1.1 * (1 - math.exp(-2.2 * q)),
                6.5 * max(0, 1 - q / 0.95),
                0.20 * math.exp(-1.2 * q) + 0.03,
                0.42,
            )
            for a, w in ((0.4, 0.9), (1.5, 1.3), (2.6, 0.8), (3.8, 1.2), (4.9, 0.95), (5.7, 1.4))
        ]
    for k_, t0 in ((1, 67.6), (3, 69.2), (2, 70.6), (1, 71.8), (3, 73.0), (2, 74.4)):
        fly(k_, t0, t0 + 2.4, 5)
    if t > 98:  # They come from behind the reader, past both sides, one after another. Then all at once.
        eye = camera(108.0, form)['eye']
        wide, high = (1.5, 0.95) if pc else (0.95, 2.5)

        def stream(k_, t0, t1, t2, length, strength, thick=1.2, far=5.4):
            if not t0 < t < t2:
                return
            x, y = (-1, 1, -1, 1)[k_], (1, 1, -1, -1)[k_]
            start = (eye[0] + x * wide, eye[1] + (y * high if y > 0 else -0.32), eye[2])
            q = clamp((t - t0) / (t1 - t0))
            left = 1 - clamp((t - t1) / (t2 - t1))
            c.append(
                (
                    k_,
                    mix(far, 0.25, q**1.15),
                    strength * smooth(0, 0.1, q) * smooth(0, 0.5, left),
                    max(0.05, length * (0.25 + 0.75 * left)),
                    start,
                    None,
                    thick * (0.55 + 0.45 * left),
                )
            )

        for k_, t0 in ((3, 101.4), (1, 102.4), (2, 103.2), (0, 103.9), (3, 104.5), (1, 105.0), (2, 105.4)):
            stream(k_, t0, t0 + 1.3, t0 + 1.6, 0.8, 6.5)
        for k_ in range(4):
            stream(k_, 106.2 + 0.05 * k_, 107.35, 108.75, 5.4, 10.0, 1.7)
    s['comets'] = c[-12:]
    s['bars'] = dict(
        route=k(t, (22.8, 0), (26.0, 1), (45.0, 1), (47.0, 0)),
        tokens=k(t, (48.0, 0), (50.4, 1), (67.6 if pc else 60.6, 1), (70.6 if pc else 62.4, 0)),
        tools=k(t, (77.6, 0), (81, 1), (97.4, 1), (99.0, 0)),
    )
    s['lines'] = dict(
        route=k(t, (31.6, 0), (34.0, 1)), tokens=k(t, (50.0, 0), (52.0, 1)), tools=k(t, (89.4, 0), (91.6, 1))
    )
    if not pc:
        s['bars']['tools-2'], s['lines']['tools-2'] = s['bars']['tools'], s['lines']['tools']
    s['dim'] = dict(
        front=k(
            t,
            (0, 1),
            (6, 1),
            (12, 0.85),
            (16, 0.8),
            (18, 0.75),
            (25, 0.48),
            (45, 0.48),
            (50.5, 0.74),
            (61.8, 0.74),
            (62.6, 0.46),
            (68, 0.60),
            (73, 0.95),
            (78, 0.6),
            (82, 0.10),
            (96.5, 0.10),
            (99.5, 0.85),
            (108.4, 0.62),
            (109.0, 1.10),
            (112, 1.0),
            (120, 1.0),
        ),
        rear=k(t, (68, 0), (73, 1.5), (79, 1.5), (83, 1.2), (98.5, 1.2), (103, 0.5), (105.8, 0)),
        beam=k(t, (13, 1), (16.4, 0), (108.7, 0), (109.1, 1.6, 'line'), (112, 1)),
    )
    if 68 < t < 101.5:
        first = {'search': 0, 'fetch': 0.35, 'write': 0.7}
        r = {n: k(t, (82.0 + d, 0), (83.2 + d, 1), (87.8, 1), (88.7, 0)) for n, d in first.items() if n != 'write'}
        w = {n: k(t, (92.4 + d, 0), (93.6 + d, 1)) for n, d in first.items()}
        both = {n: max(r.get(n, 0), w.get(n, 0)) for n in first}
        refused = bump(t, 85.9, 87.7, 0.12, 1.3)
        s['back'] = dict(
            shown=True,
            iris=both,
            tools={n: smooth(0.35, 1, v) for n, v in both.items()},
            allowed={n: 2.6 * v for n, v in both.items()},
            refused=dict(write=11 * refused),
            guides={
                n: 1.5 * max(bump(t, 81.3, 88.0, 0.5, 0.6) if n != 'write' else 0, bump(t, 92.0, 102, 0.5, 1.0))
                for n in first
            },
            plugs=dict(
                reader=k(t, (77.8, 1), (81.2, 0), (88.2, 0), (90.0, 1, 'in')), writer=k(t, (89.6, 1), (91.9, 0))
            ),
            cables=dict(
                reader=0.22 + 9 * bump(t, 84.4, 86.5, 0.4, 0.8), writer=0.22 + 9 * bump(t, 94.0, 97.4, 0.4, 1.2)
            ),
            calls=dict(write=7 * max(bump(t, 85.5, 87.8, 0.3, 1.4), bump(t, 94.7, 97.6, 0.3, 1.0))),
            spin=dict(write=9 * smooth(95.0, 98.0, t)),
            passed=dict(write=16 * bump(t, 95.0, 97.8, 0.3, 1.4)),
        )
    return s


# Where the camera is: the direction around the engine (0: in front, towards the left) with the height of that direction and
# the distance, what it looks at, the angle of the lens, the turn, where the target is in the picture, and the blur. On a
# phone there is little of it, but where the picture is that of a photograph: the browser cuts the parts of the machine out of
# the pictures, and a part out of focus has no edge to cut along and no letters that one can read.
PC = [
    (0, (19.94, -3.15, 9.60), (0, 0, 0.06), 22, 0, (0.40, 0.08), 1.8),
    (2.5, (19.94, -3.15, 9.60), (0, 0, 0.06), 22, 0, (0.40, 0.08), 1.8),
    (9.6, (31, 24, 2.70), (-1.20, 1.18, 0.10), 34, -4, (0.16, 0.06), 1.1),
    (13.4, (37, 29, 1.80), (-1.25, 1.24, 0.15), 36, -8, (0.06, 0.02), 1.1),
    (16.6, (44, 34, 0.42), (-1.20, 1.20, 0.10), 48, -14, (0, 0), 1.1),
    (17.6, (0, 0, 0.78), (0, 0, 0.36), 44, 10, (0, 0), 1.1),
    (21.6, (-6, 2, 3.70), (0, -0.10, 0.14), 36, 0, (0.19, 0.07), 0.9),
    (25, (-15, 1, 4.50), (0, -0.22, 0.12), 34, 0, (0.22, 0.09), 0.9),
    (30.6, (-18, 0, 4.40), (0, -0.22, 0.12), 34, 0, (0.22, 0.09), 0.9),
    (32.2, (-9, 4, 2.80), (0, -0.84, 0.76), 34, 0, (0.36, 0.06), 1.1),
    (34.0, (-6, 4, 2.64), (0, -0.84, 0.76), 34, 0, (0.36, 0.06), 1.1),
    (37.8, (-15, 1, 4.50), (0, -0.22, 0.12), 34, 0, (0.22, 0.09), 0.9),
    (45.0, (-18, 0, 4.40), (0, -0.22, 0.12), 34, 0, (0.22, 0.09), 0.9),
    (50.2, (13, 3, 4.80), (-0.93, 0.93, 0.0), 36, 45, (0.32, -0.02), 0.9),
    (52.4, (11, 4, 4.50), (-0.90, 0.90, 0.05), 36, 45, (0.32, -0.02), 0.9),
    (55.2, (14, 5, 4.75), (-0.94, 0.94, 0.0), 36, 45, (0.32, -0.02), 0.9),
    (60.6, (22, 9, 4.50), (-0.99, 0.99, 0.0), 36, 45, (0.32, -0.02), 0.9),
    (62.6, (33, 14, 3.35), (-1.34, 1.36, 0.05), 38, 45, (0.31, 0.02), 1.0),
    (65.0, (41, 18, 3.15), (-1.52, 1.54, 0.10), 39, 44, (0.31, 0.0), 1.0),
    (67.4, (46, 19, 3.55), (-1.43, 1.43, 0.05), 39, 42, (0.31, 0.0), 1.0),
    (72.4, (82, 18, 4.65), (-0.80, 0.74, -0.14), 39, 22, (0.24, 0.03), 1.0),
    (76.4, (120, 12, 4.95), (-0.28, 0.16, -0.46), 38, 7, (0.18, 0.06), 0.9),
    (79.4, (143, 8, 4.90), (-0.05, -0.14, -0.62), 37, 2, (0.27, 0.10), 0.9),
    (82, (157, 5, 4.95), (0, -0.28, -0.70), 36, 0, (0.32, 0.13), 0.8),
    (87, (160, 5, 4.76), (0, -0.28, -0.70), 36, 0, (0.32, 0.13), 0.8),
    (88.4, (161, 5, 4.74), (0, -0.29, -0.70), 36, 0, (0.32, 0.13), 0.8),
    (90.6, (163, 4, 3.50), (0, -0.72, -0.90), 36, 0, (0.32, 0.07), 0.9),
    (93.0, (165, 4, 4.76), (0, -0.28, -0.70), 36, 0, (0.32, 0.13), 0.8),
    (97, (170, 3, 4.66), (0, -0.26, -0.70), 36, 0, (0.31, 0.13), 0.8),
    (100.4, (232, 12, 3.90), (0.32, 0.16, -0.38), 42, 6, (0.18, 0.05), 1.0),
    (103, (290, 3, 4.80), (0.22, 0.06, 0.0), 38, 3, (0.08, 0.05), 0.9),
    (105.8, (345, -6, 6.30), (0, 0.0, 0.06), 33, 0, (0, 0.05), 1.0),
    (108.6, (357, -7, 6.00), (0, 0.0, 0.06), 33, 0, (0, 0.05), 1.0),
    (109.6, (359, -7, 5.72), (0, 0.0, 0.06), 33, 0, (0, 0.05), 1.0),
    (111.2, (360, -6, 5.60), (0, 0.0, 0.08), 32.5, 0, (0, 0.05), 1.0),
    (117.4, (360, 0, 1.98), (0, 0, 0.34), 26, 0, (0, 0.10), 1.8),
    (120, (360, 0, 1.95), (0, 0, 0.34), 26, 0, (0, 0.10), 1.8),
]
PHONE = [
    (0, (18.79, -2.86, 9.40), (0, 0, 0.06), 36.97, 0, (0.24, 0.26), 1.8),
    (2.5, (18.79, -2.86, 9.40), (0, 0, 0.06), 36.97, 0, (0.24, 0.26), 1.8),
    (9.6, (31, 24, 3.20), (-1.10, 1.10, 0.10), 46, -4, (0, 0.22), 1.1),
    (13.4, (37, 29, 2.15), (-1.25, 1.24, 0.15), 46, -8, (0.0, 0.14), 1.1),
    (16.6, (44, 34, 0.42), (-1.20, 1.20, 0.10), 56, -14, (0, 0), 1.1),
    (17.6, (0, 0, 0.78), (0, 0, 0.36), 56, 10, (0, 0), 1.1),
    (21.6, (7, 4, 3.95), (0, -0.08, 0.14), 45, 0, (0, 0.24), 0.9),
    (25, (8, 7, 6.00), (0, -0.20, 0.10), 45, 0, (0, 0.19), 0.9),
    (30.4, (5, 8, 5.90), (0, -0.20, 0.10), 45, 0, (0, 0.19), 0.9),
    (32.4, (2, 4, 3.80), (0, -0.72, 0.40), 45, 0, (0, 0.22), 1.0),
    (33.9, (0, 2, 3.68), (0, -0.74, 0.40), 45, 0, (0, 0.22), 1.0),
    (37.6, (-5, -3, 5.80), (0, -0.22, 0.10), 45, 0, (0, 0.19), 0.9),
    (39.6, (-7, -4, 5.95), (0, -0.20, 0.10), 45, 0, (0, 0.19), 0.9),
    (45.0, (-9, -4, 5.90), (0, -0.20, 0.10), 45, 0, (0, 0.19), 0.9),
    (50.2, (15, 3, 5.00), (-0.96, 0.96, 0.0), 44, 45, (0, 0.23), 0.9),
    (52.4, (12, 4, 4.65), (-0.90, 0.90, 0.06), 44, 45, (0, 0.23), 0.9),
    (55.2, (15, 5, 5.05), (-1.02, 1.02, 0.0), 44, 45, (0, 0.23), 0.9),
    (60.6, (23, 9, 4.80), (-1.08, 1.08, 0.0), 44, 45, (0, 0.22), 0.9),
    (62.6, (33, 14, 3.35), (-1.38, 1.40, 0.05), 45, 45, (0, 0.22), 1.0),
    (65.0, (41, 18, 3.15), (-1.55, 1.57, 0.10), 46, 44, (0, 0.18), 1.0),
    (67.4, (46, 19, 3.55), (-1.46, 1.46, 0.05), 46, 42, (0, 0.17), 1.0),
    (72.4, (80, 18, 4.75), (-0.86, 0.80, -0.10), 46, 24, (0, 0.15), 1.0),
    (76.4, (114, 13, 5.10), (-0.34, 0.26, -0.42), 46, 9, (0, 0.17), 0.9),
    (79.4, (140, 8, 5.70), (-0.06, -0.14, -0.62), 45, 2, (0, 0.17), 0.9),
    (82, (157, 5, 5.72), (0, -0.36, -0.70), 45, 0, (0, 0.18), 0.8),
    (87, (160, 5, 5.55), (0, -0.36, -0.70), 45, 0, (0, 0.18), 0.8),
    (88.4, (161, 5, 5.52), (0, -0.37, -0.70), 45, 0, (0, 0.18), 0.8),
    (90.6, (163, 4, 4.65), (0, -0.82, -0.90), 45, 0, (0, 0.13), 0.9),
    (93.0, (165, 4, 5.58), (0, -0.36, -0.70), 45, 0, (0, 0.18), 0.8),
    (97, (170, 3, 5.45), (0, -0.34, -0.70), 45, 0, (0, 0.18), 0.8),
    (100.4, (232, 12, 5.50), (0.24, 0.10, -0.34), 47, 6, (0, 0.13), 1.0),
    (103, (290, 3, 7.20), (0.14, 0.04, 0.0), 42, 3, (0, 0.14), 0.9),
    (105.8, (345, -6, 11.20), (0, 0.0, 0.06), 37, 0, (0, 0.12), 1.0),
    (108.6, (357, -7, 10.80), (0, 0.0, 0.06), 37, 0, (0, 0.12), 1.0),
    (109.6, (360, -7, 10.20), (0, 0.0, 0.06), 37, 0, (0, 0.13), 1.0),
    (111.2, (360, -6, 9.60), (0, 0.0, 0.08), 37, 0, (0, 0.14), 1.0),
    (117.4, (360, 0, 1.92), (0, 0, 0.34), 40, 0, (0, 0.15), 1.8),
    (120, (360, 0, 1.88), (0, 0, 0.34), 40, 0, (0, 0.15), 1.8),
]


JOIN = (16.6, 17.6)  # one circle becomes the other: both cameras stand still


def joined(t):
    """How far the second picture is there, or None where there is only one"""
    return smooth(JOIN[0] + 0.05, JOIN[1] - 0.05, t) if JOIN[0] < t < JOIN[1] else None


def camera(t, form, side=None):
    table = PC if form == 'pc' else PHONE
    times = [r[0] for r in table]
    flat = np.array([[*r[1], *r[2], r[3], r[4], *r[5], r[6]] for r in table], float)
    flat[:, 2] = np.log(flat[:, 2])
    i = min(max(0, np.searchsorted(times, t, side='right') - 1), len(times) - 2)
    h = times[i + 1] - times[i]
    u = clamp((t - times[i]) / h)

    def slope(j):
        if j in (0, len(times) - 1):
            return np.zeros(flat.shape[1])
        a, b = (flat[j] - flat[j - 1]) / (times[j] - times[j - 1]), (flat[j + 1] - flat[j]) / (times[j + 1] - times[j])
        m = np.where(a * b <= 0, 0.0, 2 * a * b / np.where(np.abs(a + b) < 1e-12, 1, a + b))
        return m  # never beyond a key

    a, b = flat[i], flat[i + 1]
    ma, mb = slope(i) * h, slope(i + 1) * h
    if times[i] == JOIN[0]:
        v = a if (u < 0.5 if side is None else side == 0) else b
    else:
        v = (2 * u**3 - 3 * u**2 + 1) * a + (u**3 - 2 * u**2 + u) * ma + (-2 * u**3 + 3 * u**2) * b + (u**3 - u**2) * mb
    az, el, d = math.radians(v[0]), math.radians(v[1]), math.exp(v[2])
    target = v[3:6]
    eye = target + d * np.array([-math.sin(az) * math.cos(el), math.sin(el), math.cos(az) * math.cos(el)])
    return dict(
        azimuth=float(v[0]),
        eye=tuple(eye),
        target=tuple(target),
        fov=float(v[6]),
        roll=math.radians(v[7]),
        shift=(float(v[8]), float(v[9])),
        blur=float(v[10]),
    )


def grade(t, form):
    gem = state(t, form)['gem']
    low = keys(t, (20, 0), (25, 1), (97, 1), (104, 0))  # in the dark, the ruby shines only when it decides
    ruby = mix(0.95, 0.50, low) + mix(1.0, 0.75, low) * gem
    # At the end it waits in the dark, until the reader hands over
    waits = keys(t, (112.0, 0), (117.4, 1), (120.05, 1), (120.25, 0.1, 'line'), (121.0, 0.2), (122.5, 1))
    ruby, studio = mix(ruby, 0.06, waits), mix(1.0, 0.50, waits)
    flash = 1.25 * math.exp(-(((t - 17.1) / 0.34) ** 2))
    burst = max(
        keys(t, (108.55, 0), (108.72, 1, 'line'), (110.6, 0)),
        0.5 * keys(t, (120.05, 0), (120.22, 1, 'line'), (121.8, 0)),
    )
    ruby += 1.5 * burst
    # In the photograph, with which the way begins, the ruby is dark inside and hardly lights up its seat and the engine
    # (`lit` in ../engine/finish.mjs). It gets its light when the camera comes near.
    calm = 1 - keys(t, (2.5, 0), (8.0, 1))
    return dict(
        studio=studio,
        ruby=mix(ruby, 1.0, calm),
        cup=mix(ruby, 0.09, calm),
        fire=mix(ruby, 0.405, calm),
        light=1.0,
        flash=flash,
        glow=burst,
    )
