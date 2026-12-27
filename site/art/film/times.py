"""times.py FORM WIDTH OUT.json [SPARSER] : the times of the pictures of the film.

They are close where much of the picture moves, or where something happens fast: two of them that follow each other are at
most some pixels apart, so that one can lie over the other. Every picture on which the film can rest (RESTS) is one of
them."""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kit import *
import timeline as film

# fmt: off
RESTS = [
    6.0, 9.6, 12.6, 14.8, 16.2, 18.4, 21.0, 24.8, 28.2, 33.6, 36.8, 42.8,
    46.8, 51.8, 54.0, 57.2, 60.6, 63.0, 65.55, 68.0, 72.0, 76.0, 79.8, 83.8,
    86.4, 90.6, 93.4, 95.6, 98.8, 103.8, 107.6, 109.3, 114.0, 116.0, 120.0,
]
# fmt: on
EVENTS = [
    (0, 2.5, 2),
    (2.5, 7.8, 4),
    (7.8, 16.5, 7),
    (16.5, 17.7, 14),
    (17.7, 24.4, 7),
    (24.4, 29, 9),
    (29, 31.4, 7),
    (31.4, 34.4, 9),
    (34.2, 38.6, 8),
    (38.6, 41.4, 5),
    (41.4, 45.3, 9),
    (45.3, 50.2, 8),
    (50.2, 61.8, 8),
    (61.8, 62.8, 16),
    (62.8, 63.4, 6),
    (63.4, 66.8, 15),
    (66.8, 76.6, 6),
    (76.6, 82.0, 8),
    (82, 84.4, 7),
    (84.4, 88.2, 8),
    (88.2, 92.2, 10),
    (92.2, 98, 7),
    (98, 106.2, 7),
    (106.2, 109.4, 16),
    (109.4, 112, 8),
    (112, 118, 7),
    (118, 120, 2),
]
FAR = {'pc': 13.0, 'phone': 12.5}  # pixels between two pictures
# Spans that pass slowly while the page scrolls by itself, and in which parts of the machine fly: one more picture between
# each two of them
SLOW = [
    (2.7, 4.4),
    (29.5, 35.5),
    (40.3, 42.2),
    (49.0, 62.0),
    (84.2, 84.8),
    (85.8, 86.4),
    (87.9, 94.3),
    (96.6, 98.9),
    (115.4, 118.1),
]

if __name__ == '__main__':
    form, width, out, *more = sys.argv[sys.argv.index('--') + 1 :]
    width = int(width)
    sparser = float(more[0]) if more else 1.0
    aspect = 2.0 if form == 'pc' else 0.5
    rng = np.random.default_rng(1)
    a = rng.random(900) * TAU
    r = 1.75 * np.sqrt(rng.random(900))
    P = np.stack(
        [r * np.cos(a), np.maximum(r * np.sin(a), -1.3), rng.random(900) * 1.1 - 0.7], 1
    )  # places on the engine

    def places(t, side=None):
        v = film.camera(t, form, side)
        eye, target = np.array(v['eye']), np.array(v['target'])
        back = eye - target
        back /= np.linalg.norm(back)
        right = np.cross([0, 1, 0], back)
        right /= np.linalg.norm(right)
        up = np.cross(back, right)
        c, n = math.cos(v['roll']), math.sin(v['roll'])
        right, up = right * c + up * n, up * c - right * n
        q = P - eye
        z = -(q @ back)
        f = 1 / math.tan(math.radians(v['fov']) / 2)
        x, y = (
            q @ right / z * f / 2 / aspect + v['shift'][0] / 2,
            q @ up / z * f / 2 / aspect + v['shift'][1] / 2 / aspect,
        )
        return np.stack([x, y], 1), (z > 0.1) & (abs(x) < 0.5) & (abs(y) < 0.5 / aspect)

    step = 0.05
    n = round(film.END / step)
    dense = np.zeros(n)
    way = 0.0
    for i in range(n):
        t = (i + 0.5) * step
        side = None if film.joined(t) is None else 0
        (p, s), (q, u) = places(i * step, side), places((i + 1) * step, side)
        both = s & u
        m = (
            float(np.percentile(np.linalg.norm(q - p, axis=1)[both], 85)) * width / step
            if both.any() and film.joined(t) is None
            else 0.0
        )
        way += m * step
        dense[i] = max(m / FAR[form], max(k for a, b, k in EVENTS if a <= t <= b)) / sparser
    kernel = np.hanning(13)
    kernel /= kernel.sum()
    dense = np.maximum(dense, np.convolve(np.pad(dense, 6, mode='edge'), kernel, 'valid'))
    total = np.concatenate([[0], np.cumsum(dense * step)])
    count = round(total[-1])
    times = np.interp(np.linspace(0, total[-1], count + 1), total, np.arange(n + 1) * step).round(2)
    for rest in RESTS:
        times[int(np.argmin(np.abs(times - rest)))] = rest
    times = sorted(set(float(t) for t in times))
    between = [(a + b) / 2 for a, b in zip(times, times[1:]) if any(p <= a and b <= q for p, q in SLOW)]
    times = sorted(
        set(times)
        | {round(t + 1e-9, 2) for t in between}
        | {round(film.END + 0.1 * i, 2) for i in range(1, round((film.ANSWER - film.END) / 0.1) + 1)}
    )
    json.dump(times, open(out, 'w'))
    gaps = np.diff(times)
    print(
        form,
        len(times),
        'pictures; the way of the picture is',
        round(way),
        'px; the gaps are',
        gaps.min().round(3),
        'to',
        gaps.max().round(3),
    )
    print([(t, int(((np.array(times) >= t) & (np.array(times) < t + 10)).sum())) for t in range(0, 120, 10)])
