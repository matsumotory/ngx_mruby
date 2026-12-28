"""moves.py FORM TIMES.json PICTURES OUT.json [FROM TO] : how each picture lies over the next one.

The page lays two pictures that follow each other over each other. Where the camera moves, an edge would then be there
twice. So the page moves both to the place between them first. For that, a plane stands in the middle of what is to be
seen, straight before the camera, and the way of its corners from one picture to the next one is written down. How far
away the plane is, is the distance with which the two pictures fit best.

OUT.json has the matrix for each picture, which takes a place in it to that in the next one, in shares of their size:
eight numbers in 1/100000, without the ones of the matrix that changes nothing. FROM and TO are numbers of pictures."""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kit import *
import timeline as film
import OpenImageIO as oiio

form, times, pictures, out, *span = sys.argv[sys.argv.index('--') + 1 :]
times = json.load(open(times))
first, end = map(int, span) if span else (0, len(times) - 1)
SMALL = (448, 224) if form == 'pc' else (200, 400)
ASPECT = SMALL[0] / SMALL[1]


def look(t):
    """The place and the axes of the camera, and its lens"""
    c = film.camera(t, form, None)
    eye, target = np.array(c['eye'], float), np.array(c['target'], float)
    back = (eye - target) / np.linalg.norm(eye - target)
    right = np.cross((0, 1, 0), back)
    right /= np.linalg.norm(right)
    up = np.cross(back, right)
    s, n = math.cos(c['roll']), math.sin(c['roll'])
    right, up = right * s + up * n, up * s - right * n
    return dict(eye=eye, back=back, right=right, up=up, lens=math.tan(math.radians(c['fov']) / 2), shift=c['shift'], far=np.linalg.norm(eye - target))


CORNERS = np.array([(0.1, 0.1), (0.9, 0.1), (0.9, 0.9), (0.1, 0.9)])


def cast(a, b, plane, points):
    """
    Where points of picture a are in picture b, as they lie on a plane: ('view', k), straight before the camera and k times
    as far away as it looks, or ('face', z), parallel to the front of the machine
    """
    kind, k = plane
    u, v = points[:, 0], points[:, 1]
    x = (u - 0.5 - a['shift'][0] / 2) * 2 * a['lens'] * ASPECT
    y = (0.5 - v - a['shift'][1] / 2) * 2 * a['lens']
    z = k * a['far'] if kind == 'view' else (k - a['eye'][2]) / (x * a['right'][2] + y * a['up'][2] - a['back'][2])
    z = np.broadcast_to(z, x.shape)
    if (z < 0.05).any():
        return None
    p = a['eye'] + z[:, None] * (x[:, None] * a['right'] + y[:, None] * a['up'] - a['back']) - b['eye']
    d = -(p @ b['back'])
    if (d < 0.05).any():
        return None
    return np.stack([(p @ b['right']) / d / (2 * b['lens'] * ASPECT) + b['shift'][0] / 2 + 0.5, 0.5 - (p @ b['up']) / d / (2 * b['lens']) - b['shift'][1] / 2], 1)


def through(src, dst):
    """The matrix that takes four points to four others"""
    rows, right = [], []
    for (x, y), (u, v) in zip(src, dst):
        rows += [[x, y, 1, 0, 0, 0, -u * x, -u * y], [0, 0, 0, x, y, 1, -v * x, -v * y]]
        right += [u, v]
    return np.append(np.linalg.solve(np.array(rows), np.array(right)), 1).reshape(3, 3)


def read_small(t):
    f = oiio.ImageBuf(f'{pictures}/{form}-{round(t * 100):05d}.png')
    s = oiio.ImageBufAlgo.resize(f, filtername='box', roi=oiio.ROI(0, SMALL[0], 0, SMALL[1], 0, 1, 0, 3))
    return s.get_pixels(oiio.FLOAT)[..., :3] @ np.array([0.3, 0.59, 0.11])


yy, xx = np.mgrid[0 : SMALL[1], 0 : SMALL[0]]
FINE = np.stack([(xx.ravel() + 0.5) / SMALL[0], (yy.ravel() + 0.5) / SMALL[1], np.ones(xx.size)]).astype(np.float32)
SOME = np.flatnonzero((xx.ravel() % 2 == 0) & (yy.ravel() % 2 == 0))
COARSE = FINE[:, SOME]


def error(a, b, m, grid, own):
    """How much picture b, moved back, differs from a, where both are there"""
    p = m.astype(np.float32) @ grid
    x, y = p[0] / p[2] * SMALL[0] - 0.5, p[1] / p[2] * SMALL[1] - 0.5
    ok = (x >= 0) & (y >= 0) & (x < SMALL[0] - 1.001) & (y < SMALL[1] - 1.001)
    x, y = x[ok], y[ok]
    i, j = x.astype(np.int32), y.astype(np.int32)
    f, g, at = x - i, y - j, j * SMALL[0] + i
    v = (b[at] * (1 - f) + b[at + 1] * f) * (1 - g) + (b[at + SMALL[0]] * (1 - f) + b[at + SMALL[0] + 1] * f) * g
    return float(np.abs(v - own[ok]).mean())


PLANES = [('view', round(0.55 * 1.12**n, 3)) for n in range(12)] + [('face', round(-1.5 + 0.2 * n, 2)) for n in range(17)]
SAME = np.eye(3)
moves, before, after = [], [], []
small = {}
for i in range(first, min(end, len(times) - 1)):
    t, n = times[i], times[i + 1]
    small = {k: small[k] if k in small else read_small(k).astype(np.float32).ravel() for k in (t, n)}
    pa, pb = small[t], small[n]
    best = (error(pa, pb, SAME, FINE, pa), SAME, None)
    before.append(best[0])
    # Where one place dissolves into the next, there are two cameras.
    if not (film.JOIN[0] - 0.3 < n and t < film.JOIN[1] + 0.3):
        a, b, found = look(t), look(n), []
        for plane in PLANES:
            there = cast(a, b, plane, CORNERS)
            if there is not None and np.abs(there - CORNERS).max() < 0.2:
                m = through(CORNERS, there)
                found.append((error(pa, pb, m, COARSE, pa[SOME]), m, plane))
        for _, m, plane in sorted(found, key=lambda e: e[0])[:3]:
            best = min(best, (error(pa, pb, m, FINE, pa), m, plane), key=lambda e: e[0])
    after.append(best[0])
    moves.append([round(float(v) * 1e5) for v in (best[1] - SAME).ravel()[:8]])
json.dump(moves, open(out, 'w'))
print(form, first, len(moves), 'mean', round(float(np.mean(before)) * 255, 3), '->', round(float(np.mean(after)) * 255, 3), flush=True)
