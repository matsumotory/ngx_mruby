"""paint_table.py FOLDER SCHEME OUT.bin CHECK.png : a table of 33 x 33 x 33 colors that gives the paint SCHEME to a picture in midnight. Every pixel
of the pairs says what its color becomes. Where no pixel has a color, the table goes on from its neighbors."""

import sys, os, glob

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kit import *
import OpenImageIO as oiio

folder, scheme, out, check = sys.argv[sys.argv.index('--') + 1 :]
N = 33


def load(p):
    b = oiio.ImageBuf(p)
    return np.asarray(b.get_pixels('float')).reshape(b.spec().height, b.spec().width, -1)[..., :3].astype(np.float64)


A, B = [], []
names = sorted(glob.glob(f'{folder}/midnight-*.png'))
for p in names:
    A.append(load(p))
    B.append(load(p.replace('midnight', scheme)))
a, b = np.concatenate([x.reshape(-1, 3) for x in A]), np.concatenate([x.reshape(-1, 3) for x in B])


def corners(c):
    g = np.clip(c, 0, 1) * (N - 1)
    i = np.minimum(g.astype(int), N - 2)
    f = g - i
    for d in np.ndindex(2, 2, 2):
        d = np.array(d)
        yield (i + d) @ np.array([1, N, N * N]), np.prod(np.where(d == 1, f, 1 - f), 1)


weight, total = np.zeros(N**3), np.zeros((N**3, 3))
for index, w in corners(a):
    w = w**1.5
    weight += np.bincount(index, w, N**3)
    for k in range(3):
        total[:, k] += np.bincount(index, w * (b[:, k] - a[:, k]), N**3)  # the change of a color


def spread(x):
    y = x.copy()
    for axis in range(3):
        y = np.roll(y, 1, axis) * 0.25 + y * 0.5 + np.roll(y, -1, axis) * 0.25
    return y


w3, t3 = weight.reshape(N, N, N), total.reshape(N, N, N, 3)
keep = np.minimum(w3 / 40, 1)[..., None]
table = np.where(w3[..., None] > 0, t3 / np.maximum(w3, 1e-9)[..., None], 0)
base = table * keep
have = keep[..., 0].copy()
ws, ts = have.copy(), base.copy()
for _ in range(60):
    pw, pt = np.pad(ws, 1, mode='edge'), np.pad(ts, ((1, 1),) * 3 + ((0, 0),), mode='edge')

    def blur(x):
        for axis in range(3):
            x = 0.25 * np.roll(x, 1, axis) + 0.5 * x + 0.25 * np.roll(x, -1, axis)
        return x[1:-1, 1:-1, 1:-1]

    ws = np.maximum(blur(pw), 0) * (1 - have) + have
    ts = blur(pt) * (1 - have)[..., None] + base
change = ts / np.maximum(ws, 1e-6)[..., None]
r = np.linspace(0, 1, N)
blue, green, red = np.meshgrid(r, r, r, indexing='ij')
final = np.clip(np.stack([red, green, blue], -1) + change, 0, 1)
np.round(final * 255).astype(np.uint8).tofile(out)
flat = final.reshape(-1, 3)
rows = []
for x, y in list(zip(A, B))[1::4][:5]:
    c = x.reshape(-1, 3)
    z = np.zeros_like(c)
    for index, w in corners(c):
        z += flat[index] * w[:, None]
    z = z.reshape(x.shape)
    rows.append(np.concatenate([x, z, y], 1))
    print(
        'error',
        round(float(np.sqrt(((z - y) ** 2).mean()) * 255), 1),
        'before',
        round(float(np.sqrt(((x - y) ** 2).mean()) * 255), 1),
    )
im = np.concatenate(rows, 0).astype(np.float32)
write_png(check, im, np.ones((*im.shape[:2], 1), np.float32), 'uint8')
