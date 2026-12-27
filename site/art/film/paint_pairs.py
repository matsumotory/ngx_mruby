"""paint_pairs.py SCHEME OUT : some moments in another paint, from which paint_table.py learns what each color becomes"""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rig import *
from shoot import *
import timeline as film

scheme, out = sys.argv[sys.argv.index('--') + 1 :]
os.makedirs(out, exist_ok=True)
r = Rig(scheme, 'pc')
S = Shooter(r, 512, 256, 24, 0.04)
for t in (
    0,
    6,
    9.6,
    13,
    18.4,
    21,
    25,
    28,
    33.6,
    42.8,
    51.8,
    57.2,
    63,
    65.5,
    72,
    79.8,
    86.4,
    95.6,
    103.8,
    107.6,
    109.3,
    114,
    120,
):
    S.moment(film, t, f'{out}/{scheme}-{round(t * 100):05d}')
print('done', scheme)
