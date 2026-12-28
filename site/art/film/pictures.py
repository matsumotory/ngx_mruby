"""pictures.py FORM WIDTH HEIGHT SAMPLES TIMES.json OUT [FROM TO] : the pictures of the film at the times of a list.

Those that are there already stay."""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time
from rig import *
from shoot import *
import timeline as film

form, w, h, n, times, out, *span = sys.argv[sys.argv.index('--') + 1 :]
a, b = map(float, span) if span else (0, film.ANSWER)
os.makedirs(out, exist_ok=True)
name = lambda t: f'{out}/{form}-{round(t * 100):05d}'
todo = [t for t in json.load(open(times)) if a <= t <= b and not os.path.exists(f'{name(t)}.png')]
print(len(todo), 'to do', flush=True)
if todo:
    r = Rig(form=form)
    S = Shooter(r, int(w), int(h), int(n), 0.05)
    start = time.time()
    for i, t in enumerate(todo):
        S.moment(film, t, name(t))
        if i % 25 == 24:
            print(i + 1, round((time.time() - start) / (i + 1), 2), 's each', flush=True)
print('done', flush=True)
