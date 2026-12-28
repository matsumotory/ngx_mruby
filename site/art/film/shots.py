"""shots.py FORM WIDTH HEIGHT SAMPLES SHOTS.json OUT : single pictures, each with the machine of one time and the camera of another.

Two states of the machine that are seen from the same place can go over into each other without a double image. Those
that are there already stay."""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time
from rig import *
from shoot import *
import timeline as film

form, w, h, n, shots, out = sys.argv[sys.argv.index('--') + 1 :]
os.makedirs(out, exist_ok=True)
todo = [s for s in json.load(open(shots)) if not os.path.exists(f"{out}/{form}-{s['name']}.png")]
print(len(todo), 'to do', flush=True)
if todo:
    r = Rig(form=form)
    S = Shooter(r, int(w), int(h), int(n), 0.03)
    for s in todo:
        start = time.time()
        path = f"{out}/{form}-{s['name']}"
        r.pose(film.state(s['state'], form))
        S.aim(**film.camera(s['camera'], form))
        S.save(path, S.light(path), film.grade(s['state'], form))
        print(s['name'], round(time.time() - start, 1), 's', flush=True)
print('done', flush=True)
