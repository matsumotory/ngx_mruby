"""machine.py FORM TIMES.json OUT.bin [RATIO SHINE.json] : the shape of the machine for the browser, and where its parts and its camera are at the times.
SHINE.json gets how bright everything is that shines at each time, for choose.mjs.

OUT.bin, compressed with gzip: the length of a JSON text (4 bytes), that text (padded to 4), and then the arrays that it names."""
import sys, os, gzip, struct, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rig import *
from shoot import *
import timeline as film
form, times, out, *more = sys.argv[sys.argv.index('--') + 1:]
ratio = float(more[0]) if more else 0.2; times = json.load(open(times)); os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
r = Rig(form=form); s = r.scene; S = Shooter(r, 3840 if form == 'pc' else 1536, 1920 if form == 'pc' else 3072, 1, 1.0)
def is_clear(m): return m.name.startswith(('glass', 'floor.spot')) or m.get('clear', False)
def is_tube(o): return o.name.startswith('tube')
def kept(o):
    if is_tube(o): return True  # its far half (shape)
    if o.type == 'CURVE': return any(m.name.startswith('glass') for m in o.data.materials if m)  # a cable: the glass around it is what one sees of it
    if o.type != 'MESH' or o.name.startswith('text'): return False  # Letters lie on what carries them.
    return max(o.dimensions) > 0.012 and not any(is_clear(m) for m in o.data.materials if m)  # One sees through glass, and through what only shines.
objects = [o for o in s.objects if kept(o)]
def place(at):
    side = film.joined(at); at2 = at if side is None else (max(at, 17.01) if side > 0.5 else min(at, 16.99))
    r.pose(film.state(at2, form)); S.aim(**film.camera(at, form, None if side is None else int(side > 0.5))); bpy.context.view_layer.update()
where, seen, cameras, stretch, shine = [], [], [], [], {}
OPEN, MIDDLE = (47, 69.5), 57  # when one looks into the glass tube of the arm, and from where
own_light = [(f'{m.name} {n.name}', n.outputs[0]) for m in bpy.data.materials if m.node_tree and not m.name.startswith(('comet', 'ember', 'splash', 'flow-')) for n in m.node_tree.nodes if n.type == 'VALUE']  # but for the lights that fly
for t in times:
    place(t); where.append([np.array(o.matrix_world) for o in objects]); seen.append([not o.hide_render and o.visible_camera and (OPEN[0] < t < OPEN[1] or not is_tube(o)) for o in objects])
    d = S.cam.data; cameras.append([*np.linalg.inv(np.array(S.cam.matrix_world))[:3].ravel(), d.lens / 24, d.shift_x, d.shift_y]); stretch.append(film.state(t, form)['ext'])
    for name, value in [(n, v.default_value) for n, v in own_light] + list(film.grade(t, form).items()): shine.setdefault(name, []).append(round(float(value), 4))
if len(more) > 1: json.dump(shine, open(more[1], 'w'))
where, seen = np.array(where).transpose(1, 0, 2, 3), np.array(seen).T   # object, time
print(len(objects), 'objects,', len(times), 'times', flush=True)
# what moves together and is there at the same times is one part; its points are where they are at the first time at which it is there
parts = collections.OrderedDict(); inverse = np.linalg.pinv
for i, o in enumerate(objects):
    if not seen[i].any(): continue
    first = int(np.argmax(seen[i])); own = where[i][first]
    if abs(np.linalg.det(own[:3, :3])) < 1e-12: continue
    way = where[i] @ np.linalg.inv(own)
    parts.setdefault((np.round(way, 4).tobytes(), seen[i].tobytes()), (way, seen[i], []))[2].append((o, own))
points, deltas, owners, faces, count, cache = [], [], [], [], 0, {}
bench = bpy.data.scenes.new('few')  # where a shape loses triangles, without the rest of the machine
def shape(o):
    """Points and triangles of an object, with fewer of them, and how far each point goes where the arm gets longer"""
    keys = o.type == 'MESH' and o.data.shape_keys and 'out' in o.data.shape_keys.key_blocks and o.data.shape_keys.key_blocks['out']; name = (o.data.name, bool(keys))
    if name in cache: return cache[name]
    if is_tube(o):  # What one sees through the glass lies on its far half, or the browser would take it from far behind the machine.
        o.data.calc_loop_triangles(); p, f = np.array([v.co[:] for v in o.data.vertices]), np.array([t.vertices[:] for t in o.data.loop_triangles])
        k = int(np.argmin(np.abs(np.array(times) - MIDDLE))); eye = np.linalg.inv(np.vstack([np.array(cameras[k][:12]).reshape(3, 4), (0, 0, 0, 1)]))[:3, 3]
        to = np.linalg.inv(where[objects.index(o)][k]) @ np.append(eye, 1); far = p[f].mean(1)[:, :2] @ to[:2] < 0
        cache[name] = p, np.zeros_like(p), f[far]; return cache[name]
    if keys and o.name.endswith('-0'):
        base = np.array([v.co[:] for v in o.data.shape_keys.key_blocks[0].data]); far = np.array([v.co[:] for v in keys.data]); o.data.calc_loop_triangles()
        cache[name] = base, far - base, np.array([t.vertices[:] for t in o.data.loop_triangles]); return cache[name]
    m = o.data.copy() if o.type == 'MESH' else bpy.data.meshes.new_from_object(o.evaluated_get(bpy.context.evaluated_depsgraph_get())); c = bpy.data.objects.new('few', m); bench.collection.objects.link(c)
    if keys: c.shape_key_clear()
    c.modifiers.new('one', 'WELD').merge_threshold = 1e-5  # Faces that only lie beside each other would leave gaps.
    d = c.modifiers.new('few', 'DECIMATE'); n = len(m.polygons); own = 0.6 if o.name.startswith(('wheel', 'rotor', 'body')) else ratio; d.ratio = max(own, min(1, 60 / max(1, n))) if n > 60 else 1; d.use_collapse_triangulate = True
    layer = bench.view_layers[0]; layer.update(); e = c.evaluated_get(layer.depsgraph); g = e.to_mesh(); g.calc_loop_triangles()
    p = np.array([v.co[:] for v in g.vertices]); f = np.array([t.vertices[:] for t in g.loop_triangles]); e.to_mesh_clear(); bpy.data.objects.remove(c); cache[name] = p, np.zeros_like(p), f
    return cache[name]
TRUE = 1.5e-4  # how far a point may be from where it is: less than a pixel, also of the nearest part
T = np.array(times)
def bends(way, on, box):
    """The numbers of the times between which a part goes straight, as far as it is there"""
    corners = np.array([[box[i, 0], box[j, 1], box[k, 2], 1] for i in (0, 1) for j in (0, 1) for k in (0, 1)]); spots = np.einsum('tij,cj->tci', way[:, :3], corners)
    near = on | np.roll(on, 1) | np.roll(on, -1); kept, left = {0, len(T) - 1}, [(0, len(T) - 1)]
    while left:
        a, b = left.pop()
        if b - a < 2: continue
        k = ((T[a:b + 1] - T[a]) / (T[b] - T[a]))[:, None, None]; off = np.linalg.norm(spots[a:b + 1] - spots[a] * (1 - k) - spots[b] * k, axis=2).max(1) * near[a:b + 1]; m = int(off.argmax())
        if off[m] > TRUE: kept.add(a + m); left += [(a, a + m), (a + m, b)]
    return sorted(kept)
rows, whens, starts, there = [], [], [0], np.zeros((len(parts), len(times)), np.uint8)
for k, (way, on, members) in enumerate(parts.values()):
    there[k] = on; own_points = []
    for o, own in members:
        p, d, f = shape(o)
        if not len(f): continue
        points.append(p @ own[:3, :3].T + own[:3, 3]); deltas.append(d @ own[:3, :3].T); owners.append(np.full(len(p), k)); faces.append(f + count); count += len(p); own_points += [points[-1], points[-1] + deltas[-1] * max(stretch)]
    at = bends(way, on, np.array([np.concatenate(own_points).min(0), np.concatenate(own_points).max(0)])) if own_points else [0]
    rows.append(way[at, :3].reshape(-1, 12)); whens.append(at); starts.append(starts[-1] + len(at))
print(starts[-1], 'places of', len(parts), 'parts', flush=True)
points, deltas, owners, faces = map(np.concatenate, (points, deltas, owners, faces))
# the points in the order in which the triangles need them
order = np.full(len(points), -1); order[list(dict.fromkeys(faces.ravel().tolist()))] = np.arange(len(set(faces.ravel().tolist())))
used = np.argsort(np.where(order < 0, len(points), order), kind='stable')[: (order >= 0).sum()]
points, deltas, owners, faces = points[used], deltas[used], owners[used], order[faces]
most = max(np.abs(deltas).max(), 1e-6)
# a point is a share of the box of its part
low = np.array([points[owners == k].min(0) if (owners == k).any() else (0, 0, 0) for k in range(len(parts))]); size = np.array([np.ptp(points[owners == k], 0) if (owners == k).any() else (1, 1, 1) for k in range(len(parts))]) + 1e-9
shares = np.round((points - low[owners]) / size[owners] * 65535)


def small(a, kind, step=None):
    """The numbers as the way from each one to the next along the first axis, their low bytes first and then their high ones"""
    a = np.asarray(a).astype(np.int64); a = np.diff(a, axis=0, prepend=0).astype(kind)
    return np.frombuffer(a.tobytes(), np.uint8).reshape(-1, np.dtype(kind).itemsize).T.copy()


def since_new(faces):
    """Each triangle point as how long ago its number was new: 0 for a new one"""
    out, high = np.empty(faces.size, np.uint32), 0
    for i, v in enumerate(faces.ravel().tolist()):
        out[i] = high - v
        high += v == high
    return np.frombuffer(out.tobytes(), np.uint8).reshape(-1, 4).T.copy()


# the lights that fly: for every STEP of the time those that are there, as a line from where they come to where they go
STEP, COLORS = 0.04, {'W': 0, 'A': 1, 'R': 2, 'S': 3}; glows, glow_at = [], [0]
own = [(None, g, o, 1, 'A' if n in ('back', 'b-back') else 'W') for n, (q, g, _) in r.flows.items() for o in q.o.children] + [(i, g, o, 0, 'W') for i, (q, g, o) in enumerate(r.comets)] + [(None, g, o, 0, 'R') for q, g, o in r.embers] + [(None, r.splash[1], r.splash[2], 2, 'S')]
# A request has the place in the list that is free at that time, and moves up when one before it has arrived. It keeps one name.
names, before, count = [], [], len(own)
def still_flies(a, b): return a[0] == b[0] and a[4:6] == b[4:6] and -1e-6 <= a[1] - b[1] < 0.5
for n in range(int(film.ANSWER / STEP) + 2):
    now = film.state(min(n * STEP, film.ANSWER), form); flying, free, new = now.get('comets') or [], list(range(len(before))), []
    for c in flying:
        old = next((j for j in free if still_flies(before[j], c)), None)
        if old is None: new.append(count); count += 1
        else: free.remove(old); new.append(names[old])
    names, before = new, flying
    if not (now.get('flows') or now.get('comets') or now.get('embers') or now.get('splash', (0, 0))[1] > 0):
        glow_at.append(len(glows))
        continue
    r.pose(now); bpy.context.view_layer.update()
    for i, (slot, g, o, kind, color) in enumerate(own):
        strength = g.v.outputs[0].default_value
        if o.hide_render or strength <= 0: continue
        w = np.array(o.matrix_world); a, b = ((0, 0, -1), (0, 0, 0)) if kind == 0 else ((0, 0, 0), (0, 0, 1)); radius = np.linalg.norm(w[:3, 0]) * (0.030 if kind == 0 else 1 if kind == 1 else 0.111)
        glows.append([i if slot is None else names[slot], kind, COLORS[color], strength, *(w[:3, :3] @ a + w[:3, 3]), *(w[:3, :3] @ b + w[:3, 3]), radius])
    glow_at.append(len(glows))
print(len(glows), 'places of lights,', count - len(own), 'requests', flush=True)
FINE = 1e5  # The rows of a place are kept as whole numbers of 1 / FINE.
arrays = dict(
    glows=np.array(glows, np.float32).reshape(-1, 11), glow_at=np.array(glow_at, np.uint16),
    points=small(shares, np.uint16), boxes=np.concatenate([low, size], 1).astype(np.float32), deltas=small(np.round(deltas / most * 32767), np.int16), owners=small(owners, np.int16), faces=since_new(faces),
    tracks=small(np.round(np.concatenate(rows) * FINE), np.int32), whens=np.concatenate(whens).astype(np.uint16), starts=np.array(starts, np.uint16), there=there,
    cameras=np.array(cameras, np.float32), stretch=np.array(stretch, np.float32),
)
text, body, at = {}, [], 0
for name, a in arrays.items():
    b = a.tobytes(); b += bytes(-len(b) % 4); text[name] = [at, a.size, a.dtype.name, list(a.shape)]; body.append(b); at += len(b)
head = json.dumps(dict(step=STEP, fine=FINE, form=form, floor=round(float(r.stage.matrix_world.translation.z), 5), times=times, parts=len(parts), most=float(most), arrays=text)).encode(); head += b' ' * (-len(head) % 4)
data = gzip.compress(struct.pack('<I', len(head)) + head + b''.join(body), 9); open(out, 'wb').write(data)
print(len(parts), 'parts,', len(points), 'points,', len(faces), 'triangles,', round(len(data) / 1e6, 2), 'MB;', {k: round(len(gzip.compress(v.tobytes(), 9)) / 1e6, 2) for k, v in arrays.items()})
