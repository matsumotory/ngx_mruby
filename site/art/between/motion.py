"""motion.py FORM WIDTH HEIGHT TIMES.json OUT [FROM TO] : where each point of a picture is in the next one, and in the one before.

It follows every part of the machine as it really moves, and the camera, so that a browser can draw what is between two
pictures (between.js). OUT/FORM-TIME.npz has `next` and `prev`, the way of a point to the right and down in heights of
the picture, and `near`, 1 / its distance, all as float16, the upper line first. FROM and TO are numbers of the list.
A list with every third time only gives the ways between those. Those that are there already stay."""

import sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'film'))
from rig import *
from shoot import *
import timeline as film
import OpenImageIO as oiio
form, w, h, times, out, *span = sys.argv[sys.argv.index('--') + 1:]
w, h = int(w), int(h); os.makedirs(out, exist_ok=True)
times = json.load(open(times)); a, b = map(int, span) if span else (0, len(times))
r = Rig(form=form); s = r.scene; S = Shooter(r, w, h, 1, 1.0)
s.cycles.use_adaptive_sampling = False; s.cycles.max_bounces = 0; s.cycles.transparent_max_bounces = 20
s.cycles.pixel_filter_type = 'BOX'; s.cycles.filter_width = 0.01
layer = s.view_layers[0]; layer.cycles.denoising_store_passes = False
layer.use_pass_position = layer.use_pass_object_index = True
for g in list(layer.lightgroups): layer.lightgroups.remove(g)
t = bpy.data.node_groups.new('motion', 'CompositorNodeTree'); s.compositing_node_group = t
rl, f = t.nodes.new('CompositorNodeRLayers'), t.nodes.new('CompositorNodeOutputFile')
f.format.media_type, f.format.file_format, f.format.color_depth, f.format.exr_codec = 'MULTI_LAYER_IMAGE', 'OPEN_EXR_MULTILAYER', '32', 'NONE'
f.file_output_items.new('VECTOR', 'p'); f.file_output_items.new('FLOAT', 'i')
t.links.new(mt.sock(rl.outputs, 'Position'), mt.sock(f.inputs, 'p')); t.links.new(mt.sock(rl.outputs, 'Object Index'), mt.sock(f.inputs, 'i'))
objects = [o for o in s.objects if o.type in ('MESH', 'CURVE', 'FONT', 'SURFACE')]
for i, o in enumerate(objects): o.pass_index = i + 1
print(len(objects), 'objects', flush=True)
def place(at):
    """Where everything is at a time, and the camera: matrices, the view, the lens and its shift"""
    side = film.joined(at); at2 = at if side is None else (max(at, 17.01) if side > 0.5 else min(at, 16.99))
    r.pose(film.state(at2, form)); S.aim(**film.camera(at, form, None if side is None else int(side > 0.5)))
    bpy.context.view_layer.update()
    m = np.empty((len(objects) + 1, 4, 4)); m[0] = np.eye(4)
    for i, o in enumerate(objects): m[i + 1] = np.array(o.matrix_world)
    d = S.cam.data
    return m, np.linalg.inv(np.array(S.cam.matrix_world)), d.lens / 24, (d.shift_x, d.shift_y)
def cast(p, view, lens, shift):
    q = p @ view[:3, :3].T + view[:3, 3]; far = np.maximum(-q[..., 2], 1e-3)
    return np.stack([q[..., 0] / far * lens - shift[0], -(q[..., 1] / far * lens - shift[1])], -1), far
yy, xx = np.mgrid[0:h, 0:w]; own = np.stack([(xx + 0.5 - w / 2) / h, (yy + 0.5 - h / 2) / h], -1)
start, done = time.time(), 0
for n in range(a, b):
    name = f'{form}-{round(times[n] * 100):05d}'
    if os.path.exists(f'{out}/{name}.npz'): continue
    others = {k: place(times[n + d]) for k, d in (('next', 1), ('prev', -1)) if 0 <= n + d < len(times)}
    m, view, lens, shift = place(times[n])
    f.directory, f.file_name = out, f'raw-{name}'; bpy.ops.render.render()
    exr = next(f'{out}/{x}' for x in os.listdir(out) if x.startswith(f'raw-{name}') and x.endswith('.exr'))
    i = oiio.ImageInput.open(exr); parts, k = {}, 0
    while i.seek_subimage(k, 0):
        spec = i.spec(); px = np.asarray(i.read_image(k, 0, 0, spec.nchannels, 'float')).reshape(h, w, spec.nchannels)
        for c, x in enumerate(spec.channelnames): parts[x] = px[..., c]
        k += 1
    i.close(); os.remove(exr)
    get = lambda name, axis: next(v for x, v in parts.items() if x.split('.')[-2:] == [name, axis] or x == f'{name}.{axis}')
    p = np.stack([get('p', c) for c in 'XYZ'], -1).astype(float); ids = next(v for x, v in parts.items() if x.split('.')[0] == 'i' or '.i.' in x or x == 'i').round().astype(int)
    empty = ids == 0
    if empty.any():   # behind everything: far away, straight through the pixel
        eye = np.linalg.inv(view); ray = np.stack([(own[..., 0] + shift[0]) / lens, (-own[..., 1] + shift[1]) / lens, -np.ones((h, w))], -1) @ eye[:3, :3].T
        p[empty] = (eye[:3, 3] + ray * 500)[empty]
    here, far = cast(p, view, lens, shift); save = dict(near=(1 / far).astype(np.float16))
    if done == 0: e = np.abs(here - own)[~empty] * h; print('own place, pixels off: mean', e.mean().round(3), 'most', e.max().round(2), 'empty', empty.mean().round(3), flush=True)
    inverse = np.linalg.pinv(m)
    for k, (m2, view2, lens2, shift2) in others.items():
        way = (m2 @ inverse)[ids]; q = (way[..., :3, :3] @ p[..., None])[..., 0] + way[..., :3, 3]
        there, _ = cast(q, view2, lens2, shift2); save[k] = (there - here).astype(np.float32)
    np.savez(f'{out}/{name}.npz', **{k: v.astype(np.float16) if v.dtype != np.float16 else v for k, v in save.items()}); done += 1
    if done % 20 == 0 or done < 3: print(name, round((time.time() - start) / done, 2), 's each', *(f"{k} {np.abs(v).max() * h:.0f}px" for k, v in save.items() if k != 'near'), flush=True)
print('done', flush=True)
