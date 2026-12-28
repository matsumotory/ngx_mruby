"""depth.py FORM WIDTH HEIGHT SHOTS.json OUT : how near each point is that the cameras of the shots see.

FORM-TIME.z has 1 / distance along the view as float16, the lowest line first."""

import sys, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rig import *
from shoot import *
import timeline as film
import OpenImageIO as oiio

form, w, h, shots, out = sys.argv[sys.argv.index('--') + 1 :]
w, h = int(w), int(h)
os.makedirs(out, exist_ok=True)
r = Rig(form=form)
s = r.scene
S = Shooter(r, w, h, 1, 1.0)
s.cycles.use_adaptive_sampling = False
layer = s.view_layers[0]
layer.use_pass_z, layer.cycles.denoising_store_passes = True, False
t = bpy.data.node_groups.new('near', 'CompositorNodeTree')
s.compositing_node_group = t
rl, f = t.nodes.new('CompositorNodeRLayers'), t.nodes.new('CompositorNodeOutputFile')
f.format.media_type, f.format.file_format = 'MULTI_LAYER_IMAGE', 'OPEN_EXR_MULTILAYER'
f.format.color_depth, f.format.exr_codec = '32', 'ZIP'
f.file_output_items.new('FLOAT', 'z')
t.links.new(mt.sock(rl.outputs, 'Depth'), mt.sock(f.inputs, 'z'))
for at in sorted({shot['camera'] for shot in json.load(open(shots))}):
    name = f'{form}-{round(at * 100):05d}'
    r.pose(film.state(at, form))
    S.aim(**film.camera(at, form))
    s.camera.data.dof.use_dof = False
    f.directory, f.file_name = out, f'raw-{name}'
    bpy.ops.render.render()
    exr = next(f'{out}/{n}' for n in os.listdir(out) if n.startswith(f'raw-{name}') and n.endswith('.exr'))
    picture = oiio.ImageInput.open(exr)
    z = np.asarray(picture.read_image('float')).reshape(h, w, -1)[..., 0]
    picture.close()
    os.remove(exr)
    (1 / np.clip(z, 0.02, 60)).astype(np.float16)[::-1].tofile(f'{out}/{name}.z')
    print(name, flush=True)
print('done', flush=True)
