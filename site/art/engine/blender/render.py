"""Renders one layer of a photograph of the engine. make.mjs runs it in Blender without a window:

    blender -b --factory-startup -P render.py -- --view see-pc --paint midnight --layer front --width 4608
        --samples 128 --noise 0.012 --seconds 150 --out FILE.exr

There are two layers: the engine (front), and what stands behind it (rear: the wheel, the pipes, the wall and the
floor), which is more out of focus. The light of each group of GROUPS is a picture of its own in FILE.exr, without
noise and as numbers of light, so that finish.mjs can switch the lights on and off. `--crop` renders a part of the
picture only, and writes the place of its upper left corner to FILE.json.

Reads engine.glb, studio.json, paint.json, atlas.png and air.png from WORK_DIR.
"""
import argparse
import json
import os
import sys

import bpy

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', '..', 'lib')]
sys.dont_write_bytecode = True   # no __pycache__ beside the sources

import look              # noqa: E402
import materials as mt   # noqa: E402
import scene             # noqa: E402

# The lamps of look.py, the wall, a weak light from everywhere, and four lights of the ruby: the room that shows in it,
# its shining facets, the gold around it, and what falls on the engine. The last one is the red light below it.
GROUPS = (*(lamp['name'] for lamp in look.LAMPS), 'wall', 'sky', 'room', 'lamp', 'cup', 'fire', 'beam')
REAR = ('wheel', 'pipe', 'wall', 'floor')   # how the names of the things in the rear layer start


def options():
    parser = argparse.ArgumentParser(prog='render.py')
    parser.add_argument('--view', required=True)
    parser.add_argument('--paint', required=True)
    parser.add_argument('--layer', choices=('front', 'rear'), required=True)
    parser.add_argument('--width', type=int, required=True, help='of the whole picture, in pixels')
    parser.add_argument('--samples', type=int, required=True, help='the most light paths for a pixel')
    parser.add_argument('--noise', type=float, required=True, help='a pixel with less noise is done')
    parser.add_argument('--seconds', type=float, required=True, help='the longest time')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--crop', help='left,top,right,bottom as shares of the picture')
    parser.add_argument('--out', required=True)
    return parser.parse_args(sys.argv[sys.argv.index('--') + 1:])


def use_gpu():
    """Cycles takes the first kind of graphics processor that this computer has, or the main processor."""
    preferences = bpy.context.preferences.addons['cycles'].preferences
    bpy.context.scene.render.engine = 'CYCLES'
    for kind in ('METAL', 'OPTIX', 'CUDA', 'HIP', 'ONEAPI'):
        try:
            preferences.compute_device_type = kind
        except TypeError:   # not in this build of Blender
            continue
        preferences.refresh_devices()
        for device in preferences.devices:
            device.use = device.type == kind
        if any(device.use for device in preferences.devices):
            bpy.context.scene.cycles.device = 'GPU'
            return


def paint_of(scheme, shade):
    """Gives a function from a paint of the glTF file and the name of its mesh to the material."""
    decals = mt.Decals(mt.image(mt.work('atlas.png')), mt.image(mt.work('air.png')))
    dim, made = scene.darkness(shade), {}

    def material_of(paint, mesh):
        name, _, tag = paint.partition('.')
        if name == 'silver' and mesh.startswith('bank'):
            tag = 'fin'   # darker than the other silver
        is_band = name == 'gold' and tag == 'decal'
        is_turned = is_band or (mesh in ('wheel', 'rotor') and name in ('silver', 'black'))
        key = (name, tag, is_turned)
        if key in made:
            return made[key]
        if name == 'ruby':   # scene.ruby makes it
            made[key] = bpy.data.materials.new('ruby')
            return made[key]
        numbers, own = mt.tuned(name, scheme, tag), f'{scheme}/{name}'
        numbers['shade'] = numbers.get('shade', 1.0) * look.DARKER.get(own, 1.0)
        made[key] = mt.paint(
            name, scheme, tag=tag, decals=decals if tag == 'decal' else None, dim=dim, aside=True,
            spin=((0, 0, 0), (0, 1, 0)) if is_turned else None,   # around the axis of the engine
            bevel=0.0035 if name in ('frame', 'black', 'trim') and not tag else None,
            sparkle=look.SPARKLE, double=look.DOUBLE if name == 'armor' else 0.0, white=look.INK,
            body=look.BODY.get(own, look.BODY.get(name, look.BODY[None])), **numbers)
        return made[key]
    return material_of


def build(view, studio, scheme, layer):
    parts = scene.load(mt.work('engine.glb'), paint_of(scheme, view['shade']))
    stone, engine = parts['gem'], [part for name, part in parts.items() if name != 'gem']
    for part in engine:
        part.visible_transmission = False   # Light that has left the ruby goes on to the room that only it sees.
    behind = [part for part in engine if part.name.startswith(('wheel', 'pipe', 'frame'))]
    scene.lamps({
        'engine': engine,
        'gear': behind,
        'rest': [part for part in engine if part not in behind],
        # The two lower cylinders and the body, but not the petals, which it would make flat and white
        'lower': [part for part in engine
                  if part.name == 'body' or (part.name.endswith(('-2', '-3')) and 'petal' not in part.name)],
        'ring': [parts['ring']],
    })
    scene.sky()
    room = [scene.wall(view['band']), scene.floor(studio['floor'])]
    room.append(scene.red_light(studio['floor'], studio['outlet'], engine))
    scene.ruby(stone, (0, 0, studio['ruby']['z']), studio['ruby']['radius'], view['camera'], engine)
    for thing in [*parts.values(), *room]:
        thing.visible_camera = thing.name.startswith(REAR) == (layer == 'rear')


def camera(view, blur):
    """The camera of the page (aim() in engine/model/camera.js), focused on the ruby. `blur` is explained
    in look.py."""
    given, (width, height) = view['camera'], view['size']
    data = bpy.data.cameras.new('camera')
    data.sensor_fit, data.sensor_height = 'VERTICAL', 24
    data.lens = 12 / given['lens']   # which is the tangent of half the angle
    data.shift_x, data.shift_y = -given['shift'][0] / 2 * width / height, -given['shift'][1] / 2
    data.clip_start, data.clip_end = 0.1, 200
    focus = given['focus']
    aperture = blur / 1080 * 2 * given['lens'] * focus * (focus + 1)   # the diameter
    data.dof.use_dof, data.dof.focus_distance = True, focus
    data.dof.aperture_fstop, data.dof.aperture_blades = data.lens / 1000 / aperture, 0
    thing = bpy.data.objects.new('camera', data)
    bpy.context.scene.collection.objects.link(thing)
    axes = [*given['right'], 0, *given['up'], 0, *given['back'], 0, *given['eye'], 1]
    thing.matrix_world = scene.UPRIGHT @ scene.columns(axes)
    bpy.context.scene.camera = thing


def settings(given, size):
    cycles, render = bpy.context.scene.cycles, bpy.context.scene.render
    render.resolution_x, render.resolution_y, render.resolution_percentage = *size, 100
    render.film_transparent = given.layer == 'front'
    render.use_compositing, render.use_sequencer = True, False
    bpy.context.scene.view_settings.view_transform = 'Raw'
    cycles.samples, cycles.seed = given.samples, given.seed
    cycles.use_adaptive_sampling, cycles.adaptive_threshold, cycles.time_limit = True, given.noise, given.seconds
    cycles.use_denoising = False   # `output` does it for each group
    # Light goes through many facets of the ruby and many clear lamps, but hardly from paint to paint.
    cycles.max_bounces, cycles.transmission_bounces, cycles.transparent_max_bounces = 14, 14, 24
    cycles.diffuse_bounces, cycles.glossy_bounces = 2, 5
    cycles.caustics_reflective = cycles.caustics_refractive = False
    cycles.sample_clamp_direct, cycles.sample_clamp_indirect, cycles.blur_glossy = 0.0, 6.0, 0.6
    cycles.use_light_tree = True


def output(path):
    """Takes the noise out of each group, and writes all of them with the depth and the coverage to one file."""
    layer = bpy.context.scene.view_layers[0]
    for name in GROUPS:
        layer.lightgroups.add(name=name)
    layer.cycles.denoising_store_passes = layer.use_pass_z = True
    tree = bpy.data.node_groups.new('output', 'CompositorNodeTree')
    bpy.context.scene.compositing_node_group = tree
    rendered, file = tree.nodes.new('CompositorNodeRLayers'), tree.nodes.new('CompositorNodeOutputFile')
    file.directory, file.file_name = os.path.dirname(path), os.path.splitext(os.path.basename(path))[0]
    file.format.media_type, file.format.file_format = 'MULTI_LAYER_IMAGE', 'OPEN_EXR_MULTILAYER'
    file.format.color_depth, file.format.exr_codec = '16', 'ZIP'
    for name in GROUPS:
        clean = tree.nodes.new('CompositorNodeDenoise')
        for source, target in (
                (f'Combined_{name}', 'Image'), ('Denoising Albedo', 'Albedo'), ('Denoising Normal', 'Normal')):
            tree.links.new(mt.sock(rendered.outputs, source), mt.sock(clean.inputs, target))
        file.file_output_items.new('RGBA', name)
        tree.links.new(clean.outputs[0], mt.sock(file.inputs, name))
    for name in ('depth', 'alpha'):
        file.file_output_items.new('FLOAT', name)
        tree.links.new(mt.sock(rendered.outputs, name.title()), mt.sock(file.inputs, name))


def crop(area, size, path):
    left, top, right, bottom = map(float, area.split(','))
    render = bpy.context.scene.render
    render.use_border = render.use_crop_to_border = True
    render.border_min_x, render.border_max_x = left, right
    render.border_min_y, render.border_max_y = 1 - bottom, 1 - top   # Blender counts from below
    corner = [round(left * size[0]), size[1] - round((1 - top) * size[1])]
    with open(f'{os.path.splitext(path)[0]}.json', 'w', encoding='utf-8') as file:
        json.dump({'corner': corner}, file)


def main():
    given = options()
    path = os.path.abspath(given.out)
    bpy.ops.wm.read_factory_settings(use_empty=True)
    use_gpu()
    with open(mt.work('studio.json'), encoding='utf-8') as file:
        studio = json.load(file)
    view = studio['views'][given.view]
    size = (given.width, round(given.width * view['size'][1] / view['size'][0]))
    build(view, studio, given.paint, given.layer)
    camera(view, look.LENS[given.layer])
    settings(given, size)
    output(path)
    if given.crop:
        crop(given.crop, size, path)
    bpy.ops.render.render()


if __name__ == '__main__':
    main()
