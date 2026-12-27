"""What the scenes of the cover and of the metal frames have in common: meshes, bolts, lamps and the file of a render.

Writes no files itself; the next render writes the one that save_layers() names.
"""
import math
import os

import bpy
import numpy as np
from mathutils import Vector

import materials as mt

SCALE = 2.58   # the unit of the engine in these scenes. The texture of its paints is then as large as in the first act.


def new_scene():
    """An empty scene for Cycles, on the graphics card if there is one that it can use"""
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    scene.render.engine = 'CYCLES'
    scene.render.film_transparent = True
    scene.cycles.use_denoising = False   # save_layers() does it for each layer.
    preferences = bpy.context.preferences.addons['cycles'].preferences
    for kind in ('METAL', 'OPTIX', 'CUDA', 'HIP', 'ONEAPI'):
        try:
            preferences.compute_device_type = kind
        except TypeError:   # not in Blender for this system
            continue
        preferences.refresh_devices()
        for device in preferences.devices:
            device.use = device.type == kind
        if any(device.use for device in preferences.devices):
            scene.cycles.device = 'GPU'
            break
    return scene


def add_mesh(name, points, faces, material, sharp=None, group=None):
    """Adds a smooth mesh. `faces` is an array with four points for each face, or a list of faces of any size. Edges
    of more than `sharp` degrees stay edges. `group` is a collection of things that have lamps of their own."""
    if isinstance(faces, np.ndarray):
        corners, starts = faces.ravel(), np.arange(0, faces.size, 4)
    else:
        corners = [corner for face in faces for corner in face]
        starts = np.cumsum([0] + [len(face) for face in faces[:-1]])
    mesh = bpy.data.meshes.new(name)
    mesh.vertices.add(len(points))
    mesh.vertices.foreach_set('co', np.asarray(points, np.float32).ravel())
    mesh.loops.add(len(corners))
    mesh.loops.foreach_set('vertex_index', np.asarray(corners, np.int32))
    mesh.polygons.add(len(starts))
    mesh.polygons.foreach_set('loop_start', np.asarray(starts, np.int32))
    mesh.update(calc_edges=True)
    mesh.materials.append(material)
    mesh.shade_smooth()
    if sharp:
        mesh.set_sharp_from_angle(angle=math.radians(sharp))
    return add_object(name, mesh, group)


def add_object(name, data, group=None):
    added = bpy.data.objects.new(name, data)
    bpy.context.scene.collection.objects.link(added)
    if group:
        group.objects.link(added)
    return added


def turned(rings, end=None):
    """Points and faces of a part around z. A ring is a list of (radius, z), one for each of its directions. The last
    ring gets a face with `end='cap'`, and is joined with the first one with `end='first'`."""
    size, count = len(rings[0]), len(rings)
    points = [
        (radius * math.cos(math.tau * i / size), radius * math.sin(math.tau * i / size), z)
        for ring in rings for i, (radius, z) in enumerate(ring)]
    faces = []
    for ring in range(count if end == 'first' else count - 1):
        a, b = ring * size, (ring + 1) % count * size
        faces += [(a + i, a + (i + 1) % size, b + (i + 1) % size, b + i) for i in range(size)]
    if end == 'cap':
        faces.append(tuple(range((count - 1) * size, count * size)))
    return points, faces


def washer(profile, segments):
    return turned([[place] * segments for place in profile], end='cap')


def hexagon_head(size, height, flat=0.93, chamfer=28, top=((0.94, 0.0), (0.5, 0.004))):
    """The head of a bolt. `size` is half of the distance between two opposite sides. A lathe has cut the corners, by
    `chamfer` degrees, outside of a circle of `flat` times that size. `top` has the rings inside of it: the part of its
    radius, and how much higher than `height` they are, in sizes."""
    rounding = 0.10 * size
    corner = (size - rounding) / math.cos(math.pi / 6) + rounding
    radii = []
    for i in range(144):
        from_side = (math.tau * i / 144 + math.pi / 6) % (math.pi / 3) - math.pi / 6
        radii.append(min(size / math.cos(from_side), corner))
    circle = flat * size
    edge = [height - max(0, radius - circle) * math.tan(math.radians(chamfer)) for radius in radii]
    rings = [[(radius, 0.0) for radius in radii]]
    for inwards, up in ((0, -0.10), (0.012, -0.035), (0.05, 0.018)):   # a small rounding along the edge
        rings.append([(radius - inwards * size, z + up * size) for radius, z in zip(radii, edge)])
    rings.append([(circle * 0.985, height - 0.004 * size)] * 144)
    rings += [[(circle * part, height + up * size)] * 144 for part, up in top]
    return turned(rings, end='cap')


def add_lamp(group, center, towards, along, half, strength, color=(1, 0.985, 0.96), soft=(0, 0), shade=None, only=()):
    """Adds a flat lamp, whose light goes to the layer `group`. Reflections show it, the picture itself does not.

    towards   a point that it faces
    along     the direction of its first side; `half` is half of the length of both
    soft      for both sides, the part at each end in which the light fades out
    shade     a function that takes the Graph and a place on the lamp, -1 to 1 along both sides, and gives a factor
    only      the collections that it lights. Without them it lights everything.
    """
    center, along = Vector(center), Vector(along).normalized()
    normal = (Vector(towards) - center).normalized()
    along = (along - normal * normal.dot(along)).normalized()
    material, g = mt.material('lamp')
    uv = g.out('ShaderNodeUVMap', 'UV', uv_map='UVMap')
    s, t = uv.x * 2.0 - 1.0, uv.y * 2.0 - 1.0
    factor = 1.0
    for place, width in zip((s, t), soft):
        if width:
            factor = factor * g.smooth(0.0, width, 1.0 - g.abs(place))
    if shade:
        factor = factor * shade(g, s, t)
    glow = g.shader('ShaderNodeAddShader', {0: g.clear(), 1: g.emission(color, factor * strength)})
    g.surface(g.mix_shader(glow, g.clear(), g.backfacing))   # A lamp is in the way of no other light.
    side, up = along * half[0], normal.cross(along) * half[1]
    corners = [center - side - up, center + side - up, center + side + up, center - side + up]
    lamp = add_mesh('lamp', corners, [(0, 1, 2, 3)], material)
    lamp.data.uv_layers.new(name='UVMap').uv.foreach_set('vector', [0, 0, 1, 0, 1, 1, 0, 1])
    lamp.lightgroup = group
    lamp.visible_camera = lamp.visible_shadow = False
    if only:
        lamp.light_linking.receiver_collection = bpy.data.collections.new('lit')
        for lit in only:
            for thing in lit.objects:
                lamp.light_linking.receiver_collection.objects.link(thing)


def add_sky(scene, strength):
    """The weak light that comes from everywhere"""
    scene.world = bpy.data.worlds.new('sky')
    scene.world.lightgroup = 'base'
    background = next(node for node in scene.world.node_tree.nodes if node.type == 'BACKGROUND')
    background.inputs['Color'].default_value = (0.85, 0.92, 1.0, 1)
    background.inputs['Strength'].default_value = strength


def save_layers(scene, path, groups, denoise):
    """Has the next render write an OpenEXR file with a layer for each group of lamps, and one with the alpha.

    Each group is freed from noise on its own, because the page dims them on their own.
    """
    layer = scene.view_layers[0]
    for group in groups:
        layer.lightgroups.add(name=group)
    layer.cycles.denoising_store_passes = denoise
    tree = bpy.data.node_groups.new('layers', 'CompositorNodeTree')
    scene.compositing_node_group = tree
    render, file = tree.nodes.new('CompositorNodeRLayers'), tree.nodes.new('CompositorNodeOutputFile')
    file.directory, file.file_name = os.path.split(os.path.splitext(os.path.abspath(path))[0])
    file.format.color_depth, file.format.exr_codec = '16', 'ZIP'
    for group in groups:
        light = render.outputs[f'Combined_{group}']
        if denoise:
            clean = tree.nodes.new('CompositorNodeDenoise')
            tree.links.new(light, clean.inputs['Image'])
            tree.links.new(render.outputs['Denoising Albedo'], clean.inputs['Albedo'])
            tree.links.new(render.outputs['Denoising Normal'], clean.inputs['Normal'])
            light = clean.outputs['Image']
        file.file_output_items.new('RGBA', group)
        tree.links.new(light, file.inputs[group])
    file.file_output_items.new('FLOAT', 'alpha')
    tree.links.new(render.outputs['Alpha'], file.inputs['alpha'])
