"""Builds the photo studio: the engine, the lamps, the wall and the floor, the red light, and the ruby.

Everything is written in the coordinates of the engine (x to the right, y up, z towards the reader), and `add` turns it
into those of Blender, where z is up. Each light belongs to a group (GROUPS in render.py), and every group becomes a
picture of its own. Reads the engine from the glTF file of make.mjs export.
"""
import functools
import json
import math
import struct

import bmesh
import bpy
import numpy as np
from mathutils import Matrix, Vector

import look
import materials as mt

UPRIGHT = Matrix(((1, 0, 0, 0), (0, 0, -1, 0), (0, 1, 0, 0), (0, 0, 0, 1)))
RAYS = ('camera', 'diffuse', 'glossy', 'transmission', 'volume_scatter', 'shadow')
# RUBY_LIGHT and ROOM of site/src/home-page/engine/paint.js, and where ROOM_FRAGMENT of shaders.js has the wall behind
# the engine and the far edge of the floor
RED, ROOM = (1.0, 0.045, 0.085), (0.985, 1.0, 1.03)
WALL_YAW, WALL_DISTANCE, FLOOR_EDGE = -0.35, 7, -4.4


# ---- Things ----

def columns(numbers):
    """A matrix from 16 numbers, column by column"""
    return Matrix([numbers[row::4] for row in range(4)])


def add(name, mesh, matrix=None, group='', rays=RAYS):
    """Puts a mesh into the scene. `group` is that of the light that it gives, and only `rays` see it."""
    thing = bpy.data.objects.new(name, mesh)
    bpy.context.scene.collection.objects.link(thing)
    thing.matrix_world = UPRIGHT @ (matrix or Matrix())
    thing.lightgroup = group
    for ray in RAYS:
        setattr(thing, f'visible_{ray}', ray in rays)
    return thing


def shine(name, mesh, group, rays, shader, sampling='NONE', matrix=None):
    """Adds a mesh that gives light: shader(g) builds its material. Rays look for a light with the `sampling` FRONT,
    which is worth it for a small strong one. A wide weak one is met often enough by chance."""
    material, g = mt.material(name)
    g.surface(shader(g))
    material.cycles.emission_sampling = sampling
    mesh.materials.append(material)
    return add(name, mesh, matrix, group, rays)


def shine_on(light, receivers, blockers=None):
    """Lets a light reach only some things, and only `blockers` stand in its way."""
    for role, things in (('receiver', receivers), ('blocker', blockers)):
        if things:
            collection = bpy.data.collections.new(f'{role} of {light.name}')
            for thing in things:
                collection.objects.link(thing)
            setattr(light.light_linking, f'{role}_collection', collection)


def mesh_of(name, points, faces):
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(points, [], faces)
    mesh.update()
    return mesh


def rectangle(name, center, u, v):
    """`u` and `v` are half its edges. It looks along u × v."""
    center, u, v = Vector(center), Vector(u), Vector(v)
    mesh = mesh_of(name, [center - u - v, center + u - v, center + u + v, center - u + v], [(0, 1, 2, 3)])
    mesh.uv_layers.new(name='UVMap').uv.foreach_set('vector', [0, 0, 1, 0, 1, 1, 0, 1])
    return mesh


def sphere(name, center, radius):
    mesh, form = bpy.data.meshes.new(name), bmesh.new()
    bmesh.ops.create_uvsphere(form, u_segments=48, v_segments=24, radius=radius, matrix=Matrix.Translation(center))
    form.to_mesh(mesh)
    form.free()
    mesh.shade_smooth()
    return mesh


def turned(name, profile, segments):
    """Turns a profile, [(radius, z), ...], around the z axis. It looks outwards."""
    angles = [i * math.tau / segments for i in range(segments)]
    points = [(r * math.cos(a), r * math.sin(a), z) for r, z in profile for a in angles]
    faces = []
    for ring in range(len(profile) - 1):
        for i in range(segments):
            a, b = ring * segments + i, ring * segments + (i + 1) % segments
            faces.append((a, b, b + segments, a + segments))
    mesh = mesh_of(name, points, faces)
    mesh.shade_smooth()
    return mesh


# ---- The engine ----

def load(path, material_of):
    """Puts the nodes of the glTF file into the scene: {name: object}. material_of(paint, mesh) gives the materials."""
    with open(path, 'rb') as file:
        data = file.read()
    length, = struct.unpack_from('<I', data, 12)
    gltf, binary = json.loads(data[20:20 + length]), 28 + length

    def read(number):
        accessor = gltf['accessors'][number]
        size = {'SCALAR': 1, 'VEC2': 2, 'VEC3': 3}[accessor['type']]
        kind = np.uint32 if accessor['componentType'] == 5125 else np.float32
        offset = binary + gltf['bufferViews'][accessor['bufferView']]['byteOffset']
        numbers = np.frombuffer(data, kind, accessor['count'] * size, offset)
        return numbers.reshape(-1, size) if size > 1 else numbers

    def mesh_from(description):
        parts = description['primitives']   # one for each paint
        tables = [{name: read(number) for name, number in part['attributes'].items()} for part in parts]
        triangles, counts = [read(part['indices']) for part in parts], [len(table['POSITION']) for table in tables]
        corners = np.concatenate([own + start for own, start in zip(triangles, np.cumsum([0, *counts]))])
        # Faces without decals have no places on the sheets, and their paints ask for none.
        places = np.concatenate([
            table.get('TEXCOORD_0', np.zeros((count, 2), np.float32)) for table, count in zip(tables, counts)])
        places[:, 1] = 1 - places[:, 1]   # glTF counts from the top, Blender from below
        mesh = bpy.data.meshes.new(description['name'])
        mesh.vertices.add(sum(counts))
        mesh.vertices.foreach_set('co', np.concatenate([table['POSITION'] for table in tables]).ravel())
        mesh.loops.add(len(corners))
        mesh.loops.foreach_set('vertex_index', corners.astype(np.int32))
        mesh.polygons.add(len(corners) // 3)
        mesh.polygons.foreach_set('loop_start', np.arange(0, len(corners), 3, np.int32))
        paint_of = np.repeat(np.arange(len(parts), dtype=np.int32), [len(own) // 3 for own in triangles])
        mesh.polygons.foreach_set('material_index', paint_of)
        mesh.uv_layers.new(name='UVMap').uv.foreach_set('vector', places[corners].ravel())
        for name, attribute in (('_EDGE', 'edge'), ('_LAMP', 'lamp')):
            if name in tables[0]:
                numbers = np.concatenate([table[name] for table in tables])
                mesh.attributes.new(attribute, 'FLOAT', 'POINT').data.foreach_set('value', numbers)
        mesh.update(calc_edges=True)
        # The normals of the page, with which flat faces look a little round
        mesh.shade_smooth()
        mesh.normals_split_custom_set_from_vertices(np.concatenate([table['NORMAL'] for table in tables]).tolist())
        for part in parts:
            mesh.materials.append(material_of(gltf['materials'][part['material']]['name'], description['name']))
        return mesh

    meshes, things = {}, {}
    for node in gltf['nodes']:
        number, name = node['mesh'], node['name']
        if number not in meshes:
            meshes[number] = mesh_from(gltf['meshes'][number])
        matrix = columns(node['matrix']) if 'matrix' in node else Matrix.Translation(node['translation'])
        things[name] = add(name, meshes[number], matrix)
    return things


def place(g):
    """The point that is shaded, in the coordinates of the engine"""
    point = g.position
    return point.x, point.z, -point.y


def darkness(shade):
    """The cylinder at the lower left goes dark towards the title (darkness() in shaders.js)."""
    def brightness(g):
        x, y, _ = place(g)
        return 1.0 - shade * 0.95 * g.smooth(0.10, 1.02, x * -0.72 + y * -0.69)
    return brightness


# ---- The studio ----

def axes_of(lamp):
    """The normal of a lamp and the directions of its two edges"""
    normal, u = Vector(lamp['normal']).normalized(), Vector(lamp['along'])
    u = (u - normal * normal.dot(u)).normalized()
    return normal, u, normal.cross(u)


def light_of(lamp, g):
    """The shader of a lamp: its light is brightest in its middle, and its back is clear."""
    uv = g.out('ShaderNodeUVMap', 'UV', uv_map='UVMap')
    x, y = uv.x * 2.0 - 1.0, uv.y * 2.0 - 1.0
    strength = 1.0 - 0.42 * g.min(1.0, 0.5 * (x * x + y * y))
    if 'grade' in lamp:
        strength = strength * g.lerp(*lamp['grade'], g.smooth(0.0, 1.0, y * 0.5 + 0.5))
    if 'soft' in lamp:
        strength = strength * g.smooth(0.0, lamp['soft'], 1.0 - g.abs(x))
        strength = strength * g.smooth(0.0, lamp['soft'], 1.0 - g.abs(y))
    light = g.emission(lamp['color'], strength * lamp['strength'])
    if 'only' in lamp:   # What it does not light sees through it, and not a black board.
        light = g.add_shader(g.clear(), light)
    return g.mix_shader(light, g.clear(), g.backfacing)


def lamps(parts):
    """`parts` has the things for each value of `only` in look.py."""
    for lamp in look.LAMPS:
        name, (_, u, v) = lamp['name'], axes_of(lamp)
        mesh = rectangle(name, lamp['center'], u * lamp['half'][0], v * lamp['half'][1])
        rays, shader = ('diffuse', 'glossy', 'transmission'), functools.partial(light_of, lamp)
        light = shine(f'light.{name}', mesh, name, rays, shader, 'FRONT')
        if 'only' in lamp:
            shine_on(light, parts[lamp['only']], parts['engine'] if lamp.get('through') else None)


def sky():
    """A very weak light from everywhere"""
    world = bpy.data.worlds.new('sky')
    bpy.context.scene.world = world
    world.lightgroup = 'sky'
    background = next(node for node in world.node_tree.nodes if node.type == 'BACKGROUND')
    background.inputs[0].default_value, background.inputs[1].default_value = (1, 1, 1, 1), 0.020


def wall(band):
    """The wall behind with a soft band of light, whose place, width and strength are `band` (wall() in shaders.js)"""
    s, c = math.sin(WALL_YAW), math.cos(WALL_YAW)

    def shader(g):
        x, y, z = place(g)
        high = y + 1.28
        width = g.lerp(0.24, 0.44, g.math('GREATER_THAN', high, 0.0))
        light = band[2] * g.exp(high * high * -1.0 / width) + 0.020 * g.exp(g.max(high, 0.0) / -1.5) + 0.0035
        across = (x * c - z * s - band[0]) / band[1]
        return g.emission(ROOM, light * g.lerp(0.15, 1.0, g.exp(across * across * -1.0)) + 0.0012)
    center = Vector((s, 0, c)) * -WALL_DISTANCE + Vector((0, 6, 0))
    mesh = rectangle('wall', center, Vector((c, 0, -s)) * 40, Vector((0, 14, 0)))
    return shine('wall', mesh, 'wall', RAYS, shader)


def floor(height):
    """A black glossy sheet. The higher a point is above it, the more its mirror image blurs."""
    material, g = mt.material('floor')
    point = g.position
    rough = g.lerp(*look.FLOOR['rough'], g.noise(point, 1.3, 3.0, 0.6))
    acrylic = g.principled(base_color=(0.0030, 0.0030, 0.0032), roughness=rough, ior=look.FLOOR['ior'])
    # Dust: in one of fifty squares, a dot somewhere near its middle
    square = g.scale(point, 95.0)
    random = g.cells(square)
    middle = g.pack(0.3 + 0.4 * random.x, 0.3 + 0.4 * random.y, 0.0)
    way = g.vmath('SUBTRACT', g.vmath('FRACTION', square), middle)
    dot = g.smooth(0.030, 0.006, way.x * way.x + way.y * way.y) * g.math('GREATER_THAN', random.z, 0.982)
    dust = g.shader('ShaderNodeBsdfDiffuse', {'Color': (0.11, 0.11, 0.11)})
    g.surface(g.mix_shader(acrylic, dust, dot * look.FLOOR['dust']))
    # From its edge in front of the wall to behind the camera
    s, c, near = math.sin(WALL_YAW), math.cos(WALL_YAW), 13
    center = Vector((0, height, 0)) + Vector((s, 0, c)) * ((near + FLOOR_EDGE) / 2)
    mesh = rectangle('floor', center, Vector((c, 0, -s)) * 30, Vector((s, 0, c)) * ((FLOOR_EDGE - near) / 2))
    mesh.materials.append(material)
    return add('floor', mesh)


def red_light(height, outlet, engine):
    """What the red light below the ruby does to the floor and to the engine. finish.mjs draws the light itself, so
    that it is the same line as that of the drawn engine. Gives the spot on the floor."""
    x, top, z = outlet

    def spot(g):
        px, _, pz = place(g)
        distance = (px - x) * (px - x) + (pz - z) * (pz - z)
        light = 0.85 * g.exp(distance / -0.0007) + 0.040 / (1.0 + distance * 38.0) * g.exp(distance * -0.8)
        return g.add_shader(g.clear(), g.emission(RED, light))
    mesh = rectangle('floor.spot', (x, height + 0.0004, z), (1.6, 0, 0), (0, 0, -1.6))
    on_floor = shine('floor.spot', mesh, 'beam', ('camera', 'glossy', 'diffuse'), spot)

    # A thin rod of light, clear so that it makes neither a shadow nor a black line in a reflection
    count, radius = 16, 0.0095
    angles = [i * math.tau / count for i in range(count)]
    points = [(x + radius * math.cos(a), y, z + radius * math.sin(a)) for y in (top, height) for a in angles]
    faces = [(i, (i + 1) % count, count + (i + 1) % count, count + i) for i in range(count)]
    rod = shine('beam', mesh_of('beam', points, faces), 'beam', ('diffuse', 'glossy'),
                lambda g: g.add_shader(g.clear(), g.emission(RED, 2.6)), 'AUTO')
    shine_on(rod, engine)
    return on_floor


# ---- The ruby ----

def lamps_around():
    """The three large lamps all around, as one sees them from the middle of the engine, in the layout that Blender has
    for a picture of the surroundings: straight up is the upper edge, and x is in the middle"""
    height, width = 1024, 2048
    tilt = (np.arange(height)[:, None] + 0.5) / height * math.pi
    turn = (0.5 - (np.arange(width)[None, :] + 0.5) / width) * math.tau
    ray = np.stack(np.broadcast_arrays(np.sin(tilt) * np.cos(turn), np.cos(tilt), -np.sin(tilt) * np.sin(turn)), -1)
    picture = np.zeros((height, width, 4), np.float32)
    for lamp in look.LAMPS[:3]:
        normal, u, v = map(np.array, axes_of(lamp))
        center, facing = np.array(lamp['center']), ray @ normal
        hit = ray * (center @ normal / np.where(facing < -1e-3, facing, np.inf))[..., None] - center
        x, y = hit @ u / lamp['half'][0], hit @ v / lamp['half'][1]
        strength = lamp['strength'] * (1 - 0.42 * np.minimum(1, 0.5 * (x * x + y * y)))
        if 'grade' in lamp:
            k = np.clip(y * 0.5 + 0.5, 0, 1)
            above, below = lamp['grade']
            strength = strength * (above + (below - above) * k * k * (3 - 2 * k))
        is_lamp = (facing < -1e-3) & (abs(x) <= 1) & (abs(y) <= 1)
        picture[..., :3] += (strength * is_lamp)[..., None] * lamp['color']
    image = bpy.data.images.new('lamps', width, height, float_buffer=True, is_data=True)
    image.pixels.foreach_set(picture[::-1].ravel())   # from the lower edge up
    return image


def stone_material(radius):
    """Glass with the index of a ruby, 1.76, whose reflection and whose own light are shaders beside it"""
    material, g = mt.material('ruby')
    point, inside = g.scale(g.local, 1.0 / radius), g.backfacing
    glass = g.principled(
        base_color=look.RUBY['tint'], roughness=0.0, ior=1.76, transmission_weight=1.0,
        transmission_dispersion_scale=1.0, transmission_dispersion_abbe_number=look.RUBY['abbe'],
        specular_tint=g.pack(inside, inside, inside))
    # The reflection on its outside is a shader of its own, or it would part into colors as well. That of the lamp
    # above fades from the upper edge of the table down.
    fades = g.lerp(*look.RUBY['window'], g.smooth(0.40, 0.93, point.x * -0.26 + point.y * 0.965))
    mirror = fades * g.shader('ShaderNodeFresnel', {'IOR': 1.76}) * (1.0 - inside)
    glass = g.add_shader(
        glass, g.shader('ShaderNodeBsdfAnisotropic', {'Color': g.pack(mirror, mirror, mirror), 'Roughness': 0.0}))
    # Three facets of its point shine, as shine() of ruby.js has it, and all others show them.
    deep = g.clamp(point.z * -1.15)
    deep = deep * deep
    glow = g.emission(
        g.pack(1.0, 0.05 + 0.40 * deep, 0.05 + 0.24 * deep), g.attribute('lamp') * (0.16 + 0.84 * deep) * inside)
    absorbed = [x / radius for x in look.RUBY['absorb']]
    density = max(absorbed) * 1.001
    volume = {'Color': [1 - x / density for x in absorbed], 'Density': density}
    g.surface(g.add_shader(glass, glow), g.shader('ShaderNodeVolumeAbsorption', volume))
    material.cycles.emission_sampling = 'NONE'
    return material


def ruby(stone, center, radius, camera, engine):
    """The stone bends the light and takes green and blue away from it. What has left it meets a room and a gold seat
    that only such light sees, as in surroundings() of site/src/home-page/engine/ruby.js."""
    stone.lightgroup = 'lamp'
    stone.data.materials.clear()
    stone.data.materials.append(stone_material(radius))
    around, picture = look.RUBY['surroundings'], lamps_around()

    def ray(g):
        """The direction of the light, in the coordinates of the engine"""
        return g.incoming.x * -1.0, g.incoming.z * -1.0, g.incoming.y

    def is_front(g):
        return g.smooth(0.02, 0.24, ray(g)[2])

    def room(g):
        x, y, z = ray(g)
        to_reader = x * camera['back'][0] + y * camera['back'][1] + z * camera['back'][2]
        reader = 1.0 - 0.92 * g.smooth(0.88, 0.985, to_reader)   # the dark shape of whoever looks
        up = g.smooth(-0.55, 0.95, y - 0.30 * x)
        light = g.scale((1.0, 0.97, 0.95), (0.026 + 2.1 * up * up) * reader * around)
        # The lamps are reddish in it: a green or blue spot alone would not look like a ruby.
        lamp = g.node('ShaderNodeTexEnvironment', image=picture)
        g.put(g.scale(g.incoming, -1.0), lamp.inputs[0])
        brightness = g.dot(mt.Vec(g, lamp.outputs[0]), (0.33, 0.34, 0.33)) * look.RUBY['glint'] * around
        light = light + g.scale((1.0, 0.42, 0.52), brightness)
        seat = g.scale((0.34, 0.105, 0.030), (0.03 + 0.97 * g.smooth(-0.35, 0.85, y)) * 0.44 * around)
        return g.emission(g.blend(seat, light, is_front(g)))

    def lit_seat(g):
        """The gold in the light of a bright ruby"""
        x, y, _ = ray(g)
        strength = 0.52 * (0.25 + 0.75 * g.smooth(-0.5, 0.8, y + 0.4 * x)) * (1.0 - is_front(g))
        return g.add_shader(g.clear(), g.emission((1.0, 0.13, 0.10), strength))

    def fire(g):
        light = g.add_shader(g.clear(), g.emission(RED, look.RUBY['light']))
        return g.mix_shader(light, g.clear(), g.backfacing)
    shine('room', sphere('room', center, radius * 1.09), 'room', ('transmission',), room)
    shine('cup', sphere('cup', center, radius * 1.06), 'cup', ('transmission',), lit_seat)
    # The light of the ruby on the engine: a flat dome over the stone that shines outwards only, so the stone does not
    # show it. The floor does not either, and shows the stone itself.
    angles = [i / 12 * math.pi / 2 for i in range(13)]
    profile = [(max(1e-4, radius * 0.945 * math.cos(a)), radius * 0.47 * math.sin(a)) for a in angles]
    above = Matrix.Translation((center[0], center[1], center[2] + radius * 0.03))
    dome = shine('fire', turned('fire', profile, 64), 'fire', ('diffuse', 'glossy'), fire, 'FRONT', above)
    shine_on(dome, engine)
