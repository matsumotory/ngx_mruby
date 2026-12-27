"""The paints of a painted model as materials for Cycles, the renderer of Blender. The engine and the cover use them.

    import materials as mt
    material = mt.paint('armor', 'candy')                                 # a name of NAMES in a scheme of paint.js
    material = mt.paint('armor', 'candy', **mt.tuned('armor', 'candy'))   # the same as in the photographs
    mesh.materials.append(material)

From below, a paint is a silver ground with fine grains of metal, a layer of color that is deeper where one looks at it
aslant, decals and panel lines filled with ink, and a glossy clear coat. Gold, silver and copper are metal under a
thin clear coat. Lengths are in the unit of the engine (site/src/home-page/engine/engine.js).

Reads WORK_DIR/paint.json, the numbers of paint.js, which `make.mjs export` in site/art/engine/ writes.
"""
import functools
import json
import math
import os

import bpy

NAMES = ('armor', 'gold', 'accent', 'frame', 'copper', 'silver', 'black', 'trim', 'red', 'rubber', 'pipe')
METAL = {'gold', 'copper', 'silver'}   # without a layer of color
LUMINANCE = (0.2126, 0.7152, 0.0722)

# What the photographs change of paint.json, because there light also goes from one part to the other. The key is the
# paint, the paint and its place on the engine, or the scheme and the paint, and later ones win. `shade` multiplies the
# color; the rest replaces the number of the same name.
TUNED = {
    'silver': {'rough': 0.15},
    'silver.fin': {'shade': 0.53, 'rough': 0.24},
    'gold': {'rough': 0.19},
    'gold.decal': {'rough': 0.3, 'wide': 0.35},
    'copper': {'rough': 0.2},
    'pipe': {'rough': 0.2, 'wide': 0.4},
    'frame': {'shade': 0.67, 'rough': 0.27, 'wide': 0.4},
    'rubber': {'shade': 0.34, 'rough': 0.3},
    'gunmetal/armor': {'rough': 0.27, 'wide': 0.55, 'shade': 0.85, 'flake': 0.45},
    'candy/armor': {'shade': 0.80, 'wide': 0.34},
    'candy/gold': {'c': [0.80, 0.575, 0.165]},
}


def tuned(name, scheme='midnight', tag=''):
    """The changes for one paint, as arguments for `paint`. `tag` is its place on the engine."""
    keys = (name, f'{name}.{tag}', f'{scheme}/{name}', f'{scheme}/{name}.{tag}')
    return {number: value for key in keys for number, value in TUNED.get(key, {}).items()}


def work(name):
    """A file that one step leaves for the next one (WORK_DIR; site/art/work if it is not set)"""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.environ.get('WORK_DIR') or os.path.join(here, '..', 'work'), name)


@functools.cache
def table():
    """{'midnight': {'armor': {'c': [r, g, b], 'rough': ..., ...}, ..., 'ink': [[r, g, b], [r, g, b]]}, ...}"""
    with open(work('paint.json'), encoding='utf-8') as file:
        return json.load(file)


# ---- Nodes, written as formulas ----

def sock(sockets, *names):
    """An input or an output by its number, its identifier or its name: the first of `names` that is there"""
    for name in names:
        if isinstance(name, int):
            return sockets[name]
        for socket in sockets:
            if socket.identifier == name:
                return socket
        for socket in sockets:
            if socket.name == name and socket.enabled:
                return socket
    raise KeyError(f'none of {names} is among {[(socket.name, socket.identifier) for socket in sockets]}')


def _operator(name, swapped=False):
    def method(self, other):
        return self.calculate(name, *((other, self) if swapped else (self, other)))
    return method


class Val:
    """A number that a node gives (its output `s`). Arithmetic with it adds the nodes that calculate."""

    def __init__(self, g, s):
        self.g, self.s = g, s

    def calculate(self, operation, a, b):
        return self.g.math(operation, a, b)

    __add__, __radd__ = _operator('ADD'), _operator('ADD', swapped=True)
    __sub__, __rsub__ = _operator('SUBTRACT'), _operator('SUBTRACT', swapped=True)
    __mul__, __rmul__ = _operator('MULTIPLY'), _operator('MULTIPLY', swapped=True)
    __truediv__, __rtruediv__ = _operator('DIVIDE'), _operator('DIVIDE', swapped=True)
    __pow__ = _operator('POWER')

    def __neg__(self):
        return self * -1.0


class Vec(Val):
    """The same for three numbers: a place, a direction or a color"""
    parts = None

    def calculate(self, operation, a, b):
        return self.g.vmath(operation, self.g.triple(a), self.g.triple(b))

    def split(self):
        if self.parts is None:
            node = self.g.node('ShaderNodeSeparateXYZ')
            self.g.put(self, node.inputs[0])
            self.parts = tuple(Val(self.g, socket) for socket in node.outputs)
        return self.parts

    x = property(lambda self: self.split()[0])
    y = property(lambda self: self.split()[1])
    z = property(lambda self: self.split()[2])


class Graph:
    """Builds the nodes of one material. A value is a number, three numbers, or what one of these methods gave."""

    def __init__(self, tree):
        self.tree = tree
        self.cache = {}
        tree.nodes.clear()

    def node(self, kind, **properties):
        node = self.tree.nodes.new(kind)
        for name, value in properties.items():
            setattr(node, name, value)
        return node

    def put(self, value, socket):
        """Gives a value to an input."""
        if value is None:
            return
        if isinstance(value, (Val, bpy.types.NodeSocket)):
            self.tree.links.new(value.s if isinstance(value, Val) else value, socket)
            return
        if hasattr(socket.default_value, '__len__'):
            value = tuple(value) if hasattr(value, '__len__') else (value,) * 3
            if len(socket.default_value) == 4 and len(value) == 3:
                value = (*value, 1.0)
        socket.default_value = value

    def triple(self, value):
        if isinstance(value, (Vec, tuple, list)):
            return value
        return self.pack(value, value, value) if isinstance(value, Val) else (value,) * 3

    # Numbers

    def math(self, operation, *values, clamp=False):
        node = self.node('ShaderNodeMath', operation=operation, use_clamp=clamp)
        for value, socket in zip(values, node.inputs):
            self.put(value, socket)
        return Val(self, node.outputs[0])

    def exp(self, a):
        return self.math('EXPONENT', a)

    def sqrt(self, a):
        return self.math('SQRT', a)

    def abs(self, a):
        return self.math('ABSOLUTE', a)

    def min(self, a, b):
        return self.math('MINIMUM', a, b)

    def max(self, a, b):
        return self.math('MAXIMUM', a, b)

    def clamp(self, a):
        """a, but at least 0 and at most 1"""
        return self.math('ADD', a, 0.0, clamp=True)

    def lerp(self, a, b, k):
        return self.math('MULTIPLY_ADD', k, b - a, a)

    def smooth(self, a, b, x):
        """smoothstep(a, b, x) of GLSL"""
        node = self.node('ShaderNodeMapRange', data_type='FLOAT', interpolation_type='SMOOTHSTEP')
        for value, socket in zip((x, a, b, 0.0, 1.0), node.inputs):
            self.put(value, socket)
        return Val(self, node.outputs[0])

    # Three numbers

    def vmath(self, operation, *values):
        node = self.node('ShaderNodeVectorMath', operation=operation)
        for value, socket in zip(values, node.inputs):
            self.put(value, socket)
        if operation in ('DOT_PRODUCT', 'LENGTH', 'DISTANCE'):
            return Val(self, node.outputs['Value'])
        return Vec(self, node.outputs['Vector'])

    def scale(self, vector, k):
        node = self.node('ShaderNodeVectorMath', operation='SCALE')
        self.put(vector, node.inputs[0])
        self.put(k, sock(node.inputs, 'Scale'))
        return Vec(self, node.outputs['Vector'])

    def pack(self, x, y, z):
        node = self.node('ShaderNodeCombineXYZ')
        for value, socket in zip((x, y, z), node.inputs):
            self.put(value, socket)
        return Vec(self, node.outputs[0])

    def dot(self, a, b):
        return self.vmath('DOT_PRODUCT', a, b)

    def norm(self, a):
        return self.vmath('NORMALIZE', a)

    def blend(self, a, b, k):
        """A color between a (k = 0) and b (k = 1)"""
        node = self.node('ShaderNodeMix', data_type='RGBA', blend_type='MIX', clamp_factor=True)
        self.put(k, sock(node.inputs, 'Factor_Float'))
        self.put(a, sock(node.inputs, 'A_Color'))
        self.put(b, sock(node.inputs, 'B_Color'))
        return Vec(self, sock(node.outputs, 'Result_Color'))

    # What is known of the point that a ray meets

    def out(self, kind, name, cls=Vec, **properties):
        """An output of a node that has no input. The same node is made only once."""
        key = (kind, tuple(sorted(properties.items())))
        if key not in self.cache:
            self.cache[key] = self.node(kind, **properties)
        return cls(self, sock(self.cache[key].outputs, name))

    position = property(lambda self: self.out('ShaderNodeNewGeometry', 'Position'))
    normal = property(lambda self: self.out('ShaderNodeNewGeometry', 'Normal'))
    incoming = property(lambda self: self.out('ShaderNodeNewGeometry', 'Incoming'))
    backfacing = property(lambda self: self.out('ShaderNodeNewGeometry', 'Backfacing', Val))
    local = property(lambda self: self.out('ShaderNodeTexCoord', 'Object'))

    def attribute(self, name):
        """A number that the mesh has for each vertex"""
        return self.out('ShaderNodeAttribute', 'Factor', Val, attribute_type='GEOMETRY', attribute_name=name)

    def ray(self, name):
        return self.out('ShaderNodeLightPath', name, Val)

    # Patterns

    def noise(self, place, scale, detail=2.0, rough=0.5):
        node = self.node('ShaderNodeTexNoise', noise_dimensions='3D')
        for name, value in (('Vector', place), ('Scale', scale), ('Detail', detail), ('Roughness', rough)):
            self.put(value, sock(node.inputs, name))
        return Val(self, node.outputs[0])

    def cells(self, place):
        """Three random numbers from 0 to 1 for each cube with the side 1"""
        node = self.node('ShaderNodeTexWhiteNoise', noise_dimensions='3D')
        self.put(self.vmath('FLOOR', place), sock(node.inputs, 'Vector'))
        return Vec(self, sock(node.outputs, 'Color'))

    def image(self, img, uv):
        node = self.node('ShaderNodeTexImage', image=img, interpolation='Linear', extension='EXTEND')
        self.put(uv, node.inputs[0])
        return Vec(self, sock(node.outputs, 'Color'))

    # Normals

    def bump(self, height, distance, normal=None, strength=1.0):
        node = self.node('ShaderNodeBump')
        for name, value in (('Strength', strength), ('Distance', distance), ('Height', height), ('Normal', normal)):
            self.put(value, sock(node.inputs, name))
        return Vec(self, node.outputs[0])

    def bevel(self, radius, samples=4):
        """The normal of a surface whose edges are round"""
        node = self.node('ShaderNodeBevel', samples=samples)
        self.put(radius, node.inputs[0])
        return Vec(self, node.outputs[0])

    # Shaders

    def shader(self, kind, inputs, **properties):
        node = self.node(kind, **properties)
        for name, value in inputs.items():
            self.put(value, sock(node.inputs, name))
        return node.outputs[0]

    def principled(self, **inputs):
        """The common shader of Blender. base_color is its input Base Color, coat_ior its input Coat IOR, and so on."""
        return self.shader('ShaderNodeBsdfPrincipled', {
            name.replace('_', ' ').title().replace('Ior', 'IOR'): value for name, value in inputs.items()})

    def emission(self, color, strength=1.0):
        return self.shader('ShaderNodeEmission', {'Color': color, 'Strength': strength})

    def clear(self):
        return self.shader('ShaderNodeBsdfTransparent', {})

    def black(self):
        return self.shader('ShaderNodeBsdfDiffuse', {'Color': (0, 0, 0)})

    def mix_shader(self, a, b, k):
        return self.shader('ShaderNodeMixShader', {0: k, 1: a, 2: b})

    def add_shader(self, a, b):
        return self.shader('ShaderNodeAddShader', {0: a, 1: b})

    def surface(self, shader, volume=None):
        """The end of the material"""
        node = self.node('ShaderNodeOutputMaterial')
        self.put(shader, sock(node.inputs, 'Surface'))
        self.put(volume, sock(node.inputs, 'Volume'))


def material(name):
    """A new material without nodes, and the graph that builds it"""
    new = bpy.data.materials.new(name)
    return new, Graph(new.node_tree)


# ---- Paints ----

def image(path):
    """Loads a picture whose numbers are amounts and not colors."""
    loaded = bpy.data.images.load(os.path.abspath(path), check_existing=True)
    loaded.colorspace_settings.name = 'Non-Color'
    return loaded


class Decals:
    """The two sheets of site/src/home-page/engine/decals.js. In `atlas`, red is the first ink, green the second one
    and blue the depth of a groove, `groove` at most; `air` is the brightness that an airbrush leaves."""

    def __init__(self, atlas, air=None, uv='UVMap', groove=0.0050):
        self.atlas, self.air, self.uv, self.groove = atlas, air, uv, groove


def ior(reflected):
    """The index of refraction of a surface that reflects this share of the light that meets it straight"""
    root = math.sqrt(reflected)
    return (1 + root) / (1 - root)


def paint(name, scheme='midnight', decals=None, edge='edge', scale=1.0, bevel=None, dim=None, spin=None, aside=False,
          sparkle=1.0, double=0.0, body=0.0, white=0.80, tag='', **over):
    """Makes the material of a paint.

    name, scheme  one of NAMES, and the scheme
    decals        Decals, for the faces that have a place on them
    edge          the attribute with the distance of a vertex from the edges, 0 to 1 (None: there is none)
    scale         how long the unit of the engine is in this scene
    bevel         the radius of the round edges (None: as sharp as the mesh)
    dim           a function that takes the Graph and gives the brightness, 0 to 1, as a board in the light does
    spin          (center, axis) of a part that was turned: its fine lines along the ring spread the light outwards
    aside         the ruby does not show this paint
    sparkle       how much the grains of metal sparkle (0: a plain silver)
    double        the second reflection, slightly beside the first one, from the thickness of the clear coat
    body          the light that the color scatters in all directions (1: as a matte paint does). Weak light from the
                  side shows the color of a paint only with it.
    white         the brightness of the ink of the decals
    tag           the place on the engine, for the name of the material
    over          numbers in place of those of paint.json: c (the color), rough, coat, wide, flake, deep and clear (the
                  roughness of the clear coat); shade multiplies the color, and spun is the strength of the turned lines
    """
    numbers = {**table()[scheme][name], 'clear': 0.025, 'shade': 1.0, 'spun': 0.80, **over}
    color = [x * numbers['shade'] for x in numbers['c']]
    is_metal, is_rubber, is_glossy = name in METAL, name == 'rubber', numbers['coat'] > 0.6
    new, g = material(f'{name}.{tag}' if tag else name)

    # The clear coat is never quite flat, so the edge of a reflection waves a little.
    face = g.bevel(bevel * scale) if bevel else g.normal
    place = g.scale(g.local, 1.0 / scale)
    wave = g.vmath('SINE', g.vmath('MULTIPLY', place, (13, 11, 17)))
    wave = g.vmath('SINE', g.vmath('MULTIPLY_ADD', place, (31, 37, 27), g.scale(wave, 2.0)))
    coat_normal = g.norm(face + g.scale(wave, 0.0045 * numbers['coat']))
    normal = coat_normal

    # The brightness of the paint is the product of these factors. An airbrush leaves less of it near an edge.
    factors = []
    if edge:
        dark, end = (0.55, 0.6) if decals else (0.42, 1.0)
        factors.append(g.lerp(dark, 1.0, g.smooth(0.0, end, g.attribute(edge))))
    ink = inked = None
    is_film = False
    if decals:
        uv = g.out('ShaderNodeUVMap', 'UV', uv_map=decals.uv)
        first, second, groove = g.image(decals.atlas, uv).split()
        if decals.air:
            factors.append(g.image(decals.air, uv).x)
        inked = g.clamp(first + second)
        first_ink, second_ink = table()[scheme]['ink']
        if name == 'armor':   # White words would not stand out on a bright plate, so they are black there.
            bright = sum(x * y for x, y in zip(color, LUMINANCE))
            k = min(1.0, max(0.0, (bright - 0.18) / 0.10))
            first_ink = [x + (y - x) * k * k * (3 - 2 * k) for x, y in zip(first_ink, (0.010, 0.012, 0.017))]
            is_film = k > 0
        # On gold, words are engraved and filled with a dark ink.
        ink = g.blend(first_ink, second_ink, second / g.max(first + second, 1e-3))
        ink = g.scale(ink, 0.03 if name in ('gold', 'accent') else white)
        cut = g.max(groove, inked) if name == 'gold' else groove
        normal = coat_normal = g.bump(1.0 - cut, decals.groove * scale, coat_normal)
        factors.append(1.0 - g.clamp(groove * 1.25) * 0.94)

    # The grains of metal: each cube of space has its own small tilt and brightness. One of four is tilted much more
    # and glints beside the reflection of a lamp.
    grain_normal = None
    if numbers['flake'] > 0:
        random = g.cells(g.scale(place, 330.0))
        tilt = random - 0.5
        strong = 0.16 + 0.34 * g.math('GREATER_THAN', random.z, 0.72)
        grain_normal = g.norm(normal + g.scale(tilt, strong * (numbers['flake'] * sparkle)))
        normal = g.norm(normal + g.scale(tilt, 0.050 * numbers['flake']))
        factors.append(1.0 + (random.x - 0.5) * (0.30 * numbers['flake']))
    air = functools.reduce(lambda a, b: a * b, factors) if factors else None

    # The layer below the clear coat
    rough = numbers['rough']
    if is_metal:   # traces of the polish. Lines finer than a pixel would only look like noise.
        rough = g.clamp(rough * (0.70 + 0.60 * g.noise(place, 9.0, 3.0, 0.62)))
    facing = g.clamp(g.dot(face, g.incoming))
    coat_ior = ior(max(0.0008, 0.050 * numbers['coat']))
    base = {
        'metallic': 1.0, 'normal': normal, 'coat_normal': coat_normal, 'coat_weight': 1.0, 'coat_ior': coat_ior,
        'coat_roughness': numbers['clear'] + (0 if is_glossy else 0.06),
    }
    if is_metal:
        base['base_color'] = g.scale(color, air) if air else color
    elif is_rubber:
        base.update(metallic=0.0, base_color=color, coat_weight=0.5)
    else:
        silver = 0.92
        base['base_color'] = g.pack(*(air * silver,) * 3) if air else (silver,) * 3
        # The color is that of the light that has crossed the layer, with the index 1.6, and come back. Aslant the way
        # is longer: tint^way. Cycles does the same for its coat, so that way is taken out again.
        way = 1.0 / g.sqrt(1.0 - (1.0 - facing * facing) / 2.56)
        own_way = 1.0 / g.sqrt(1.0 - (1.0 - facing * facing) / coat_ior ** 2)
        deeper = (1.0 + (way - 1.0) * numbers['deep']) / own_way
        base['coat_tint'] = g.pack(*(g.math('POWER', max(1e-4, x / silver), deeper) for x in color))
    if spin:
        center, axis = spin
        out = g.position - tuple(center)
        base['tangent'] = g.norm(out - g.scale(tuple(axis), g.dot(out, tuple(axis))))
        base['anisotropic'] = numbers['spun']
    if is_film:
        # The black words of a bright plate are a matte film over the paint. Mixed into the paint, they would have a
        # bright outline and get thinner.
        film = g.principled(
            base_color=ink, metallic=0.0, roughness=0.6, specular_ior_level=0.0, normal=coat_normal,
            coat_normal=coat_normal, coat_weight=0.35, coat_ior=coat_ior, coat_roughness=0.06)
    elif ink and not is_rubber:
        base['metallic'] = 1.0 - inked
        if name == 'gold':   # no lamp shows in the matte ink of the engraved words
            base['coat_weight'] = 1.0 - 0.97 * inked
            base['specular_ior_level'] = 0.5 - 0.48 * inked
        base['base_color'] = g.blend(base['base_color'], ink, inked)
        if 'coat_tint' in base:
            base['coat_tint'] = g.blend(base['coat_tint'], (1, 1, 1), inked)

    # The shaders
    if is_rubber:
        shader = g.principled(**base, roughness=rough)
    else:
        # The grains also spread the light very wide. Without that, a face that looks at the reader would be black.
        wide = {'roughness': 0.62}
        if grain_normal and sparkle and not is_metal:
            wide = {'roughness': 0.34, 'normal': grain_normal}
        shader = g.mix_shader(
            g.principled(**base, roughness=rough), g.principled(**{**base, **wide}), min(0.5, 0.26 * numbers['wide']))
        if double and is_glossy:
            beside = g.norm(coat_normal + (0.0, 0.0, 0.0065))
            second = g.principled(base_color=(1, 1, 1), metallic=1.0, roughness=0.10, normal=beside)
            fresnel = 0.05 + 0.95 * (1.0 - facing) ** 5.0
            shader = g.add_shader(shader, g.mix_shader(g.black(), second, fresnel * double))
    if body and 'coat_tint' in base:
        strength = body * numbers['wide']
        if air:
            strength = air * strength
        if ink and not is_film:
            strength = (1.0 - inked) * strength
        matte = {'Color': g.scale(base['coat_tint'], strength), 'Normal': normal}
        shader = g.add_shader(shader, g.shader('ShaderNodeBsdfDiffuse', matte))
    if is_film:
        shader = g.mix_shader(shader, film, inked)
    if dim:
        shader = g.mix_shader(g.black(), shader, dim(g))
    if aside:   # A ray that the ruby has bent goes through.
        shader = g.mix_shader(shader, g.clear(), g.ray('Is Singular Ray'))
    g.surface(shader)
    return new
