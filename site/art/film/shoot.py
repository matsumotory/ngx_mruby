"""Pictures of the rig: Shooter(rig, width, height, samples).moment(timeline, time, path)"""

from kit import *

GROUPS = ('studio', 'ruby', 'cup', 'fire', 'light')


class Shooter:
    def __init__(self, rig, width, height, samples, noise=0.02):
        s = rig.scene
        self.rig, self.w, self.h = rig, width, height
        r, c = s.render, s.cycles
        r.resolution_x, r.resolution_y, r.resolution_percentage = width, height, 100
        r.film_transparent = False
        r.use_persistent_data = False  # It takes no longer, and a large picture then needs 14 GB of memory, not 19.
        r.compositor_denoise_final_quality = 'BALANCED'
        s.view_settings.view_transform = 'Raw'
        c.samples, c.use_adaptive_sampling, c.adaptive_threshold, c.use_denoising = samples, True, noise, False
        c.max_bounces, c.transmission_bounces, c.transparent_max_bounces, c.diffuse_bounces, c.glossy_bounces = (
            12,
            12,
            20,
            2,
            4,
        )
        c.caustics_reflective = c.caustics_refractive = False
        c.sample_clamp_indirect, c.blur_glossy, c.use_light_tree = 6.0, 0.6, True
        d = bpy.data.cameras.new('film')
        d.sensor_fit, d.sensor_height, d.clip_start, d.clip_end = 'VERTICAL', 24, 0.01, 200
        d.dof.use_dof = True
        d.dof.aperture_blades = 0
        self.cam = bpy.data.objects.new('film', d)
        s.collection.objects.link(self.cam)
        s.camera = self.cam
        layer = s.view_layers[0]
        for g in GROUPS:
            layer.lightgroups.add(name=g)
        layer.cycles.denoising_store_passes = True
        t = bpy.data.node_groups.new('film', 'CompositorNodeTree')
        s.compositing_node_group = t
        r.use_compositing = True
        rl, f = t.nodes.new('CompositorNodeRLayers'), t.nodes.new('CompositorNodeOutputFile')
        self.file = f
        f.format.media_type, f.format.file_format, f.format.color_depth, f.format.exr_codec = (
            'MULTI_LAYER_IMAGE',
            'OPEN_EXR_MULTILAYER',
            '16',
            'DWAA',
        )
        for g in GROUPS:
            n = t.nodes.new('CompositorNodeDenoise')
            for a, b in ((f'Combined_{g}', 'Image'), ('Denoising Albedo', 'Albedo'), ('Denoising Normal', 'Normal')):
                t.links.new(mt.sock(rl.outputs, a), mt.sock(n.inputs, b))
            f.file_output_items.new('RGBA', g)
            t.links.new(n.outputs[0], mt.sock(f.inputs, g))

    def aim(self, eye, target, fov=30, roll=0.0, shift=(0, 0), blur=1.6, focus=None, azimuth=0.0):
        """`blur`: the disk of a point that is 1 behind the focus, in pixels of a picture that is 1080 high"""
        eye, target = Vector(eye), Vector(target)
        back = (eye - target).normalized()
        right = Vector((0, 1, 0)).cross(back).normalized()
        up = back.cross(right)
        c, n = math.cos(roll), math.sin(roll)
        right, up = right * c + up * n, up * c - right * n
        d = self.cam.data
        lens = math.tan(math.radians(fov) / 2)
        d.lens = 12 / lens
        f = focus or (eye - target).length
        d.shift_x, d.shift_y = -shift[0] / 2 * self.w / self.h, -shift[1] / 2
        d.dof.focus_distance = f
        ap = blur / 1080 * 2 * lens * f * (f + 1)
        d.dof.aperture_fstop = max(0.01, d.lens / 1000 / max(ap, 1e-6))
        self.cam.matrix_world = UP @ Matrix(
            (
                (right.x, up.x, back.x, eye.x),
                (right.y, up.y, back.y, eye.y),
                (right.z, up.z, back.z, eye.z),
                (0, 0, 0, 1),
            )
        )

    def light(self, path):
        """Renders what stands there, and gives its light in groups"""
        folder, name = os.path.dirname(path), os.path.basename(path)
        self.file.directory, self.file.file_name = folder, name
        bpy.ops.render.render()
        exr = next(
            f'{folder}/{n}'
            for n in sorted(os.listdir(folder), reverse=True)
            if n.startswith(name) and n.endswith('.exr')
        )
        light = read(exr, self.w, self.h)
        os.remove(exr)
        return light

    def save(self, path, light, grade=None):
        picture = develop(light, grade or {})
        write_png(f'{path}.png', picture, np.ones((self.h, self.w, 1), np.float32), 'uint8')
        return picture

    def moment(self, film, t, path):
        """A moment of the film"""
        form, k = self.rig.form, film.joined(t)
        sides = [(t, None)] if k is None else [(min(t, 16.99), 0), (max(t, 17.01), 1)]
        lights = []
        for at, side in sides:
            self.rig.pose(film.state(at, form))
            self.aim(**film.camera(t, form, side))
            lights.append(self.light(path))
        light = lights[0] if k is None else {g: lights[0][g] * (1 - k) + lights[1][g] * k for g in GROUPS}
        return self.save(path, light, film.grade(t, form))


def read(path, w, h):
    import OpenImageIO as oiio

    f = oiio.ImageInput.open(path)
    out = {}
    index = 0
    while f.seek_subimage(index, 0):
        spec = f.spec()
        a = f.read_image(index, 0, 0, spec.nchannels, 'float')
        names = spec.channelnames
        a = np.asarray(a).reshape(spec.height, spec.width, spec.nchannels)
        for g in GROUPS:
            ch = [i for i, n in enumerate(names) if n.startswith(g + '.') or n.split('.')[0] == g or f'.{g}.' in n]
            if ch:
                out[g] = (
                    a[..., ch[:3]]
                    if [names[c][-1] for c in ch[:3]] == ['R', 'G', 'B']
                    else a[..., [next(c for c in ch if names[c].endswith(x)) for x in 'RGB']]
                )
        index += 1
    f.close()
    return out


def develop(light, grade):
    """Light to picture: the strength of each group, a glow around what is bright, the curve of the photograph"""
    k = {**dict(studio=1.0, ruby=1.0, cup=1.0, fire=1.0, light=1.0, bloom=1.0, flash=0.0, glow=0.0), **grade}
    x = sum(np.maximum(np.nan_to_num(light[g]), 0) * k[g] for g in GROUPS)
    h, w = x.shape[:2]
    s = h / 900
    bright = np.minimum(np.maximum(x - 0.9, 0), 14.0)
    if k['glow']:
        red = np.minimum(np.maximum(light['ruby'] + light['cup'] + light['fire'] - 0.25, 0), 9.0)
        x = x + k['glow'] * (
            blurred(red, 30 * s) * 0.55 + blurred(red, 110 * s) * 0.85
        )  # the air is full of the light of the ruby
    if bright.max() > 0:
        x = x + k['bloom'] * (
            blurred(bright, 3 * s) * 0.22 + blurred(bright, 12 * s) * 0.16 + blurred(bright, 46 * s) * 0.10
        )
    yy, xx = np.mgrid[0:h, 0:w]
    v = 1 - 0.55 * (((xx + 0.5) / w - 0.5) ** 2 + ((yy + 0.5) / h - 0.5) ** 2)
    x = x * v[..., None]
    if k['flash']:
        far = np.hypot((xx + 0.5 - w / 2) / h, (yy + 0.5 - h / 2) / h)
        x = x + (k['flash'] * np.exp(-((far / 0.30) ** 2)))[..., None] * np.array(
            [1.0, 0.90, 0.80]
        )  # in the middle of the mouth
    return tone(x)
