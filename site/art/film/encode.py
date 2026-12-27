"""encode.py OUT.mp4 CODEC CRF RUN WIDTH HEIGHT LIST.txt : puts pictures together as an MP4 file.

LIST.txt has a path in each line, all in one folder. CODEC is AV1 or H265, CRF the loss that is allowed, and every
RUN-th picture is a whole one, so that a browser can start there. No picture needs a later one."""

import os
import sys

import bpy

out, codec, loss, run, width, height, names = sys.argv[sys.argv.index('--') + 1 :]
files = [line for line in open(names, encoding='utf-8').read().split('\n') if line]
folder = os.path.dirname(files[0])

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
render = scene.render
scene.view_settings.view_transform = 'Standard'
scene.sequencer_colorspace_settings.name = 'sRGB'
strip = scene.sequence_editor_create().strips.new_image('film', files[0], 1, 1)
strip.directory = folder + '/'
for file in files[1:]:
    assert os.path.dirname(file) == folder
    strip.elements.append(os.path.basename(file))
strip.frame_final_duration = scene.frame_end = len(files)
scene.frame_start = 1
render.resolution_x, render.resolution_y, render.resolution_percentage, render.fps = int(width), int(height), 100, 30
render.image_settings.media_type = 'VIDEO'
film = render.ffmpeg
film.format, film.codec, film.audio_codec, film.ffmpeg_preset = 'MPEG4', codec, 'NONE', 'GOOD'
film.constant_rate_factor, film.custom_constant_rate_factor = 'CUSTOM', int(loss)
film.gopsize, film.use_max_b_frames, film.max_b_frames = int(run), codec != 'AV1', 0
render.filepath, render.use_file_extension, render.use_sequencer = out, False, True
bpy.ops.render.render(animation=True)
