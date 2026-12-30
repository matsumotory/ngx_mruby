"""Makes ngx Sans, the face of the home pages where the system has no Hiragino Sans: Noto Sans JP in two weights, with
the characters of the pages only, and once more with those of the first screen only.

    python3 sans.py SLICES FOLDER

SLICES has the slices of the package @fontsource-variable/noto-sans-jp, each a variable face with a part of the
characters. FOLDER has the texts of FACES and gets the files. Every slice that is needed is taken at the weight of the
face, and they are put together.
"""
import glob
import os
import sys
import tempfile

from fontTools.merge import Merger
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

FACES = {
    'ngx-sans-500': ('chars.txt', 500),
    'ngx-sans-700': ('chars.txt', 700),
    'ngx-sans-first-500': ('first-500.txt', 500),
    'ngx-sans-first-700': ('first-700.txt', 700),
}
WEIGHTS = {500: 'Medium', 700: 'Bold'}


def make(folder, text, weight, out):
    with open(text, encoding='utf-8') as file:
        wanted = {ord(letter) for letter in file.read() if letter != '\n'}
    slices, left = [], set(wanted)
    for path in sorted(glob.glob(os.path.join(folder, '*wght-normal.woff2'))):
        here = left & set(TTFont(path).getBestCmap())
        if here:
            slices.append((path, here))
            left -= here
    if left:
        raise SystemExit(f"sans.py: no slice has {''.join(map(chr, sorted(left)))}")
    with tempfile.TemporaryDirectory() as work:
        parts = []
        for number, (path, here) in enumerate(slices):
            font = instantiateVariableFont(TTFont(path), {'wght': weight})
            options = Options()
            options.layout_features, options.notdef_outline, options.name_IDs = ['kern'], True, [0, 1, 2, 3, 5, 13, 14]
            subsetter = Subsetter(options)
            subsetter.populate(unicodes=here)
            subsetter.subset(font)
            font.flavor = None
            parts.append(os.path.join(work, f'{number}.ttf'))
            font.save(parts[-1])
        font = Merger().merge(parts) if len(parts) > 1 else TTFont(parts[0])
        head, source = font['head'], TTFont(slices[0][0])['head']
        head.created, head.modified = source.created, source.modified  # and not the time of now: the same bytes come again
        for record in font['name'].names:
            record.string = {1: 'ngx Sans', 3: f'ngxSans-{WEIGHTS[weight]};subset', 16: 'ngx Sans'}.get(record.nameID, record.toUnicode())
        font['OS/2'].usWeightClass, font.recalcTimestamp, font.flavor = weight, False, 'woff2'
        font.save(out)


if __name__ == '__main__':
    slices, here = sys.argv[1:]
    for name, (text, weight) in FACES.items():
        make(slices, os.path.join(here, text), weight, os.path.join(here, f'{name}.woff2'))
