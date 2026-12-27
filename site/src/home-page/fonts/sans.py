"""Makes ngx Sans, the face of the home pages where the system has no Hiragino Sans: Noto Sans JP in two weights, with
the characters of the pages only.

    python3 sans.py FOLDER CHARACTERS.txt OUT_FOLDER

FOLDER has the slices of the package @fontsource-variable/noto-sans-jp, each a variable face with a part of the
characters. Every slice that is needed is taken at the weights WEIGHTS, and they are put together.
"""
import glob
import os
import sys
import tempfile

from fontTools.merge import Merger
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

WEIGHTS = {500: 'Medium', 700: 'Bold'}


def main():
    folder, text, out = sys.argv[1:]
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
    for weight, name in WEIGHTS.items():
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
            for record in font['name'].names:
                record.string = {1: 'ngx Sans', 3: f'ngxSans-{name};subset', 16: 'ngx Sans'}.get(record.nameID, record.toUnicode())
            font['OS/2'].usWeightClass, font.recalcTimestamp, font.flavor = weight, False, 'woff2'
            font.save(os.path.join(out, f'ngx-sans-{weight}.woff2'))


if __name__ == '__main__':
    main()
