#!/usr/bin/env python3
"""Check the color tokens of site/src/styles/tokens.css (site/DESIGN.md, "Color and typography").

The script reads the light block (:root), the dark block of the media query
(:root:not([data-theme="light"]) inside @media (prefers-color-scheme: dark)),
the forced dark block (:root[data-theme="dark"][data-theme-script]) and the
block of a page with data-home on its html element, which is the same in both
themes (:root[data-home][data-theme]), of tokens.css.

For each theme, and for the last block, it computes the WCAG 2.2 contrast
ratio of every pair that a role needs and compares the unrounded ratio with
the threshold of the pair:

- 4.5:1 when a role draws text on the color or text in the color (WCAG 2.2
  SC 1.4.3, which DESIGN.md applies to text of every size);
- 3:1 for the lines that carry meaning: the outlines of controls, the focus
  ring and the dashed box of a traced value (SC 1.4.11, 2.4.7, 2.4.11);
- 5:1 for the result color on the deciding line, which DESIGN.md sets above
  WCAG so that the ruby on the tinted row does not sink.

Ratios are printed truncated to two decimals, never rounded: the WCAG
Understanding document for SC 1.4.3 says "4.499:1 would not meet the 4.5:1
threshold".

It also checks that

- the light and dark blocks hold exactly the roles of ROLES and the code
  colors, so that a new color gets its pairs here before a page can use it,
  and the two dark blocks hold the same values;
- the block of data-home holds exactly the roles of ROLES and HOME_ROLES and
  no code color, because such a page has no highlighted code;
- there are at most four code colors besides text and text-muted, and each
  has an OKLCH hue at least MIN_HUE_APART degrees from accent-text, the
  color of the result mark;
- tokens.css has no other block of colors.

Usage:
  python3 site/scripts/contrast.py [--tokens FILE]

  --tokens FILE  read FILE instead of site/src/styles/tokens.css

It exits 1 on a failure. It needs Python 3 and no packages.
"""
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOKENS_CSS = os.path.join(HERE, '..', 'src', 'styles', 'tokens.css')

# The selector of each block of tokens.css (the same as scripts/lib/tokens.mjs)
BLOCKS = {
    'light': (':root', False),
    'dark': (':root[data-theme="dark"][data-theme-script]', False),
    'dark-media': (':root:not([data-theme="light"])', True),
    'home': (':root[data-home][data-theme]', False),
}

# role: (custom property, what it colors)
ROLES = {
    'bg': ('--color-bg-primary', 'page'),
    'surface': ('--color-bg-tertiary', 'header, code blocks, the Ruby of the short example'),
    'text': ('--color-text-primary', 'body text, links (underlined), traced values'),
    'text-muted': ('--color-text-muted', 'captions, code comments, the dashed box of a traced value'),
    'accent-text': ('--color-accent-text', 'results of a traced example, current navigation item'),
    'accent': ('--color-accent', 'focus ring, pressed control'),
    'border-strong': ('--color-border-strong', 'outlines of controls, lines of diagrams'),
    'border': ('--color-border', 'separators, decorative'),
    'link-underline': ('--color-link-underline', 'inline link affordance'),
    'code-mark': ('--color-code-mark', 'marked code (inline marks), text selection'),
    'decision': ('--color-decision', 'the line of Ruby that decides, the selected row of a mapping'),
    'button-bg': ('--color-button-bg', 'fill of the primary button'),
    'button-text': ('--color-button-text', 'text of the primary button'),
}
# Only on a page with data-home
HOME_ROLES = {
    'plate': ('--color-bg-plate', 'the plate with the asks'),
}
CODE_PREFIX = '--color-code-'
NOT_SYNTAX = ('--color-code-mark',)  # a surface, not a syntax color

# (foreground, background, threshold, why). Contrast is symmetric.
PAIRS = [
    ('text', 'bg', 4.5, 'body text'),
    ('text', 'surface', 4.5, 'text in the header and code blocks'),
    ('text', 'code-mark', 4.5, 'marked code, selected text'),
    ('text', 'decision', 4.5, 'code on the deciding line'),
    ('text-muted', 'bg', 4.5, 'captions; the dashed box needs 3:1'),
    ('text-muted', 'surface', 4.5, 'code comments, captions on surface'),
    ('text-muted', 'decision', 4.5, 'a comment on the deciding line'),
    ('accent-text', 'bg', 4.5, 'results, current navigation item'),
    ('accent-text', 'surface', 4.5, 'results in code blocks'),
    ('accent-text', 'code-mark', 4.5, 'results on marked code'),
    ('accent-text', 'decision', 5.0, 'results on the deciding line (DESIGN.md)'),
    ('accent', 'bg', 3.0, 'focus ring and pressed control on the page'),
    ('accent', 'surface', 3.0, 'focus ring on surface'),
    ('button-text', 'button-bg', 4.5, 'the label of the primary button'),
    # No pair for the fill against the page: the label identifies the
    # button, and SC 1.4.11 does not ask for the boundary of a component
    # whose text identifies it (dark: 2.65:1, shown as information).
    ('button-bg', 'bg', 0.0, 'the primary button against the page (information)'),
    ('border-strong', 'bg', 3.0, 'outlines of controls'),
    ('border-strong', 'surface', 3.0, 'outlines of controls on surface'),
    ('link-underline', 'bg', 3.0, 'inline link underline'),
    ('link-underline', 'surface', 3.0, 'inline link underline on surface'),
    ('border', 'bg', 0.0, 'decorative separator, no threshold'),
    ('border', 'surface', 0.0, 'decorative separator, no threshold'),
]

HOME_PAIRS = [
    ('text', 'plate', 4.5, 'the titles and the texts of the asks'),
    ('text-muted', 'plate', 4.5, 'the empty field, the rows that are closed'),
    ('accent', 'plate', 3.0, 'focus ring on a plate'),
    ('link-underline', 'plate', 3.0, 'inline link underline on a plate'),
]

MIN_HUE_APART = 40

DECL = re.compile(r'(--color-[a-z-]+)\s*:\s*([^;]+);')


def parse_blocks(text):
    """The rule blocks of the file: (selector, inside @media, body)."""
    out = []
    i = 0
    depth_media = []
    text = re.sub(r'/\*[\s\S]*?\*/', '', text)
    while i < len(text):
        j = text.find('{', i)
        if j < 0:
            break
        head = text[i:j].strip().split(';')[-1].split('}')[-1].strip()
        if head.startswith('@'):
            depth_media.append(head.startswith('@media'))
            i = j + 1
            continue
        k = text.find('}', j)
        out.append((' '.join(head.split()), any(depth_media), text[j + 1:k]))
        i = k + 1
        while depth_media and text[i:].lstrip().startswith('}'):
            i = text.index('}', i) + 1
            depth_media.pop()
    return out


def read_tokens(path, failures):
    with open(path, encoding='utf-8') as f:
        blocks = parse_blocks(f.read())
    found = {}
    for sel, media, body in blocks:
        decls = DECL.findall(body)
        if not decls:
            continue
        name = next((n for n, (s, m) in BLOCKS.items() if ' '.join(s.split()) == sel and m == media), None)
        if name is None:
            failures.append('a block of colors outside the palette: %s%s (%s)'
                            % (sel, ' in @media' if media else '', ', '.join(d[0] for d in decls)))
            continue
        for prop, value in decls:
            value = value.strip().lower()
            if not re.fullmatch(r'#[0-9a-f]{6}', value):
                failures.append('%s %s: %s is not a 6-digit hex color' % (name, prop, value))
                continue
            found.setdefault(name, {})[prop] = value
    for name in BLOCKS:
        if name not in found:
            sys.exit('contrast.py: %s has no block %s' % (path, BLOCKS[name][0]))
    return found


def hex_to_linear(h):
    h = h.lstrip('#')
    out = []
    for i in (0, 2, 4):
        c = int(h[i:i + 2], 16) / 255
        out.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    return out


def luminance(h):
    r, g, b = hex_to_linear(h)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(a, b):
    la, lb = luminance(a), luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def hue(h):
    """The OKLCH hue of a hex color, in degrees."""
    r, g, b = hex_to_linear(h)
    l_ = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m_ = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s_ = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = [math.copysign(abs(x) ** (1 / 3), x) for x in (l_, m_, s_)]
    a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_
    bb = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_
    return math.degrees(math.atan2(bb, a)) % 360


def trunc(x):
    """Truncate to two decimals for printing: 4.4968 -> 4.49, never 4.50."""
    return '%.2f' % (math.floor(x * 100 + 1e-9) / 100)


def check(why, fg_hex, bg_hex, threshold, what, failures):
    r = ratio(fg_hex, bg_hex)
    ok = r >= threshold
    print('  %-4s %-44s %s:1 (needs %s) %s'
          % ('ok' if ok else 'FAIL', what, trunc(r), threshold if threshold else 'none', why))
    if not ok:
        failures.append('%s: %.6f:1, needs %s:1' % (what, r, threshold))


def syntax(block):
    return sorted(p for p in block if p.startswith(CODE_PREFIX) and p not in NOT_SYNTAX)


def main():
    argv = sys.argv[1:]
    path = TOKENS_CSS
    if '--tokens' in argv:
        path = argv[argv.index('--tokens') + 1]
    failures = []
    blocks = read_tokens(path, failures)
    print('tokens: %s' % os.path.relpath(path))

    if blocks['dark'] != blocks['dark-media']:
        failures.append('the two dark blocks of tokens.css differ')
    if syntax(blocks['light']) != syntax(blocks['dark']):
        failures.append('the light and dark blocks have different code colors')
    for p in syntax(blocks['home']):
        failures.append('home %s: a code color, but a page with data-home has no highlighted code' % p)
    for theme in ('light', 'dark', 'home'):
        roles = dict(ROLES, **HOME_ROLES) if theme == 'home' else ROLES
        pairs = PAIRS + HOME_PAIRS if theme == 'home' else PAIRS
        role_props = {p for p, _ in roles.values()}
        block = blocks[theme]
        codes = syntax(block)
        for p in sorted(set(block) - role_props - set(codes)):
            failures.append('%s %s: not a role of contrast.py (add it to ROLES and PAIRS first)' % (theme, p))
        missing = sorted(role_props - set(block))
        for p in missing:
            failures.append('%s: no %s' % (theme, p))
        if len(codes) > 4:
            failures.append('%s: %d code colors, more than four' % (theme, len(codes)))
        if missing:
            continue
        hexmap = {name: block[prop] for name, (prop, _) in roles.items()}
        print('== %s' % theme)
        for fg, bg, threshold, why in pairs:
            check(why, hexmap[fg], hexmap[bg], threshold, '%s %s on %s' % (theme, fg, bg), failures)
        # The result mark (accent-text, weight 600) stands in code beside
        # the syntax colors: each syntax color keeps a hue at least
        # MIN_HUE_APART degrees (OKLCH) from it, so that the mark is not
        # told by its weight alone (site/DESIGN.md, "Color and typography").
        for prop in codes:
            d = abs(hue(block[prop]) - hue(hexmap['accent-text'])) % 360
            d = min(d, 360 - d)
            ok = d >= MIN_HUE_APART
            print('  %-4s %-44s %.0f degrees of hue from accent-text (needs %d)'
                  % ('ok' if ok else 'FAIL', '%s %s' % (theme, prop[len(CODE_PREFIX):]), d, MIN_HUE_APART))
            if not ok:
                failures.append('%s %s: %.1f degrees of hue from accent-text, needs %d' % (theme, prop, d, MIN_HUE_APART))
        for prop in codes:
            for bg in ('surface', 'code-mark', 'decision'):
                check('syntax color', block[prop], hexmap[bg], 4.5,
                      '%s %s on %s' % (theme, prop[len(CODE_PREFIX):], bg), failures)

    if failures:
        print('%d failure(s):' % len(failures))
        for f in failures:
            print('  ' + f)
        sys.exit(1)
    print('0 failures')


if __name__ == '__main__':
    main()
