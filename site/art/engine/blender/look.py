"""How the engine is photographed: the lamps, the floor, the ruby, the lens and the paints.

Lengths and places are those of the engine: x to the right, y up, z towards the reader. The large lamps are also in
site/src/home-page/engine/studio.js, which draws the same engine on the page: a change here needs one there, or the
photograph and the drawn engine no longer look alike.
"""

WARM, COOL, RIM = (1.0, 0.985, 0.96), (0.88, 0.94, 1.0), (0.92, 0.96, 1.0)

# Each lamp is a rectangle that shines to one side and is brightest in its middle.
#   normal, along, half   where it looks, the direction of its first edge, and half the length of both edges
#   strength, color       its brightness
#   grade                 two factors, for the edges of the second direction (above, then below)
#   soft                  how far its edges fade, 0 to 1
#   only                  the parts that it lights (render.py). It does not show in the floor or on other parts, like a
#                         lamp behind a board.
#   through               it stands below the floor, which does not block it
LAMPS = [
    # The three large lamps, which also show in the ruby: above, in front (bright below, so that the names on the plates
    # stand on a plain dark paint), and low in front
    dict(name='top', center=(0.3, 4.3, 0.6), normal=(0, -1, 0), along=(1, 0, 0), half=(2.9, 1.55), strength=7.5,
         color=WARM),
    dict(name='front', center=(0.75, 4.4, 5.6), normal=(-0.0437, -0.481, -0.8756), along=(0.9924, -0.1218, 0.0174),
         half=(3.7, 0.98), strength=5.2, color=WARM, grade=(0.25, 1.5)),
    dict(name='fill', center=(0.6, -1.75, 5.8), normal=(0, 0.2873, -0.9578), along=(1, 0, 0), half=(3.4, 0.62),
         strength=0.85, color=WARM),
    # The outline: from both sides, and from behind for the edges that look up
    dict(name='left', center=(-5, 1, 2.2), normal=(0.9382, -0.0751, -0.3378), along=(0, 1, 0), half=(2.6, 0.3),
         strength=12.15, color=COOL),
    dict(name='right', center=(4.9, 1.2, -0.4), normal=(-0.9919, -0.0794, 0.0992), along=(0, 1, 0), half=(2.5, 0.42),
         strength=7, color=(1, 1, 1)),
    dict(name='back', center=(-0.4, 4.3, -5.2), normal=(0, -0.3714, 0.9285), along=(1, 0, 0), half=(4.2, 0.6),
         strength=5.98, color=(1, 1, 1), soft=0.35),
    # A thin line of light along chamfers, pipes and petals
    dict(name='edge', center=(0.4, 4.15, 3.1), normal=(-0.0823, -0.8131, -0.5763), along=(1, 0, 0), half=(6.0, 0.075),
         strength=32, color=WARM, only='engine', soft=0.25),
    # The edges of the two heads on the right, from behind. The same lamp is weaker on the wheel, the pipes and the
    # frame, or they would get a white outline.
    dict(name='kick', center=(3.9, 0.7, -3.3), normal=(-0.6864, -0.1602, 0.7093), along=(0, 1, 0), half=(2.9, 0.42),
         strength=15, color=RIM, only='rest', soft=0.3),
    dict(name='gear', center=(3.9, 0.7, -3.3), normal=(-0.6864, -0.1602, 0.7093), along=(0, 1, 0), half=(2.9, 0.42),
         strength=6, color=RIM, only='gear', soft=0.3),
    # The color and the words of the head at the lower left, from below
    dict(name='low', center=(-4.2, -2.4, 4.6), normal=(0.66, 0.33, -0.675), along=(0.716, 0, 0.698), half=(1.4, 0.9),
         strength=24, color=WARM, only='lower', through=True),
    # A card in front of the gold ring, for its words
    dict(name='card', center=(1.95, 0.05, 5.6), normal=(-0.3523, -0.009, -0.9358), along=(1, 0, 0), half=(1.25, 0.95),
         strength=1.9, color=(1.0, 0.97, 0.92), only='ring', grade=(0.25, 1.45), soft=0.35),
]

# A black glossy sheet: its roughness from place to place, its index of refraction, and how white its dust is
FLOOR = dict(rough=(0.06, 0.085), ior=1.49, dust=0.5)

RUBY = dict(
    absorb=(0.2, 2.1, 1.5),   # red, green and blue that a way of one radius takes away
    tint=(1.0, 0.24, 0.35),   # the color at each way through its surface
    abbe=34,                  # how little the colors part from each other
    window=(0.12, 1.06),      # the reflection of the lamp above on its table, at the lower and at the upper edge
    surroundings=1.1,         # the room that shows in it
    glint=0.25,               # the lamps in that room
    light=4.5,                # its red light on the engine
)

# The diameter of the disk that a point makes which is 1 behind the ruby, in pixels of a picture that is 1080 high. What
# is behind the engine is blurred more than a lens would do it, so that the engine stands out.
LENS = {'front': 1.8, 'rear': 7.0}

# The options of paint() in materials.py, and what DARKER multiplies the color with. For a single paint, the key is the
# scheme and the paint, or the paint alone; None is for the rest.
SPARKLE, DOUBLE, INK = 2.0, 0.35, 0.92
BODY = {'candy/armor': 0.08, 'candy/frame': 0.35, 'frame': 0.5, 'red': 0.12, None: 0.25}
DARKER = {'candy/armor': 0.88}
