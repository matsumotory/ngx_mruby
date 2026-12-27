"""The two pictures of the cover, a wide and a tall one: their measures, and the camera that takes them.

scene.py renders with this camera, and grade.py makes the picture of what it saw. A place in a picture is in px, the
CSS pixels of the page when a picture has the size of its view: x from the left, and y down from the top of the window
that the cover fills. home.css has three of these measures, too: --unit is a px, --lap is MARGIN and --line the valley.
In the scene, x goes to the right, y away from the reader and z up. Needs no files.
"""
import math
from dataclasses import dataclass

from mathutils import Vector

from field import Shape

LAYERS = ('base', 'strip', 'face', 'beam')   # of a picture, from below. Each is the light of some lamps (lights.py).
MARGIN = 72          # px of a picture above the window. They lie over the end of the act before.
FAR_EDGE = -26       # px: where the cover ends
AIM = 400            # px: the height that the camera looks at. There, in the valley, is the origin of the scene.
TILT = math.radians(16)   # from straight down, towards the reader
DISTANCE = 26        # from the eye to the origin
UP = Vector((0, math.cos(TILT), math.sin(TILT)))      # the directions of the picture in the scene
BACK = Vector((0, -math.sin(TILT), math.cos(TILT)))
EYE = BACK * DISTANCE


@dataclass
class Film:
    """What the camera sees: its sides as tangents from the axis of the lens, and its size in pixels"""
    left: float
    right: float
    bottom: float
    top: float
    columns: int
    rows: int


@dataclass
class View:
    width: int           # px, with the margin
    height: int
    valley: float        # px: the middle of the valley, where the red light comes in
    unit: int            # px for a unit of the scene
    sharp: float         # px: the height where the letters are sharp
    aperture: float      # the diameter of the lens, in units. A larger one blurs more.
    swing: float         # degrees, see swung()
    beam_end: float      # px: The red light ends here, behind the first plate.
    shape: Shape

    def ray(self, x, y):
        """The direction from the eye through a place in the picture"""
        return Vector(((x - self.valley) / self.unit / DISTANCE, 0, 0)) + UP * ((AIM - y) / self.unit / DISTANCE) - BACK

    def ground(self, x, y, z=0.0):
        """The point at the height z that is at this place in the picture"""
        ray = self.ray(x, y)
        return EYE + ray * ((z - EYE.z) / ray.z)

    @property
    def near(self):
        """The y of the valley at the lower end of the picture"""
        return self.ground(self.valley, self.height - MARGIN).y

    def swung(self):
        """The directions up and back of the camera itself. It leans further than the picture, and so does the plane
        that is sharp: the far and the near end of the cover are out of focus. The eye does not move, so grade.py can
        undo the lean without a change of the perspective."""
        lean = TILT + math.radians(self.swing)
        return Vector((0, math.cos(lean), math.sin(lean))), Vector((0, -math.sin(lean), math.cos(lean)))

    def film(self, width):
        """The film that holds the picture, with 2 px around it, when it is `width` pixels wide"""
        up, back = self.swung()
        corners = [self.ray(x, y) for x in (-2, self.width + 2) for y in (-MARGIN - 2, self.height - MARGIN + 2)]
        across = [corner.x / -corner.dot(back) for corner in corners]
        along = [corner.dot(up) / -corner.dot(back) for corner in corners]
        density = width / self.width * self.unit * DISTANCE   # pixels for a tangent of 1
        columns = math.ceil((max(across) - min(across)) * density)
        rows = math.ceil((max(along) - min(along)) * density)
        left, bottom = min(across), min(along)
        return Film(left, left + columns / density, bottom, bottom + rows / density, columns, rows)


WIDE = View(
    width=1440, height=972, valley=892.8, unit=100, sharp=560, aperture=0.60, swing=5, beam_end=306,
    shape=Shape(
        ridge_x=5.96, gentle=1.35, shoulder=1.92, foot=2.32, gentle_slope=12.5, steep_slope=60, longer=0.52, nose=1.7,
        valley_x=0.84, edge_radius=0.28, bulge=0.15, corner=1.0, outer_x=11.2, far_shift=0.34, floor=-6.0,
        rib_x=(1.32, 4.55), shorter=0.82, rib_width=0.19, rib_height=0.60, rib_pitch=0.76, first_rib=0.97,
        bolt_x=(1.52, 9.22), boss_radius=0.34, boss_height=0.15))
TALL = View(
    width=402, height=946, valley=249.24, unit=66, sharp=806, aperture=0.45, swing=4, beam_end=204,
    shape=Shape(
        ridge_x=3.55, gentle=1.10, shoulder=1.58, foot=1.94, gentle_slope=21, steep_slope=61, longer=0.3, nose=1.5,
        valley_x=0.56, edge_radius=0.20, bulge=0.11, corner=0.9, outer_x=6.3, far_shift=0, floor=-5.5,
        rib_x=(1.02, 2.45), shorter=0.64, rib_width=0.17, rib_height=0.52, rib_pitch=0.70, first_rib=0.40,
        bolt_x=(1.16,), boss_radius=0.28, boss_height=0.13, lid_z=0.10, lid_radius=0.17))
# `bare` has no name on the cover, for the windows that would cut it.
VIEWS = {'pc': WIDE, 'bare': WIDE, 'phone': TALL}
