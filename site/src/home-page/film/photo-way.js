// Where the photograph of the first act has to go to lie exactly over the
// first picture of the film. Both show the engine from the same place, but in
// some windows the photograph is another cut or has another size (home.css).
//
// --on-line and --point are the place of the ruby in the photograph, and LONG
// is the same length of the engine in shares of the height of a picture.
const LONG = { pc: 0.2754, phone: 0.1637 };

export function createPhotoWay(element, formOf) {
  let own;
  const way = {
    element,
    measure() {
      element.style.transform = '';
      const box = element.getBoundingClientRect(), style = getComputedStyle(element), number = (name) => Number(style.getPropertyValue(name));
      const [x, y] = [number('--on-line'), number('--point')], height = number('--height');
      element.style.transformOrigin = `${x * 100}% ${y * 100}%`;
      own = {
        x: box.left + x * box.width, y: box.top + y * box.height,
        // The wide photograph and its middle part are 900 high, and the tall one 940.
        long: box.height * (height === 940 ? LONG.phone : LONG.pc),
      };
    },
    /** `high` is the height of the pictures, and `ruby` the place of the ruby in the first one, in px of the stage. */
    wayTo(high, ruby) {
      if (!own) way.measure();
      return { x: ruby[0] - own.x, y: ruby[1] - own.y, scale: (high * LONG[formOf()]) / own.long };
    },
  };
  return way;
}
