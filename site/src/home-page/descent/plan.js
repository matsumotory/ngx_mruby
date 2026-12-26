// The way through the second act. How far the reader has scrolled gives the
// time p (0 to 1) of inside/cues.js, and p gives what the words do.
import { clamp, smooth } from './curves.js';

const middle = ([from, to]) => (from + to) / 2;

export function makePlan(cues, layout) {
  // The corners of the way: how many windows the reader has scrolled, and p there
  const corners = [[0, 0]];
  for (const [p, windows] of cues.plan[layout]) corners.push([corners.at(-1)[0] + windows, p]);
  const length = corners.at(-1)[0], SCROLLED = 0, TIME = 1;
  const follow = (value, from, to) => {
    const next = corners.findIndex((corner, i) => i && (value <= corner[from] || i === corners.length - 1));
    const a = corners[next - 1], b = corners[next], part = b[from] - a[from];
    return part ? a[to] + (b[to] - a[to]) * clamp((value - a[from]) / part) : b[to];
  };
  const scrolledAt = (p) => follow(p, TIME, SCROLLED);
  const changes = [middle(cues.pan1), middle(cues.pan2)]; // from one scene to the next
  const [first, second] = changes.map(scrolledAt);
  const decisions = cues.decide.map((scene) => scene.map(([p, passes]) => ({ at: scrolledAt(p), passes })));
  // The words of a scene are gone before those of the next one come: 0.06 windows are without any.
  const goes = (scrolled, change) => 1 - smooth(change - 0.085, change - 0.03, scrolled);
  const comes = (scrolled, change) => smooth(change + 0.03, change + 0.085, scrolled);
  return {
    length,                                              // in windows
    hold: cues.hold,                                     // p of the picture of each scene when the motion is stopped
    timeAt: (share) => follow(share * length, SCROLLED, TIME),
    shareAt: (p) => scrolledAt(p) / length,
    sceneAt: (p) => (p < changes[0] ? 0 : p < changes[1] ? 1 : 2),
    /** How much of the words of each scene is there, 0 to 1 */
    words(p) {
      const scrolled = scrolledAt(p);
      return [goes(scrolled, first), comes(scrolled, first) * goes(scrolled, second), comes(scrolled, second)];
    },
    /**
     * How far the line of Ruby that refuses has taken the place of the one
     * that passes, 0 to 1 in 0.03 windows, while the plate with the status
     * falls. In the middle, neither is there.
     */
    refused: (scene, p) => clamp((scrolledAt(p) - decisions[scene].find(({ passes }) => !passes).at) / 0.03),
    /**
     * How bright the line of Ruby of a scene is, 0 to 1: it comes up 0.04
     * windows before a decision, and stays longer when the request is refused.
     */
    decides(scene, p) {
      const scrolled = scrolledAt(p);
      return Math.max(0, ...decisions[scene].map(({ at, passes }) => {
        const since = scrolled - at, [stays, ends] = passes ? [0.08, 0.22] : [0.20, 0.40];
        return smooth(-0.04, 0, since) * (1 - smooth(stays, ends, since));
      }));
    },
  };
}
