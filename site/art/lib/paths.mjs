// Where the pictures of the home page are made, and the program that renders them. The environment can set
//   WORK_DIR     what one step leaves for the next one, up to 3 GB (default: site/art/work)
//   STILLS_DIR   the finished pictures (default: site/src/home-page/stills)
//   FILM_DIR     those of the way around the engine (default: site/src/home-page/film)
//   BLENDER      the program (default: blender on PATH, then its usual place on macOS)
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const inSite = (name) => fileURLToPath(new URL(`../../${name}`, import.meta.url));
/** The model of the engine and the face of its words */
export const ENGINE = inSite('art/engine');

/** The path of a file in the folder, which is made if it is not there */
const folder = (directory) => (name) => {
  const file = path.resolve(directory, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  return file;
};
const WORK_DIR = path.resolve(process.env.WORK_DIR || inSite('art/work'));
export const work = folder(WORK_DIR);
export const still = folder(process.env.STILLS_DIR || inSite('src/home-page/stills'));
export const reel = folder(process.env.FILM_DIR || inSite('src/home-page/film'));

export const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
/** Nine digits are more than a 32-bit float holds, and the end of a longer number depends on the computer. */
const shorter = (_, value) =>
  (typeof value === 'number' && !Number.isInteger(value) ? Number(value.toPrecision(9)) : value);
export const writeJson = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, shorter, 2)}\n`);

/** Runs a Python script in Blender, without a window and without the settings of whoever runs it. */
export function blender(script, options) {
  const places = (process.env.PATH ?? '').split(path.delimiter).map((directory) => path.join(directory, 'blender'));
  places.push('/Applications/Blender.app/Contents/MacOS/Blender');
  const program = process.env.BLENDER || places.find((place) => fs.existsSync(place));
  if (!program) throw new Error('Blender is not there: set BLENDER to its program file');
  const flags = ['--background', '--factory-startup', '--offline-mode', '--quiet', '--python-exit-code', '1'];
  const { status, error } = spawnSync(program, [...flags, '--python', script, '--', ...options.map(String)], {
    env: { ...process.env, WORK_DIR }, stdio: 'inherit',
  });
  if (error || status !== 0) throw new Error(`Blender has failed (${error?.message ?? `exit status ${status}`})`);
}
