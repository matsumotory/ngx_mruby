// Whether 3.x is in development, from the git tags: until v3.0.0 exists
import { repoTags } from '../../scripts/lib/release-notes.mjs';
import { repoDir } from '../../scripts/lib/site.mjs';

export const isDeveloping = !repoTags(repoDir).includes('v3.0.0');
