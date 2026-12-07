import fs from 'node:fs';
import path from 'node:path';

// Presentation data from the same files that loadSample validates. No
// request or response is maintained separately from the test. Counts in the
// presentation explain incr; they are not asserted by the response test.
export function sharedDictExample(sample, repo) {
  const get = (key) => sample.shown.find((item) => item.key === key).text;
  const request = get('request').trimEnd();
  const response = get('response').trimEnd();
  const script = get('script').trimEnd();
  const caseCode = fs.readFileSync(path.join(repo, sample.spec.case), 'utf8');
  const requestFile = path.posix.basename(sample.spec.request);
  const escaped = requestFile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const accepted = caseCode.match(new RegExp(
    `(\\d+)\\.times do \\|i\\|\\s*\\n\\s*t\\.assert\\([^\\n]+\\) do\\s*\\n` +
    `\\s*_, _, got_status, _, got_body = guide_send\\(\\d+, '${escaped}'\\)\\s*\\n` +
    `\\s*t\\.assert_equal '(HTTP/[^']+)', got_status\\s*\\n` +
    `\\s*t\\.assert_equal ("[^"\\n]*"), got_body`
  ));
  const key = request.match(/^X-API-Key: (.+)$/m)?.[1];
  const limit = Number(script.match(/"demo-free"\s*=>\s*(\d+)/)?.[1]);
  const status = response.match(/^HTTP\/\S+ (\d+) /)?.[1];
  const body = response.split(/\r?\n\r?\n/).slice(1).join('\n\n');
  const rejection = script.match(/count > limit \? (Nginx::[A-Z_]+) :/ )?.[1];
  const markedLines = script.split('\n').flatMap((line, i) =>
    /\.incr\b|count > limit/.test(line) ? [i + 1] : []);
  if (!Number.isFinite(limit) || !accepted || !key || !status || !body || !rejection || markedLines.length !== 2 || !script.includes(`"${key}"`)) {
    throw new Error('Shared dict: the test changed; review the request, Ruby and response presentation.');
  }
  const acceptedStatus = accepted[2].match(/^HTTP\/\S+ (\d+) /)?.[1];
  if (!acceptedStatus) throw new Error('Shared dict: no accepted HTTP status in the test.');
  const rows = Array.from({ length: Number(accepted[1]) }, () => ({
    status: acceptedStatus, body: JSON.parse(accepted[3]).trimEnd(),
  }));
  rows.push({ status, body });
  const excerpt = markedLines.map(line => script.split('\n')[line - 1].trimStart()).join('\n');
  const header = request.split('\n').find(line => line.endsWith(`: ${key}`)).split(':')[0];
  return { request, script, key, header, status, rejection, markedLines, excerpt, rows, limit };
}
