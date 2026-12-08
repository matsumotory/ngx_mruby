import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

// The AI gateway section of the home pages (AgentGatewayHome.astro) shows
// the reference agent proxy of examples/agent-proxy: the two requests of
// its README (req-1 on the Messages API, req-2 on the Responses API), the
// parts of proxy.rb that handle them in the access phase, the event filter
// and the log phase, and the lines that its access log writes for them.
// Everything comes from the files of the example at build time, and the
// build stops when a file no longer has what the page shows. The README is
// what examples/check_example.py runs and compares in examples.yml, so the
// values on the page are those of a run. check-home.mjs and
// check-code-layout.mjs compare the page with what this function returns.
export const GATEWAY_DIR = 'examples/agent-proxy';
export const GATEWAY_FILES = ['proxy.rb', 'tables.rb', 'nginx.conf', 'README.md'];
// The integration test that runs the same files with two workers and a
// provider on https.
export const GATEWAY_TEST = 'test/t/cases/agent_reference.rb';

const fail = (what) => {
  throw new Error(`AI gateway section: ${what}; review examples/agent-proxy and AgentGatewayHome.astro`);
};

// The lines of text from the first line that equals `from` (after the line
// `after`) to the first following line that equals `to`, both included.
function lines(text, after, from, to) {
  const all = text.split('\n');
  const anchor = all.findIndex((l) => l === after);
  if (anchor < 0) fail(`no line ${JSON.stringify(after)}`);
  const start = all.findIndex((l, i) => i > anchor && l === from);
  const end = all.findIndex((l, i) => i >= start && l === to);
  if (start < 0 || end < 0) fail(`no lines from ${JSON.stringify(from)} to ${JSON.stringify(to)} after ${JSON.stringify(after)}`);
  return all.slice(start, end + 1);
}
// The lines with the indentation that they share removed.
function dedent(block) {
  const indent = Math.min(...block.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length));
  return block.map((l) => l.slice(indent)).join('\n');
}

export function agentGatewayExample(repo) {
  const read = (file) => fs.readFileSync(path.join(repo, GATEWAY_DIR, file), 'utf8');
  const proxy = read('proxy.rb');
  const tables = read('tables.rb');
  const conf = read('nginx.conf');
  const readme = read('README.md');
  const message = JSON.parse(read('message.json'));

  // The access handler: the model of the body, the table of the models and
  // the key's models, then the budgets of the key and the route. The check
  // of the prices between them is left out; the page calls it a part.
  const admit = dedent([
    ...lines(proxy, '  def admit(r)', '    model = begin', '    end'),
    '',
    ...lines(proxy, '  def admit(r)', '    spec = MODELS[model]', '    end'),
    '',
    ...lines(proxy, '  def admit(r)', "    dict = Nginx::SharedDict['agent_usage']", "    route(r, spec['provider'])"),
  ]);
  // The event filter: the kinds of event and the usage it reads, up to the
  // tokens of the Responses API.
  const readUsage = dedent(lines(proxy, '  def read_usage(r)', '    e = Nginx::Filter::Event.new', "      store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']"));
  // The log handler: the variables of the log line and the counters.
  const charge = dedent(lines(proxy, '  def charge(r)', '    v = Nginx::Var.new', '    dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)'));
  if (!admit.includes("r.body_json('model')") || !readUsage.includes("when 'message_start'") || !charge.includes('dict.incr("tokens:')) fail('an excerpt of proxy.rb changed');

  // The events that the filter hands to Ruby, from nginx.conf.
  const events = conf.match(/^\s*events=(\S+)$/m)?.[1]?.split(',');
  if (!events) fail('no events= in nginx.conf');

  const blocks = [...readme.matchAll(/```console\n([\s\S]*?)\n```/g)].map((m) => m[1]);
  // The output lines of the first command of the README that matches.
  const outputOf = (pattern) => {
    for (const block of blocks) {
      const all = block.split('\n');
      const i = all.findIndex((l) => l.startsWith('$ ') && pattern.test(l));
      if (i >= 0) {
        const out = [];
        for (let j = i + 1; j < all.length && !all[j].startsWith('$ '); j++) out.push(all[j]);
        return out;
      }
    }
    return fail(`no command ${pattern} in README.md`);
  };

  // The two requests of the README and what the mock providers received.
  const requests = [
    { id: 'req-1', api: 'Messages API', model: message.model, echo: outputOf(/\/v1\/messages -H 'x-mock-events: 2' --data-binary @message\.json -o \/dev\/null -D -/) },
    { id: 'req-2', api: 'Responses API', model: 'mock-gpt', echo: outputOf(/-H 'x-request-id: req-2'/) },
  ].map((req) => {
    const spec = tables.match(new RegExp(`^\\s*'${req.model}' => \\{ 'api' => '([^']+)', 'provider' => '([a-z])'`, 'm'));
    if (!spec) fail(`no model ${req.model} in MODELS of tables.rb`);
    const [, apiPath, provider] = spec;
    const entry = tables.match(new RegExp(`^\\s*'${provider}' => \\{ 'upstream' => 'http://(\\w+)'[^}]*?'(x-api-key|authorization)' => '([^']+)' \\}`, 'm'));
    if (!entry) fail(`no provider ${provider} in PROVIDERS of tables.rb`);
    const [, upstream, header, credential] = entry;
    const port = conf.match(new RegExp(`upstream ${upstream} \\{\\s*server 127\\.0\\.0\\.1:(\\d+);`))?.[1];
    const echoed = [`x-mock-port: ${port}`, `x-mock-${header}: ${credential}`];
    if (!port || JSON.stringify(req.echo) !== JSON.stringify(echoed)) fail(`the README shows ${req.echo.join(' / ')} for ${req.model}, tables.rb and nginx.conf give ${echoed.join(' / ')}`);
    const log = outputOf(new RegExp(`grep '"${req.id}"'$`))[0];
    if (!log) fail(`no log line of ${req.id} in README.md`);
    const fields = JSON.parse(log);
    if (fields.model !== req.model || fields.provider !== provider || fields.status !== 200) fail(`the log line of ${req.id} is ${log}`);
    if (!readme.includes(`localhost:8080${apiPath}`)) fail(`no request to ${apiPath} in README.md`);
    // The value of the credential header, the part after a scheme such as
    // Bearer, carries the result mark (DESIGN.md, value marks).
    const scheme = credential.match(/^(\S+ )/)?.[1] ?? '';
    return {
      ...req, path: apiPath, provider, upstream, port,
      header: header === 'authorization' ? 'Authorization' : 'x-api-key',
      scheme, credential: credential.slice(scheme.length), log, client: fields.client,
    };
  });
  if (requests[0].client !== requests[1].client) fail('the two log lines are of different clients');
  requests[0].events = events.filter((e) => e.startsWith('message_'));
  requests[1].events = events.filter((e) => e.startsWith('response.'));
  if (!requests[0].events.length || !requests[1].events.length) fail(`events= of nginx.conf is ${events.join(',')}`);

  // The commands of "Start the proxy", without the prompt.
  const start = readme.match(/## Start the proxy\n\n```console\n([\s\S]*?)\n```/)?.[1];
  if (!start) fail('no block under "Start the proxy" in README.md');
  const startCommands = start.split('\n').filter((l) => l.startsWith('$ ')).map((l) => l.slice(2)).join('\n');

  // A key over its budget gets 429 with retry-after BUDGET_PERIOD, on both
  // APIs (the README shows both).
  const budgetPeriod = tables.match(/BUDGET_PERIOD = (\d+)/)?.[1];
  if (!budgetPeriod || !readme.includes(`429 ${budgetPeriod}`) || !readme.includes('"type":"rate_limit_error","param":null')) fail('the README does not show the 429 of a key over its budget on both APIs');

  const [commit, date] = execFileSync('git', ['-C', repo, 'log', '-1', '--format=%h %cs', '--', ...GATEWAY_FILES.map((f) => `${GATEWAY_DIR}/${f}`)], { encoding: 'utf8' }).trim().split(' ');
  if (!commit) fail('no commit changed the files of the example yet');

  return {
    requests, events, budgetPeriod, client: requests[0].client,
    code: { admit, readUsage, charge, logLines: requests.map((r) => r.log).join('\n'), start: startCommands },
    commit, date,
  };
}
