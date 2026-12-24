// The three nginx/Ruby pairs that the configuration examples guide quotes
// (docs/guides/proxy-examples.md), read from their sources. check-home.mjs,
// check-home-interaction.mjs and check-code-layout.mjs compare the page with
// them.
import fs from 'node:fs';
import path from 'node:path';
import { GITHUB_URL, siteDir } from './site.mjs';

const sourceRoot = path.resolve(siteDir, '..');
const proxyConfig = 'examples/agent-proxy/nginx.conf';
const proxyRuby = 'examples/agent-proxy/proxy.rb';
const proxyTest = 'test/t/cases/agent_reference.rb';
const eventConfig = 'test/conf/conf.d/85-guide-event-filter.conf';
const eventRuby = 'test/html/guide_event_filter.rb';
const guideTests = 'test/t/cases/guides.rb';

const sourceFile = (file) => GITHUB_URL + '/blob/next/' + file;

function excerpt(file, start, end = start) {
  const lines = fs.readFileSync(path.join(sourceRoot, file), 'utf8').trimEnd().split('\n');
  const first = lines.findIndex(line => line.trim() === start);
  const last = lines.findIndex((line, index) => index >= first && line.trim() === end);
  if (first < 0 || last < 0) {
    throw new Error('The example is missing from ' + file + ': ' + start + ' … ' + end);
  }
  const selected = lines.slice(first, last + 1);
  const indent = Math.min(...selected.filter(line => line.trim()).map(line => line.match(/^\s*/)[0].length));
  return {
    code: selected.map(line => line.slice(indent)).join('\n'),
    first: first + 1,
    last: last + 1,
    href: sourceFile(file) + '#L' + (first + 1) + '-L' + (last + 1),
  };
}

const routeConfig = excerpt(proxyConfig, 'location = /v1/responses {', '}');
const modelRead = excerpt(proxyRuby, 'model = begin', "return reject(r, 400, 'the request body has no model') unless model.is_a?(String)");
const modelAccess = excerpt(proxyRuby, 'spec = MODELS[model]', 'end');
const modelRoute = excerpt(proxyRuby, "route(r, spec['provider'])");
const budgetZone = excerpt(proxyConfig, 'mruby_shared_dict agent_usage 1m;');
const budgetHook = excerpt(proxyConfig, "mruby_log_handler_code 'AgentProxy.charge(Nginx::Request.new)';");

export const examples = {
  route: {
    nginx: routeConfig,
    ruby: {
      code: modelRead.code + '\n\n' + modelAccess.code + '\n# …\n' + modelRoute.code,
      href: sourceFile(proxyRuby) + '#L' + modelRead.first + '-L' + modelRoute.last,
    },
    test: sourceFile(proxyTest),
  },
  budget: {
    nginx: { code: budgetZone.code + '\n# …\n' + budgetHook.code, href: sourceFile(proxyConfig) },
    ruby: excerpt(proxyRuby, 'v.agent_micro_usd = micro_usd.to_s',
      'dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)'),
    test: sourceFile(proxyTest),
  },
  usage: {
    nginx: excerpt(eventConfig, 'location /v1/messages {', '}'),
    ruby: excerpt(eventRuby, 'e = Nginx::Filter::Event.new', 'end'),
    test: sourceFile(guideTests),
  },
};
