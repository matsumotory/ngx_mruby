# Proposal: ngx_mruby beside coding agents (2026-12-08)

Status: in progress. The owner's decisions of 2026-12-08 (section 1 and
the name in section 6) are adopted; the cases and the order of work
(sections 3 to 5) are a proposal. Steps 1 and 2 of section 5 are built in
the public repository `matsumotory/ngx-mruby-agent-kit`, whose first five
pull requests are merged. Step 1 (the API key track for one developer, with
Claude Code and Codex) was checked on 2026-12-09 against the real APIs:
Codex CLI 0.174.0 with an OpenAI API key and Claude Code 2.1.221, run from
the Claude Agent SDK 0.2.190, with an Anthropic API key. Responses arrived
and the proxy recorded session, model and tokens; for Claude Code, its
counts of input, output and prompt cache writes, read from the stream,
equal what the SDK reported; a request marked as a sign-in was refused
with 401 and not sent to the provider. The check found that the dashboard
counted a request refused as a sign-in under "no API key"; the kit's fourth
pull request counts refusals by their reason (sign-in, no key, another
credential). Step 2 (the subscription track, cases 1 to 3, for Claude Code
only; its fifth pull request) was checked on 2026-12-09 with Claude Code
2.1.221 run from the Claude Agent SDK 0.2.190, the kit loaded as a local
plugin, and an Anthropic API key to the provider directly: the telemetry
arrived as OTLP/HTTP JSON, the hook's session equals the telemetry's
session, the token counts equal the SDK's report, and `no-push-to-main`
stopped `git push origin main` with its reason reaching Claude. It was not
run with a subscription sign-in. Next action: step 3 of section 5 (MCP,
case 4 of section 4.2).

## 1. Decisions of 2026-12-08

1. A developer who already runs a coding agent on their machine (Claude
   Code, Codex CLI) installs a plugin, which starts ngx_mruby locally and
   lets them see and control what the agent does. The agent can also extend
   it by writing Ruby handlers, guided by the plugin's skills.
2. The plugins live in one repository of their own,
   `matsumotory/ngx-mruby-agent-kit`, whose name is also the plugins' name
   (section 6); ngx_mruby keeps the capabilities and their tests. The
   plugin for Claude Code and the one for Codex come first; one for
   Antigravity CLI follows.
3. Two tracks, kept apart, each within the providers' published terms:
   the API key track (section 3) and the subscription track (section 4).
   ngx_mruby never relays a subscription sign-in.
4. The first prototype is the API key track, which lets a developer billed
   per token see what their agent sends and what it costs; the
   subscription track follows.
5. The model traffic comes first; MCP follows.
6. It proceeds next to the work for v3.0.0-rc.1 and is not a condition of it.

## 2. Why the two tracks differ

| | API key track | Subscription track |
|---|---|---|
| Who | a developer or team billed per token through their own API key | a developer signed in with a Claude or ChatGPT plan |
| Where ngx_mruby sits | between the agent and the provider's API | beside the agent; the model traffic goes to the provider directly |
| What it sees | every request and streamed response on the wire (status, tokens, latency, rate limit headers), without storing bodies | what the agent itself reports: its telemetry and its hook events; MCP traffic to remote servers |
| What it can stop | a model request (budget, 429 with retry-after) | a tool call (hooks), an MCP call |
| Terms basis | own API key through own proxy | official telemetry, hooks and MCP; no credential passes through ngx_mruby |

Sources, read on 2026-12-08: Claude Code legal and compliance
(https://code.claude.com/docs/en/legal-and-compliance): OAuth is for the
subscriber's ordinary use of Anthropic's own applications, and third-party
developers may not collect, store or intermediate claude.ai credentials;
Anthropic Consumer Terms section 2 (no sharing of login information or API
keys); OpenAI Services Agreement 3.1 and 3.3(h)-(i) (no sharing of
credentials, no circumventing rate or usage limits); Claude Code gateway
pages (https://code.claude.com/docs/en/llm-gateway): routing Claude Code to
models other than Claude is not supported.

## 3. API key track

### 3.1 Cases

1. **One developer, own key.** Sees per session (Claude Code's
   `x-claude-code-session-id`, Codex's session headers) the requests, model,
   input, output and cache tokens, the estimated cost, the first-byte time,
   and the upstream status (429 and 529 included); sets a daily or
   per-session budget, after which the proxy answers 429 with `retry-after`.
   The key stays in the agent's configuration; ngx_mruby forwards a
   request that carries an API key with its key header unchanged, and
   stores no key. A request that carries no API key, or that carries the marks
   of a subscription sign-in (an `Authorization` header with the OAuth
   capability in `anthropic-beta`, which Claude Code sends when only
   `ANTHROPIC_BASE_URL` is set while signed in, or a session token), is
   refused with 401. The kit decides by the marks of a sign-in. For
   Anthropic, whose key prefixes are not documented, a prefix only helps;
   for OpenAI, a sign-in is a token in the form of a JWT (it starts with
   `eyJ` and has two dots) and an API key starts with `sk-`, and
   its token is never logged, as the reference proxy does
   (`docs/guides/agent-proxy.md`); the log line of the refused request
   keeps no credential.
2. **A team with the organization's keys.** The proxy runs on a host of
   the team, holds the organization's keys, and gives each developer a
   budget; developers never receive a provider key (the operator-key model
   of `docs/guides/agent-proxy.md`). Where a provider forbids sharing a
   credential between users, as OpenAI's Services Agreement 3.1 does, the
   proxy holds one key per member (a project key, the `credentials` table
   of the agent-proxy guide).
3. **An agent in CI.** A job runs the agent with an API key through the
   proxy; the job gets a budget and leaves one JSON line per request as its
   record.
4. **Unstable upstream.** The proxy ends a request whose response has not
   started within a deadline, and fails over on 529, among the same
   provider's endpoints or models only (Claude Code is not routed to other
   providers' models).

### 3.2 What the proxy must not do

- Store, log or display a key or a token; log no prompt, response or tool
  input by default; show on the dashboard the fields it records.
- Change the body: prompt caching, the agent's attribution block and the
  `safeguards` field of the request (with `safeguard_results` in the
  response) must pass unchanged (`llm-gateway-protocol`).
- Relay a subscription's credentials: a request without an API key or with
  an OAuth token is refused (case 1).
- Help get around a provider's rate or usage limits (no rotation of keys to
  gain quota); the plugin's skills refuse such handlers.
- Listen elsewhere than 127.0.0.1 in the local cases; reject a request
  whose Host does not match, send no CORS headers, and require a token for
  control endpoints.
- Tell the user, at setup, that with an API key set the agent bills that key
  per token even when a subscription is signed in.

### 3.3 What exists in v3 and what is built

Exists and runs in tests (`test/t/cases/agent_reference.rb` and the
`reference_stream_50` soak and perf scenarios for the reference proxy;
`test/t/cases/upstream_first_byte_timeout.rb` for the first-byte deadline):
usage from the SSE stream of the Messages API and the Responses API,
`body_json`, budgets in the shared dictionary with 429, the first-byte
deadline, failover on 529, one JSON line per request. Built in the kit (step 1,
2026-12-09): a pass-through mode (the key header of a request with an API
key forwarded, any other request refused, no credential table),
per-session aggregation, `/api/summary` and a static dashboard, a compose
file on the GHCR image, and the plugin (setup and undo, with the shell
test that they restore the agent's settings byte for byte). The skills
that add a metric or a control are not built yet.

## 4. Subscription track

The model traffic goes from the agent to the provider directly, with the
subscriber's sign-in; ngx_mruby never sees it. ngx_mruby receives what the
agent itself is documented to send to a service of the user's choice, and
answers what the agent is documented to ask.

### 4.1 What the agents offer (read on 2026-12-08)

- **Telemetry.** Claude Code exports OpenTelemetry logs and metrics
  (https://code.claude.com/docs/en/monitoring-usage): events such as
  `api_request` (model, tokens, estimated `cost_usd`, duration, `ttft_ms`),
  `tool_result`, `tool_decision` and `user_prompt` (its text redacted by
  default), with `session.id` and `prompt.id`. The protocol is set to
  `http/json` for ngx_mruby (the default is `http/protobuf`); the `OTEL_*`
  variables are read from the shell or the user's `~/.claude/settings.json`,
  not from project settings. Codex exports OpenTelemetry from `[otel]` in
  its configuration: `exporter` (logs) and `trace_exporter` (traces) take
  an endpoint and a `protocol` of `binary` or `json`; `metrics_exporter`
  has no endpoint key
  (https://learn.chatgpt.com/docs/config-file/config-reference). Neither
  page excludes a subscription sign-in; Claude Code adds `user.email` to
  the attributes when signed in with OAuth.
- **Hooks.** Claude Code has hooks of type `http`, which POST the event as
  JSON, and of type `command`; an answer with
  `hookSpecificOutput.permissionDecision = "deny"` stops a tool call
  (https://code.claude.com/docs/en/hooks). The headers of an `http` hook
  expand environment variables only, so such a hook cannot read a token
  kept in the plugin's data directory; a `command` hook in exec form can
  (`${CLAUDE_PLUGIN_DATA}`), and calls ngx_mruby with `curl`. MCP tools pass
  through `PreToolUse` as `mcp__<server>__<tool>`, and `UserPromptSubmit`
  can stop a prompt. A plugin ships hooks in a `hooks.json` that its
  `plugin.json` names, so installing it wires them without editing the
  user's settings. A failed
  call lets the tool run (fail open) unless `onFailure: "block"` is set; the
  default timeout is 600 s. Codex has `command` and `mcp_tool` hooks
  (https://learn.chatgpt.com/codex/hooks), which must be reviewed and
  trusted before they run unless they are managed, and whose error,
  timeout or malformed answer can let the tool run; a command hook can call ngx_mruby with
  `curl`.
- **Remote MCP servers.** The agent connects to a remote MCP server over
  Streamable HTTP. A server that authenticates with a token in a header
  can be put behind ngx_mruby; a server protected by OAuth cannot be relayed
  as it is, because the token is bound to the server's resource (RFC 9728
  3.3, RFC 8707) and the MCP specification forbids passing it through.

Anthropic's terms forbid collecting, storing or intermediating claude.ai
credentials; no sentence of the legal and compliance page or of the
Consumer Terms (2025-10-08) restricts sending one's own telemetry or hook
events to a local service. For Codex signed in with ChatGPT, no OpenAI
document read for this proposal addresses it; that is confirmed before the
subscription track supports Codex (section 7).

### 4.2 Cases

1. **See what the plan is spent on.** The dashboard shows per session and
   per project the requests, model, tokens and estimated cost from
   `api_request`, the tools run and how long they took, and the first-token
   time. The estimated cost is the provider's list price, not a bill.
2. **Rules for tools, written in Ruby.** A `PreToolUse` hook asks ngx_mruby
   before each tool call; a rule in Ruby allows or denies it with a reason
   (for example: no `git push` to `main`, no MCP tool outside a list, no
   write outside the repository). The rules are code that the agent can
   extend through the plugin's skills; the agent's own permission settings
   stay in force, and the rules add to them.
3. **A warning before the limit.** From the telemetry, ngx_mruby counts the
   work of the day; a `UserPromptSubmit` hook answers with a warning, or
   stops the prompt, when a threshold that the user set is reached.
4. **MCP behind ngx_mruby** (after the model traffic, decision 5): remote
   MCP servers with header tokens get a tool allow-list, pinned tool
   descriptions (a changed description stops the call) and a record of
   calls, without any model credential.

### 4.3 What the companion must not do

- Ask for, store or forward a subscription token; it never stands between
  the agent and the provider in this track.
- Log `tool_input` (commands, file contents) or prompts by default; the
  hook's JSON carries them whatever the telemetry settings are.
- Answer anything but its own requests: listen on 127.0.0.1, check Host
  and Origin, and require a token from the hook (the plugin keeps it in its
  data directory).
- Be slow: each tool call waits for the hook, so the hook has a short
  timeout (seconds, not the default 600) and fails open unless the user
  chooses to block.

### 4.4 What exists in v3 and what is built

Exists: `body_json`, the shared dictionary, content and access handlers.
Built in the kit (its fifth pull request), for Claude Code: an OTLP/HTTP
JSON receiver (`POST /otlp/v1/logs`; `/otlp/v1/metrics` and
`/otlp/v1/traces` answer 200 with `{}` unread, protobuf and compressed
exports get 415); the path is under `/otlp/` to keep it apart from the
model APIs under `/v1/`. A hook endpoint (`POST /hooks/claude-code`) that
needs the hook token and keeps the Host and Origin checks; the plugin's
hooks are `command` hooks (exec form, 5 s timeout) that post to it with
`curl`, fail open when the proxy does not answer, and exit 2 only when the
user chose to block. The rules framework in Ruby
(`Kit::Rules.define name, summary { |call| reason or nil }`): the built-in
`no-push-to-main` is in force by default, `mcp-allow-list` and
`no-write-outside-project` are off by default, and the user's own files in
the rules directory of the state directory are always in force. The
`UserPromptSubmit` threshold on the day's tokens or estimated cost (warn
once per session and day, or block). A dashboard section "Reported by
Claude Code" beside the API key track's, with its design and sources in the
kit's `docs/dashboard-design.md`; the two tracks keep separate lists of
sessions, because they measure different things (what passed the proxy,
what the agent reported). The setup shows the four lines for the `env`
block of `~/.claude/settings.json` (telemetry enabled, the logs exporter,
`http/json`, the endpoint), writes them only with `--yes`, and the undo
restores the file. Not built: Codex on this track (section 7), and the
metrics and traces of Claude Code, which the events make unnecessary.

## 5. Order of work

1. **API key track, case 1, Claude Code and Codex.** The pass-through mode,
   per-session aggregation, the dashboard and the plugin's setup and undo.
   It answers the first question of a developer billed per token: what does
   my agent send and cost.
2. **Subscription track, cases 1 to 3.** The OTLP receiver, the hook
   endpoint and the Ruby rules, on the same dashboard, under a heading of
   their own (built for Claude Code; section 4.4).
3. **MCP (case 4 of section 4.2).** Allow-list, pinned descriptions,
   record; later, the check that matches a `tool_use` of the model's stream
   with the `tools/call` that the agent sends, which the survey found in
   none of the gateways it read.
   Pinning the descriptions needs the whole answer to `tools/list`, which
   an MCP server may send as JSON of unknown length (chunked) or as SSE;
   the event filter reads the SSE form, and the body reader
   (`mruby_output_body_reader`, `body_reader.rb`) the JSON form, which
   `mruby_output_body_filter` passes on unread.

A capability that a step needs from ngx_mruby has its test in ngx_mruby
(`test/t/cases/`). Step 1 added none: it uses the SSE event filter
(`event_filter.rb`), the shared dictionary (`shared_dict.rb`), the log
handler and the reading of usage from the stream (`agent_reference.rb`)
and the first-byte deadline (`upstream_first_byte_timeout.rb`), which these
cases already run. The kit's own tests, in its repository, run its proxy
against mock providers, and its setup and undo have a shell test that the
agent's settings return byte for byte.

## 6. Name and repository

Decided on 2026-12-08: one repository, `matsumotory/ngx-mruby-agent-kit`,
whose name is also the name of the plugin. It holds the plugin for Claude
Code (`.claude-plugin/`), the plugin for Codex (`.codex-plugin/`), and the
parts that both use (the ngx_mruby configuration, the Ruby handlers, the
dashboard, the compose file), so that the common parts are not copied
into two places. What depends on a provider (the handlers that read its
stream's usage, the setup of its agent, its plugin manifest) lives in a
directory per provider and follows that provider's changes; the dashboard,
the record format, the Ruby rules framework and the compose file are one.
A plugin for Antigravity CLI is planned as a third directory of the same
repository (section 7). The name covers both tracks and the Ruby handlers that
the agent adds; it says neither "monitor", which leaves out the controls,
nor "gateway", which the subscription track is not.

The names do not name an agent. Anthropic's page says "you can't use the
Claude Code or Anthropic names or logos as part of your own product,
feature, or company name", and allows saying accurately, in plain text,
that a product runs Claude Code
(https://code.claude.com/docs/en/legal-and-compliance); Claude Code's
validator rejects a plugin name that starts with `claude-` and warns on
`claude` elsewhere in it. OpenAI does "not permit our GPT brand to be used
in app, product, developer or company names", permits no model names in
app titles, and asks that a reference to a model be "precise and
accurate" (https://openai.com/brand/); the page says nothing on the name
Codex. The descriptions of the kit therefore state, in plain and accurate
text, which agents it works with (read on 2026-12-08 and 2026-12-09).

## 7. Open points

- Whether the repository is public from its first commit (asked when it is
  created, after the conventions of the existing repositories are read).
- Whether Claude Code and Codex, at the installed versions, send their
  session headers to a custom base URL (API key track).
- Whether a statusline command can pass the subscriber's `rate_limits` to a
  local endpoint (case 3 would use it).
- The compression and export intervals of the agents' OTLP exporters.
- Antigravity CLI, planned as the third plugin: in API key mode,
  `GOOGLE_GEMINI_BASE_URL` points it at the proxy, but the Gemini API is
  outside the protocols of the v3 plan (item 13 of section 7 of
  `docs/proposals/v3-plan.md`), so the API key track needs a decision to
  widen that scope. Section 6(a) of its terms forbids using rights or
  credentials that Antigravity's services issue, such as OAuth tokens, in
  third-party software outside the official Antigravity runtime
  (https://antigravity.google/terms). Its CLI supports only `command` hooks
  (https://antigravity.google/docs/hooks), and its OpenTelemetry tracing is
  described for the SDK, not for the CLI
  (https://antigravity.google/docs/sdk/observability) (read on
  2026-12-08 and 2026-12-09). Its plugin format is to be read when the work
  starts.
- Whether OpenAI's terms say anything on sending Codex's own telemetry or
  hook events to a local service when signed in with ChatGPT.

## 8. What exists already (survey of 2026-12-08)

The survey read the projects' repositories and documentation; each tool is
described by what it does, not ranked.

- **MCP gateways and proxies.** 57 read one by one: 48 open source (40 with
  a release in 2026) and 9 commercial. GitHub's repository search returns
  3142 repositories for "mcp gateway" and 1331 for "mcp proxy" (2026-12-09;
  the search matches names as well as descriptions). Every capability that the survey looked for (bridging
  stdio and HTTP, aggregating servers, OAuth as a resource server, tool
  allow-lists, pinned tool descriptions, secret checks, audit and
  OpenTelemetry, approvals) is implemented by at least one, and several take
  code from the operator: Docker MCP Gateway
  (https://github.com/docker/mcp-gateway: interceptors, secret blocking,
  call logs, on the developer's machine), agentgateway
  (https://github.com/agentgateway/agentgateway: model APIs and MCP in one,
  CEL rules), Envoy's Agent Router (https://github.com/envoyproxy/ai-gateway),
  IBM ContextForge (https://github.com/IBM/mcp-context-forge: Python hooks
  around tool calls), mcpproxy-go
  (https://github.com/smart-mcp-proxy/mcpproxy-go: stops a tool whose
  approved definition changed), Pomerium
  (https://www.pomerium.com/docs/capabilities/mcp).
- **Model API gateways and local tools for coding agents.** The general
  gateways (LiteLLM, Kong, APISIX, agentgateway, Portkey, Cloudflare, Azure
  APIM and others) mostly run as a shared server of an organization and, in
  2026, nearly all added MCP. Next to the developer's agent run
  claude-code-router (https://github.com/musistudio/claude-code-router:
  routing, limits, logs, estimated cost, plugins, as an application of its
  own), claude-tap (https://github.com/liaohch3/claude-tap: a local proxy
  and trace viewer, observation only), ccusage
  (https://github.com/ryoppippi/ccusage: usage from the agent's local logs),
  Wirepane (https://github.com/legostin/wirepane: a Claude Code plugin that
  starts a local proxy whose rules the agent writes, for the traffic of the
  application under development, not the agent's own model traffic) and
  Pipelock (https://github.com/luckyPipewrench/pipelock: inspects and
  blocks HTTP, MCP and A2A traffic). Anthropic ships a gateway for
  organizations inside Claude Code and documents what a gateway must keep
  intact (https://code.claude.com/docs/en/llm-gateway).
- **Articles.** Counted on Qiita, Zenn and Hacker News through their search
  APIs, kept when the title has both a word of the topic and a word of an
  agent: 149 in 2025 and 670 in 2026 (to December 8). By topic, 2025 to
  2026: observation 34 to 103, cost control and LLM gateways 65 to 348, MCP
  gateways 41 to 94, agent security 18 to 162. dev.to and Medium have no
  search API that returns counts and are not counted. The needs they state:
  see locally, without an account, what was sent and how the cache hit;
  attribute cost to a user, session or subagent, with warnings before a
  limit; keep keys from the developer while limiting outbound traffic;
  authorize, audit and detect changes per MCP tool; keep streaming and
  prompt caching intact.
- **What the survey did not find in what it read.** A product that a
  developer installs into the agent itself so that a local proxy carries
  that agent's own model traffic and the agent writes the proxy's handlers;
  an extension language of Ruby (the ones found are Lua, Python, Go,
  TypeScript, Wasm, CEL and njs); a check that matches a `tool_use` in the
  model's stream with the `tools/call` the agent then sends; processing an
  MCP server's SSE response event by event in the operator's code. These are
  where ngx_mruby adds something; the rest exists elsewhere, and the kit
  says so in its README.
