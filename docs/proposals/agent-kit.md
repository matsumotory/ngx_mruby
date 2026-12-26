# Proposal: ngx_mruby beside coding agents (2026-12-08)

Status: in progress. The decisions of 2026-12-08 and 2026-12-09
(section 1, and the name in section 6) are adopted; the cases and the order
of work (sections 3 to 5) are a proposal. Steps 1 to 3 of section 5, and
what decisions 7 to 10 ask of the kit, are built in the public repository
[`matsumotory/ngx-mruby-agent-kit`](https://github.com/matsumotory/ngx-mruby-agent-kit),
whose `main` has version 0.2.0 since 2026-12-26 (pull request 14), on the
image of `v3.0.0-rc.5`. No pull request of the kit is open. Step 1 (the API
key track for one developer, with Claude Code and Codex) runs against the
real APIs: with Codex CLI 0.174.0 and an OpenAI API key, and with Claude
Code 2.1.221, run from the Claude Agent SDK 0.2.190, and an Anthropic API
key, the proxy records session, model and tokens (for Claude Code, its
counts of input, output and prompt cache writes equal what the SDK reports),
refuses a request marked as a sign-in with 401 without sending it to the
provider, and counts refusals on the dashboard by their reason (sign-in, no
key, another credential). Step 2 (the subscription track, cases 1 to 3, for
Claude Code) runs with Claude Code 2.1.221 from the Claude Agent SDK
0.2.190, the kit loaded as a local plugin, and an Anthropic API key to the
provider directly: the telemetry arrives as OTLP/HTTP JSON, the hook's
session equals the telemetry's session, the token counts equal the SDK's
report, and `no-push-to-main` stops `git push origin main` with its reason
reaching Claude. It has not been run with a subscription sign-in. Step 3
(MCP, case 4 of section 4.2) is built in the kit's pull request 6: with
Claude Code 2.1.221 from the Claude Agent SDK 0.2.190, connected through the
kit to its mock MCP server, an allowed tool ran, a tool outside the
allow-list was stopped with its reason, and a changed description stopped
the calls of its tool; it has not been run against a real remote MCP server.
The kit's pull request 7 adds the plugin for Antigravity CLI: the tool rules
and record of tool calls through its hooks (decision 9) and the API key
track for the Gemini API (decision 10), checked against the mock upstream of
the kit's tests and with `agy plugin validate` of Antigravity CLI 1.5.27,
not against the real Gemini API. Its pull request 8 adds Codex to the
subscription track (decision 7) and the option of case 3 that reads the plan
usage from Claude Code's status line (decision 8); it has not been checked
with a real Claude Code session on that track, a real subscription's
`rate_limits`, or a real Codex session with the counts of the merged code.
Version 0.2.0 reads a JSON answer to `tools/list` with the body reader, also
in chunks, compares every list of tools that an agent may hold with the
pins, judges a tool call by what the kit could read of its input, and writes
settings only inside the project. It was checked with the kit's own tests on
linux/arm64, not with a real agent. What remains: the check that matches a
`tool_use` of the model's stream with the `tools/call` that the agent sends,
which step 3 keeps for later; the skills that add a metric or a control
(section 3.3); and the runs with real sessions, APIs and servers named
above.

Next step: version 0.2.0 runs with real sessions of Claude Code and Codex,
the update of an installed plugin from the earlier version included; then
the check that matches a `tool_use` with its `tools/call` (step 3 of
section 5).

## 1. Decisions of 2026-12-08 and 2026-12-09

Of 2026-12-08:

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

Of 2026-12-09:

7. The subscription track supports Codex as well as Claude Code. Both
   agents document, as features of their own, sending their telemetry and
   their hook events to a destination that the user chooses; neither
   provider's terms address a local destination (section 4.5); what
   Anthropic forbids is collecting, storing or intermediating claude.ai
   credentials, which the kit never does. The two agents are in the same
   state and are treated alike: if either provider forbids this use, the
   kit drops it for both. The kit's README does not say that a provider
   approved it; it says that the kit uses documented features and that the
   terms do not address a local destination. The receiver drops
   `user.email`, `user.account_id`, and the arguments and output of tools
   from Codex's log records before it stores anything.
8. Case 3 of section 4.2 (a warning before the limit) uses the plan usage
   that Claude Code passes to the status line command (`rate_limits`),
   only when the user chooses it in the setup. The setup shows the exact
   lines it would write to `statusLine` in the user's settings, writes them
   only after the user agrees, keeps the output of a status line that is
   already there, and the undo restores the file. The kit never changes the
   status line without that agreement. The thresholds on tokens and on the
   estimated cost stay.
9. The plugin for Antigravity CLI starts with the tool rules and the record
   of tool calls of the subscription track, through its hooks, and needs
   Antigravity CLI 1.5.27 or later. On this track it shows no token counts
   or cost, because the CLI exports no telemetry (section 4.1); the API key
   track of decision 10 shows them.
10. The protocols in the scope of the v3 plan include the Gemini API
    (`generateContent` and `streamGenerateContent` of the Gemini Developer
    API; item 13 of section 7 of `docs/proposals/v3-plan.md`), and the kit
    builds an API key track for Antigravity CLI, in the same plugin as the
    tool rules and record of decision 9. It was decided after a session
    checked, with a Gemini API key of the free tier and one request,
    whether the CLI can be pointed at a local proxy (section 4.1): the CLI
    in API key mode points at a local `http://127.0.0.1` base URL, and its
    stream carries the usage that the kit needs, so the track has the
    shape of those of Claude Code and Codex.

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

Built in the kit's pull request 7 (2026-12-09, 21:03 JST, `5830e6ecd`):
the API key track of Antigravity CLI (decision 10). A route for
`/v1beta/` relays `streamGenerateContent?alt=sse`, `generateContent` and
the other methods with the body and `X-Goog-Api-Key` unchanged and
`Accept-Encoding` removed, as the check of section 4.1 did, so that the
event filter reads uncompressed events. It forwards a request only when
the request carries `X-Goog-Api-Key` once and no other credential, and
refuses any other request with 401 before it reaches the provider, among
them one with a bearer token in `Authorization` and one with the key in
the query parameter `key` or `$key` (case 1 and section 3.2). The event
filter reads `modelVersion`, and `usageMetadata` of the last event. The
setup writes `"modelProvider": "gemini"` to the CLI's settings only with
`--yes` and prints `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL` for the
user to set, because a plugin cannot set them; the undo restores the
file. The Gemini API sends no session header, so the requests count
under one row, `gemini-without-session`, and the session budget applies
to all of the CLI's sessions together. Its tests run the route against a
mock of the Gemini API (the stream byte for byte, the key header
unchanged, the refusals by kind); it has not been checked with
Antigravity CLI against the real Gemini API.

## 4. Subscription track

The model traffic goes from the agent to the provider directly, with the
subscriber's sign-in; ngx_mruby never sees it. ngx_mruby receives what the
agent itself is documented to send to a service of the user's choice, and
answers what the agent is documented to ask.

### 4.1 What the agents offer (read on 2026-12-08 and 2026-12-09)

- **Telemetry, Claude Code** (read on 2026-12-09 unless marked). Claude
  Code exports OpenTelemetry logs and metrics
  (https://code.claude.com/docs/en/monitoring-usage): events such as
  `api_request` (model, tokens, estimated `cost_usd`, duration,
  `ttft_ms`), `tool_result`, `tool_decision` and `user_prompt` (its text
  redacted by default), with `session.id` and `prompt.id`; signed in with
  OAuth, it adds `user.email` to the attributes (read on 2026-12-08). It
  accepts `grpc`, `http/json` and `http/protobuf`, and defaults to
  `http/protobuf` for an `http://` or `https://` endpoint (v2.1.323 or
  later), so the kit sets `http/json`. A per-signal protocol variable
  overrides the generic one for its signal; only a generic
  `OTEL_EXPORTER_OTLP_PROTOCOL` set in managed settings removes the
  per-signal values. Each `http/json` and `http/protobuf` export carries
  `Content-Length`. The default export intervals are 5000 ms for logs and
  for traces, and 60000 ms for metrics. Whether the exports to an endpoint
  that the user sets are compressed is not documented:
  `CLAUDE_CODE_GZIP_REQUEST_BODIES` covers only bodies sent to
  api.anthropic.com (https://code.claude.com/docs/en/env-vars), and the
  pages do not name the OpenTelemetry package that exports. Enabling
  telemetry, the exporters, the endpoint, the headers and the protocol are
  read only from the shell, the user's `~/.claude/settings.json` or managed
  settings; the interval, timeout and compression variables are read from
  project settings too
  (https://code.claude.com/docs/en/settings-reference). Prompt text and
  tool details are exported only when `OTEL_LOG_USER_PROMPTS`,
  `OTEL_LOG_TOOL_DETAILS` or `OTEL_LOG_TOOL_CONTENT` is set.
- **The OTLP specification.** Version 1.12.0 requires every server to
  accept uncompressed and gzip requests, and a client that compresses with
  gzip to send `Content-Encoding: gzip`; it defines no 415 answer, bad
  data gets 400, and the answer has the `Content-Type` of the request
  (https://opentelemetry.io/docs/specs/otlp/, read on 2026-12-09).
- **Plan usage, Claude Code** (read on 2026-12-09). The status line
  command receives `rate_limits.five_hour` and `rate_limits.seven_day`,
  each with `used_percentage` (0 to 100) and `resets_at` (Unix seconds)
  (https://code.claude.com/docs/en/statusline). They are present only for
  Pro, Max and Ultra subscribers (or behind a Claude apps gateway with a
  spend limit), only after the session's first response, and each window
  can be missing. The command runs locally on events (the start of a
  session, each assistant message, the end of `/compact`, a change of
  permission mode, a window reaching `resets_at`, and an optional
  `refreshInterval`, among others), debounced at 300 ms; a run still going
  when the next update comes is cancelled, and only the output of a run
  that exits 0 is shown. The page neither allows nor forbids a command
  that passes its input to a local endpoint. OpenTelemetry and hooks carry
  no usage percentage: hooks report only that a limit was hit
  (`StopFailure` with `rate_limit`, the `quota_auto_resume_*`
  notifications; https://code.claude.com/docs/en/hooks). A plugin cannot
  set the status line: the manifest has no such key
  (https://code.claude.com/docs/en/plugins-reference), and the one
  `statusLine` is set in a settings file, which managed settings can turn
  off or narrow.
- **Session headers, Claude Code** (API key track; read on 2026-12-09).
  On requests to a gateway, Claude Code documents
  `x-claude-code-session-id`, with `x-claude-code-agent-id` for subagents
  and `x-claude-code-parent-agent-id` for nested agents; for a custom base
  URL they are sent only with `CLAUDE_CODE_GATEWAY_HINT_HEADERS=1`
  (v2.1.273 or later)
  (https://code.claude.com/docs/en/llm-gateway-protocol,
  https://code.claude.com/docs/en/env-vars). No page says that this id
  equals the telemetry's `session.id`.
- **Telemetry, Codex** (read on 2026-12-09; the source at commit
  `a5a21d4`,
  https://github.com/openai/codex/tree/a5a21d451a9cbccae5c8221f9ecf7042b8bf7a37).
  Codex exports OpenTelemetry from `[otel]` in the user's
  `~/.codex/config.toml` and ignores `otel` in a project's
  `.codex/config.toml`, with a warning
  (https://learn.chatgpt.com/docs/config-file/config-advanced).
  `exporter` (logs) and `trace_exporter` take `none`, `otlp-http` or
  `otlp-grpc`, each with `endpoint`, `headers`, `protocol` (`binary` or
  `json`) and TLS keys; `metrics_exporter` takes `none`, `statsig`,
  `otlp-http` or `otlp-grpc` (default `statsig`, which follows
  `analytics.enabled`), and the page lists no endpoint or other key for
  it; `log_user_prompt` is off by default,
  `tool_result.max_bytes` is 2048 and `log_sse_deltas` is on
  (https://learn.chatgpt.com/docs/config-file/config-reference). Export is
  opt-in, goes to the endpoint that the user sets, and has no condition on
  how Codex is signed in; the `otlp-http` and `otlp-grpc` exporters are
  built from the configuration without any credential
  (`codex-rs/core/src/otel_init.rs`). They set no compression: a body is
  compressed only when `OTEL_EXPORTER_OTLP_COMPRESSION` or its per-signal
  variable is set, zstd is compiled in and gzip is not, so asking for gzip
  fails (the built-in Statsig metrics, which go to OpenAI, use zstd). Logs
  are batched (1000 ms, 512 records, a 30 s timeout in the pinned
  `opentelemetry_sdk` 0.31.0) and flushed at shutdown. Every log record
  carries `user.email` and `user.account_id`
  (`codex-rs/otel/src/events/shared.rs`), which the documentation does not
  mention; `codex.tool_result` log records carry the full `arguments` of
  the tool and up to `tool_result.max_bytes` of its output
  (`codex-rs/otel/src/tool_result.rs`). `codex.sse_event` of kind
  `response.completed` carries input, output, cached, cache-write and
  reasoning tokens and `ttft_ms`; `codex.api_request` carries duration and
  status. `codex.turn_cost` (`usage.estimated_usd`), which the
  documentation does not mention, is emitted only with an OTLP exporter;
  under a ChatGPT sign-in it is the ChatGPT backend's estimate, polled
  about every 150 s, emitted only when every response of the turn has
  settled, and absent, not zero, when unknown
  (`codex-rs/app-server/src/turn_cost_worker.rs`). Anonymous analytics go
  to OpenAI separately unless `[analytics] enabled = false`.
- **Hooks, Claude Code** (read on 2026-12-08). Claude Code has hooks of
  type `http`, which POST the event as JSON, and of type `command`; an
  answer with `hookSpecificOutput.permissionDecision = "deny"` stops a tool
  call (https://code.claude.com/docs/en/hooks). The headers of an `http`
  hook expand environment variables only, so such a hook cannot read a
  token kept in the plugin's data directory; a `command` hook in exec form
  can (`${CLAUDE_PLUGIN_DATA}`), and calls ngx_mruby with `curl`. MCP tools
  pass through `PreToolUse` as `mcp__<server>__<tool>`, and
  `UserPromptSubmit` can stop a prompt. A plugin ships hooks in a
  `hooks.json` that its `plugin.json` names, so installing it wires them
  without editing the user's settings. A failed call lets the tool run
  (fail open) unless `onFailure: "block"` is set; the default timeout is
  600 s.
- **Hooks, Codex** (read on 2026-12-09). Hooks are on by default
  (`[features] hooks = false` turns them off) and come from `hooks.json`
  (system, `~/.codex`, a trusted project's `.codex/`), inline `[hooks]`,
  managed requirements, or a plugin (`hooks/hooks.json` or a `hooks` entry
  of `.codex-plugin/plugin.json`) (https://learn.chatgpt.com/codex/hooks).
  Handlers are `command` and `mcp_tool`. A `PreToolUse` hook denies a call
  by exiting with 2 and writing the reason to stderr, or with
  `hookSpecificOutput.permissionDecision = "deny"`; `ask` is not
  supported. `UserPromptSubmit` can block. `PostModelRequest` receives
  `token_usage`, `response_id` and the attempt number, and cannot block.
  The default timeout is 600 s (1 s for `SessionEnd` and `Interrupt`). A
  hook that is not managed runs only after the user reviews and trusts it
  (`/hooks` in the CLI); trust is recorded against the hook's hash, so a
  changed hook or a changed script of a plugin is reviewed again. The page
  states no general rule for a command hook that fails or times out, and a
  malformed `PreToolUse` answer lets the tool run. The source has a
  per-handler `onFailure` (`continue` by default, or `block`) that the
  documentation does not describe (`codex-rs/protocol/src/hooks.rs`); its
  tests use managed hooks only. The `notify` setting runs a program only at
  the end of a turn.
- **Antigravity CLI** (read on 2026-12-09). A plugin is a directory with
  `plugin.json` (or `.antigravity-plugin/plugin.json`, which takes
  precedence and can sit beside `.claude-plugin/` in one repository), and
  optional `mcp_config.json`, `hooks.json`, `skills/`, `agents/` and
  `rules/`; a root `.mcp.json` is ignored
  (https://antigravity.google/docs/build-plugins/). It is installed with
  `agy plugin install` from a GitHub URL or a local path
  (https://antigravity.google/docs/plugins/). A plugin cannot set
  `settings.json` keys or environment variables. Hooks are `command` hooks
  only, loaded from `.agents/hooks.json`, `~/.gemini/config/hooks.json` and
  plugins, on `SessionStart`, `PreToolUse`, `PostToolUse`,
  `PreInvocation`, `PostInvocation` and `Stop`, with a default timeout of
  30 s; the input is JSON in camelCase with `conversationId`,
  `transcriptPath`, `lastUserInput` and, for tool events, `toolCall`
  (https://antigravity.google/docs/hooks/). A `PreToolUse` hook denies by
  exiting 0 with `{"decision":"deny"}`; exit codes do not block. User and
  workspace hooks fail open on errors since 1.5.25. Before 1.5.27, `ask`,
  `force_ask`, `deny_unless_prior_grant` or `deny` on a tool without static
  permission resources was silently allowed; from 1.5.27 such a call asks
  for a one-time approval in an interactive session and is denied in a
  headless (`-p`) or autonomous run
  (https://github.com/google-antigravity/antigravity-cli/blob/main/CHANGELOG.md).
  In an interactive session, a deny of the kit's rule on such a tool is
  therefore a prompt that the user can approve, not a block.
  The documented hook input has no token counts. The CLI documents no
  OpenTelemetry export; the SDK documents tracing hooks with a console
  exporter and suggests an OTLP exporter for production without naming a
  transport, endpoint or variable
  (https://antigravity.google/docs/sdk/observability/), and a request for
  OTLP export in the CLI is open, labeled and assigned, with no comment
  from Google (https://github.com/google-antigravity/antigravity-cli/issues/366).
  In API key mode (`"modelProvider": "gemini"` in
  `~/.gemini/antigravity-cli/settings.json` and `GEMINI_API_KEY` in the
  environment), `GOOGLE_GEMINI_BASE_URL` names another endpoint, for the
  CLI only; the example is an https origin without a path
  (https://antigravity.google/docs/install/,
  https://antigravity.google/docs/models/). The CLI's source is not
  public. A session checked the API key mode on 2026-12-09 with
  Antigravity CLI 1.5.26 (`modelProvider` `gemini` in the settings of that
  session only, `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL`) and one
  request on a key of the free tier. The CLI accepted `http://127.0.0.1`
  with and without a path as the base URL, and sent `POST
  <base>/v1beta/models/<model>:streamGenerateContent?alt=sse` with the key
  in `X-Goog-Api-Key` and `Accept-Encoding: gzip`. Through a local
  pass-through that removed `Accept-Encoding`, the Gemini API answered 200
  with `text/event-stream`, uncompressed; every event carried
  `modelVersion` and `usageMetadata` (`promptTokenCount`,
  `candidatesTokenCount`, `totalTokenCount`), and the CLI printed the
  answer.
- **Remote MCP servers** (read on 2026-12-09). The agent connects to a
  remote MCP server over Streamable HTTP. Two revisions of the protocol are
  in use, and a server may serve both on one endpoint
  (https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).
  In 2025-11-25, the client starts with `initialize`, may receive
  `Mcp-Session-Id` and send it on every later request, may open a GET
  stream that carries server-to-client requests, resumes with
  `Last-Event-ID`, and ends with DELETE
  (https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
  In 2026-07-28 there is no session and no handshake: every request is its
  own POST with `MCP-Protocol-Version`, `Mcp-Method` and, for
  `tools/call`, `resources/read` and `prompts/get`, `Mcp-Name` (Base64 in
  the form `=?base64?...?=` when not safe ASCII), and the version and
  capabilities in `params._meta`; a server that processes the body rejects
  a header that differs from the body with 400, and an intermediary that
  enforces policy from these headers should trust them only when the
  version is one that requires that check
  (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
  The server answers each POST with `application/json` or an SSE stream,
  as it chooses; the specification says nothing on `Content-Length` or
  chunked bodies, and asks servers to send `X-Accel-Buffering: no` on SSE.
  Changes of the tool list come on a `subscriptions/listen` POST stream;
  `tools/list` is paginated, must not vary by connection but may vary with
  the request's authorization, and carries `ttlMs` and `cacheScope`;
  `tools/call` may answer `input_required`, after which the client sends
  the same call again with a new id
  (https://modelcontextprotocol.io/specification/2026-07-28/server/tools,
  https://modelcontextprotocol.io/specification/2026-07-28/changelog).
  Claude Code's v2 client runtime, the default on recent versions, asks
  each HTTP server whether it supports 2026-07-28 and uses it where it
  does; `MCP_PROTOCOL_NEGOTIATION=legacy` keeps the earlier handshake
  (https://code.claude.com/docs/en/mcp). Authorization is optional; a
  server that uses OAuth must validate that a token was issued for it as
  the audience (RFC 8707), and "MUST NOT accept or transit any other
  tokens"; the client's `resource` parameter "MUST identify the MCP server
  that the client intends to use the token with", and "MCP clients MUST
  NOT send tokens to the MCP server other than ones issued by the MCP
  server's authorization server"
  (https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
  A server protected by OAuth therefore cannot be relayed as it is: a
  token bound to the upstream's URI would reach ngx_mruby, which must not
  accept or pass it on, and a token bound to ngx_mruby is not valid at the
  upstream; ngx_mruby would have to be a resource server of its own and a
  separate OAuth client of the upstream, with consent per client
  (https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices).
  These token rules concern OAuth; the non-normative pages say that
  Streamable HTTP servers may use bearer tokens, API keys or custom
  headers, with OAuth recommended
  (https://modelcontextprotocol.io/docs/2026-07-28/learn/architecture), and
  no page says whether a separate gateway may forward a header credential
  that the user configured. Claude Code adds a server with
  `claude mcp add --transport http NAME URL --header "Name: value"` and
  has no command that changes the URL of an existing server; `${VAR}` in
  `url` and `headers` keeps it changeable, and credential names such as
  `ANTHROPIC_API_KEY` expand to empty there
  (https://code.claude.com/docs/en/mcp). Codex takes `url`,
  `bearer_token_env_var`, `http_headers` and `env_http_headers` under
  `[mcp_servers.NAME]` (https://learn.chatgpt.com/codex/extend/mcp);
  `codex mcp add --url` sets only the bearer variable and the OAuth
  options, so other headers are written into `config.toml`
  (`codex-rs/cli/src/mcp_cmd.rs` at `a5a21d4`).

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
   work of the day, in tokens and in estimated cost; a `UserPromptSubmit`
   hook answers with a warning, or stops the prompt, when a threshold that
   the user set is reached. For Claude Code, when the user chooses it in
   the setup, the status line command also passes the plan usage
   (`rate_limits`, section 4.1) to ngx_mruby, and a threshold can be set on
   the used share of the five-hour or the seven-day window (decision 8).
   The setup shows the exact lines that it would write to `statusLine` in
   the user's `~/.claude/settings.json`, writes them only after the user
   agrees, keeps the output of a status line that is already there, and
   the undo restores the file. Codex passes no plan usage, so its
   thresholds are on tokens and estimated cost; Antigravity CLI exports no
   telemetry, so this case does not apply to it.
4. **MCP behind ngx_mruby** (after the model traffic, decision 5). Remote
   MCP servers that authenticate with a header credential are reached
   through ngx_mruby, which keeps a tool allow-list, pins the tool
   definitions that the user approved (a changed definition stops the call
   until the user approves it again) and records the calls, without any
   model credential. The specification does not require clients to pin
   definitions; the MCP project's guide for local servers names
   definitions that change after approval as a threat and recommends
   clients that record them at approval and ask again when they change
   (https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security,
   read on 2026-12-09). The upstream's credential stays in the agent's MCP
   settings, and ngx_mruby relays it unchanged (a choice of the sessions,
   step 3 of section 5). Servers protected by OAuth are out of scope
   (section 4.1).

### 4.3 What the companion must not do

- Ask for, store or forward a subscription token; it never stands between
  the agent and the provider in this track. It does not set
  `ANTHROPIC_BASE_URL`, which sends the sign-in to the kit, or a Codex
  model provider with `requires_openai_auth`, whose documentation does not
  say which credential reaches the provider's base URL (section 4.5).
- Log `tool_input` (commands, file contents) or prompts by default; the
  hook's JSON carries them whatever the telemetry settings are.
- Store `user.email`, `user.account_id`, or the arguments or output of a
  tool from Codex's telemetry: the receiver drops them before it stores
  anything, whatever `tool_result.max_bytes` is (decision 7).
- Change the status line without the user's agreement in the setup
  (decision 8).
- Store the credential of an upstream MCP server: it stays in the agent's
  MCP settings and passes through unchanged.
- Answer anything but its own requests: listen on 127.0.0.1, check Host
  and Origin, and require a token from the hook (the plugin keeps it in its
  data directory).
- Be slow: each tool call waits for the hook, so the hook has a short
  timeout (seconds, not the default of the agent) and fails open unless the
  user chooses to block. Blocking does not rely on an undocumented
  setting: when the user chooses it, the kit's own hook command exits 2
  (Claude Code, Codex) or answers `deny` (Antigravity CLI) when ngx_mruby
  does not answer in time. For Antigravity CLI, that `deny` blocks in a
  headless or autonomous run, and on a tool without static permission
  resources becomes a prompt that the user can approve in an interactive
  session (section 4.1).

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
restores the file.

Built in the kit's pull request 8 (2026-12-09, 23:40 JST, `7a8f80f6e`),
for Codex (decision 7): the same receiver reads Codex's log events,
grouped by `conversation.id`, and copies only the attributes that it
reads, so that `user.email`, `user.account_id` and the arguments and
output of tools are dropped before anything is stored; it counts the
startup warm-up of the WebSocket apart from the session's tokens.
`/hooks/codex` takes the `PreToolUse` and `UserPromptSubmit` hooks of the
Codex plugin. The setup adds the exporter to `[otel]` of `config.toml`
only with `--yes`, and the undo restores the file. The day's thresholds
compare each agent with its own day. In the same pull request, the option
of case 3 (decision 8): with `--plan-usage`, the setup shows and, after
the user agrees, writes `statusLine` in the user's settings, pointing at
the kit's status line command, which posts the session and the five-hour
and seven-day windows (`used_percentage`, `resets_at`) to the kit and
runs the status line command that was there, keeping its output; the
undo puts `statusLine` back. Its tests use the events of one `codex exec`
run, in the order and with the attributes that Codex logs; it has not
been checked with a real Claude Code session on this track, a real
subscription's `rate_limits`, or a real Codex session with the counts of
the merged code.

Built in the kit's pull request 7 (2026-12-09, 21:03 JST, `5830e6ecd`),
for Antigravity CLI (decision 9): `POST /hooks/antigravity` for its
`PreToolUse` hook, where the same Ruby rules answer `deny` with the
reason or `allow`. `no-push-to-main` reads the CLI's `run_command`;
`mcp-allow-list` and `no-write-outside-project` keep to Claude Code's
tool names, because the CLI's names for writes and MCP tools are not
documented. The kit records the tool calls and the stopped calls per
session and day, without the tools' input, and shows no tokens or cost on
this track. The setup writes the hook's token for the plugin's hook
command, and the undo removes it. Its tests run the hook input of the
CLI's hooks page against the rules, and `agy plugin validate` of
Antigravity CLI 1.5.27 accepts the plugin; it has not been run with a
real session of Antigravity CLI.

Not built: the metrics and traces of Claude Code, which the events make
unnecessary.

### 4.5 What the providers' terms say (read on 2026-12-09)

- **Anthropic.** The legal and compliance page forbids collecting,
  storing or intermediating claude.ai credentials or session tokens, and
  routing requests through a subscriber's credentials on behalf of users
  (https://code.claude.com/docs/en/legal-and-compliance). With a claude.ai
  sign-in, setting `ANTHROPIC_BASE_URL` sends the sign-in's token to that
  URL (https://code.claude.com/docs/en/llm-gateway,
  https://code.claude.com/docs/en/llm-gateway-protocol), so the
  subscription track never sets it. The Consumer Terms (effective
  2025-10-08; https://www.anthropic.com/legal/consumer-terms) forbid
  access by automated means without an API key or permission, harvesting
  data from the Services, and sharing credentials. Neither page mentions
  Claude Code's telemetry, hook events or status line input sent to a
  local service, and neither says whether that falls under those clauses.
- **OpenAI.** The Terms of Use (effective 2026-01-01;
  https://openai.com/policies/terms-of-use/), the Service Terms (updated
  2026-11-13; https://openai.com/policies/service-terms/), the Usage
  Policies (effective 2026-11-20;
  https://openai.com/policies/usage-policies/) and the Codex pages on
  sign-in, pricing, hooks, MCP, security and configuration
  (https://learn.chatgpt.com/codex/auth,
  https://learn.chatgpt.com/codex/pricing,
  https://learn.chatgpt.com/codex/hooks,
  https://learn.chatgpt.com/codex/extend/mcp,
  https://learn.chatgpt.com/codex/security,
  https://learn.chatgpt.com/docs/config-file/config-advanced) say nothing
  for or against sending Codex's own telemetry or hook events to a local
  service while signed in with ChatGPT; Codex's pages describe both as
  going to a destination that the user chooses. The Terms of Use forbid
  extracting data or output by automated or programmatic means, and
  sharing credentials (under "Registration"); whether the first reaches a
  receiver of the events that Codex itself exports is not stated. For a
  custom model provider, `requires_openai_auth = true` lets the user sign
  in with ChatGPT or an API key, which the page calls useful when OpenAI
  models are reached through an LLM proxy server
  (https://learn.chatgpt.com/codex/auth); the page does not say which
  credential Codex sends to the provider's base URL, and the kit does not
  configure such a provider.
- **Antigravity.** Item 6 of the Additional Terms forbids using
  credentials that Antigravity issues, such as OAuth tokens, in
  third-party software outside its runtime, turning the harness into a raw
  model proxy, and sharing entitlements; it names hooks and plugins among
  the permitted ways to extend the unmodified harness, and says nothing on
  where a hook sends its data (https://antigravity.google/terms; the page
  shows no date). It does not mention API keys. The use of the Gemini API
  with a Gemini API key falls under the Gemini API Additional Terms
  (effective 2026-03-23; https://aistudio.google.com/docs/terms), which a
  user accepts together with the Google APIs Terms of Service to use the
  APIs, and under those Terms of Service, whose 4(b) forbids embedding
  credentials in open-source projects
  (https://developers.google.com/terms); neither mentions a proxy, and no
  page read says which terms govern an Antigravity CLI session that runs
  on such a key (section 7).

## 5. Order of work

1. **API key track, case 1, Claude Code and Codex.** The pass-through mode,
   per-session aggregation, the dashboard and the plugin's setup and undo.
   It answers the first question of a developer billed per token: what does
   my agent send and cost.
2. **Subscription track, cases 1 to 3.** The OTLP receiver, the hook
   endpoint and the Ruby rules, on the same dashboard, under a heading of
   their own (built for Claude Code in the kit's pull request 5, and for
   Codex in its pull request 8; section 4.4).
3. **MCP (case 4 of section 4.2).** Built in the kit's pull request 6,
   merged on 2026-12-09 at 19:58 JST as `10043f287`. One route per
   upstream server, serving both revisions: a
   2025-11-25 client's `initialize`, `Mcp-Session-Id`, GET stream and
   DELETE pass unchanged (ngx_mruby mints and rewrites no session id), and
   a 2026-07-28 request is decided from `Mcp-Method` and `Mcp-Name` only
   when `MCP-Protocol-Version` is 2026-07-28 or later and `Mcp-Name`,
   decoded, equals `params.name` of the body (400 otherwise); requests of
   the earlier revision are decided from the body. The pin reads the whole
   `tools/list` answer, as JSON of any length or as SSE until the final
   response, within a stated size limit, compares tool by tool by name
   across pages, and is kept per upstream and credential. The record joins
   an `input_required` answer and its repeated call by tool name and
   arguments, not by id, and does not store arguments or `inputResponses`
   by default. The upstream's credential stays in the agent's MCP settings
   and ngx_mruby relays it unchanged, so the kit holds no credential of its
   own (the sessions' choice). SSE passes without buffering, and
   `subscriptions/listen` streams get long read timeouts. Later: the check
   that matches a `tool_use` of the model's stream with the `tools/call`
   that the agent sends, which the survey found in none of the gateways it
   read. The pin needs the whole answer to `tools/list`: the event filter reads
   the SSE form, and the body reader (`mruby_output_body_reader`,
   `body_reader.rb`, #968) reads the JSON form of unknown length (chunked),
   which `mruby_output_body_filter` passes on unread. The body reader is
   on `next` since 2026-12-10 (05:15 JST, `e4d09540c`), and
   `v3.0.0-rc.1` and its images, published on 2026-12-10, have it. The kit
   reads the JSON form with it since its version 0.2.0. After a list that
   the kit could not read, it stops every call to that server, with the
   reason, until `agent-kit-mcp clear <name>`.

A capability that a step needs from ngx_mruby has its test in ngx_mruby
(`test/t/cases/`). Step 1 added none: it uses the SSE event filter
(`event_filter.rb`), the shared dictionary (`shared_dict.rb`), the log
handler and the reading of usage from the stream (`agent_reference.rb`)
and the first-byte deadline (`upstream_first_byte_timeout.rb`), which these
cases already run. The API key track of Antigravity CLI (decision 10)
needs none either: the event filter reads `usageMetadata` from each event
of `streamGenerateContent?alt=sse` as it reads the usage of the other two
APIs. The kit's own tests, in its repository, run its proxy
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
The plugin for Antigravity CLI (decisions 9 and 10), built in the kit's
pull request 7, is in the same repository: its manifest
`.antigravity-plugin/plugin.json` and its hook file `hooks.json` at the
root, beside `.claude-plugin/`, and its skills in `antigravity/skills`.
The name covers both tracks and the
Ruby handlers that the agent adds; it says neither "monitor", which leaves out the controls,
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

- The OTLP receiver answers 415 to a compressed export, while the OTLP
  specification requires a server to accept gzip (section 4.1). Claude
  Code's compression of exports to the user's endpoint is not documented,
  and Codex compresses only when asked and only with zstd. It stays open
  because the default build of ngx_mruby has nothing that inflates a
  request body, and adding it is a change of the default build that the
  owner decides.
- Which MCP revision Codex sends to a remote server; Claude Code's is
  documented (section 4.1).
- What ngx_mruby answers for a denied MCP call (HTTP status and JSON-RPC
  body), so that a client that serves both revisions does not take it for
  an older server and fall back to `initialize`.
- Which fields a pin compares: the description only, or also the title,
  `inputSchema`, `outputSchema` and annotations.
- Whether `codex.turn_cost` reaches sessions of the Codex CLI; the path in
  the source from the CLI to the worker that emits it was not traced.
- Whether Codex's undocumented `onFailure` applies to the hooks of a
  plugin; its tests use managed hooks only. The kit does not rely on it
  (section 4.3).
- Antigravity CLI: which terms govern a session that runs only on a
  Gemini API key; whether hooks shipped in a plugin fail open like user
  and workspace hooks.
- Whether `x-claude-code-session-id` equals the telemetry's `session.id`;
  not documented, and needed only if the dashboard joins the sessions of
  the two tracks.
- The MCP Tasks extension (`io.modelcontextprotocol/tasks`), which was not
  read.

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
