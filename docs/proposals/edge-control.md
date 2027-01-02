# v3: a thin control layer for AI traffic

Here, **AI traffic** covers four kinds: model API traffic, MCP traffic,
requests from AI crawlers and agents to a site, and log-handler telemetry.
[The glossary](../glossary.md) defines each kind and the AI gateway.

Status: a design direction. This proposal records what v3
should enable, not completed features or a commitment to ship every recipe in
v3.0. The table below has the status of each use. The public
[use-case guide](../guides/edge-control.md) distinguishes
this direction from what is tested on `next`.
Next step: the row at `designing`,
[`mcp-progressive-retrieval`](#mcp-progressive-retrieval), which is ready
to start.

## Purpose

Let application and platform developers keep changing access, routing and traffic
policy at nginx instead of distributing it across applications or installing an
entire orchestration stack. Ruby expresses the decision; nginx owns transport and
byte relay. The design must remain useful as models and AI applications improve, without
putting their planning, reasoning or tool-selection loop into ngx_mruby.

Search and source-retrieval tools can interact with the user's usual AI to
produce Agentic RAG: search, read, reconsider and search again. Planning and
stopping remain in that AI. The backend remains authoritative for provenance,
document versions, query meaning and access to individual data. The gateway
supports this interaction without copying domain policy into its routing layer.

## Shared architecture

1. Establish a trusted request context: verified principal, tenant, accepted
   protocol version and configured client profile. Never infer authorization
   from User-Agent, an unsigned client label or a request argument alone.
2. Apply bounded policy using request metadata and explicitly limited body
   inspection. Map to allowlisted upstreams, tool profiles and rate-limit classes.
   Reject inconsistent or unsupported requests before side effects.
3. Keep transport with nginx. Preserve status, required headers and stream order.
   Domain transformations belong to a versioned backend MCP server with tests, not
   arbitrary string replacement on streamed JSON.
4. Record a minimal outcome with a correlation ID. Non-blocking export is a
   separate bounded worker facility, not network I/O from the log handler.

Reuse the execution-context work and phase validity of
[core stabilization](archive/core-stabilization.md), the shared dictionary
([`mruby_shared_dict`](../directives/README.md#mruby_shared_dict)) and the JSON
field reader
([`Nginx::Request#body_json`](../class_and_method/README.md#nginxrequestbody_jsonpath---object)),
plus the [worker timers](worker-timers.md) and the provider-transport work of
[the v3 plan](v3-plan.md#agent-proxy-the-v3-use-case). Prefer nginx `map`,
`limit_req` and `limit_conn` where a fixed configuration is enough. New APIs need
measured evidence that the existing mechanisms cannot express the required policy.
No second proxy engine, embedded vector database, OAuth implementation or general
Messages/Responses converter is proposed here.

## Use cases and the features they need

This table is the ledger of the AI uses of v3. Sessions choose the next work
from it: first the rows at `designing`, then the rows at `direction`, and a
feature of [the v3 plan](v3-plan.md) is taken up for the uses that need it
(the `serves:` notes on its rows). The queue of [docs/HANDOFF.md](../HANDOFF.md)
links this table and does not copy its rows.

Status, for the use case as a whole:

- `2.x`: a recipe for the use case runs in a test of `master`.
- `next`: a recipe runs in a test of `next`.
- `designing`: the first recipe and its acceptance test are written down, and
  no test runs it yet.
- `direction`: only the direction is written down.

The column "Features needed" names what exists on both branches today (with
the test that runs it, where one does) and the rows of the v3 plan that the
use case still needs. "Unverified" marks a fact that no test or source
reading of this repository has checked.

| Use case | Whose pain | What nginx does | What Ruby (ngx_mruby) decides | Features needed | Status | Recipe |
|---|---|---|---|---|---|---|
| <a id="row-mcp-tool-authorization"></a>[MCP tool authorization and tenant validation](#mcp-tool-authorization) | The operator of several MCP services: an agent can reach a write tool or another tenant's data by changing a header, a tool name or an argument, and each service repeats the checks. | TLS; the subrequest that fetches the public keys of the authorization server, or that asks it about a token; the identity check through a trusted front proxy; reading the body; `proxy_pass` to the allowlisted backend; relaying JSON and SSE responses. | From the validated principal and tenant: whether `tools/call` of the named tool is allowed, whether `Mcp-Method` and `Mcp-Name` agree with the JSON-RPC body and the tenant-bearing arguments with the tenant, whether a tool whose definition changed in the answer of `tools/list` is stopped, which backend, and the protocol-correct rejection. | Today, on both branches: `mruby_enable_read_request_body` and `Nginx::Request#body` in an access handler (POST and PUT only; `nil` when nginx wrote the body to a temporary file; a Ruby String of at most 10 MiB, `MRB_STR_LENGTH_MAX`), `JSON.parse` of the bundled mattn/mruby-json, `headers_in`, and `proxy_pass` with a variable; on `next` the agent proxy test runs this routing (`test/t/cases/agent_proxy.rb`). A JSON error body comes from an `error_page` location, as the agent proxy's 401 does. No gem of the default build of `master` validates a JWT or an OAuth token; both branches have `Digest::HMAC`. On `next`: `Nginx::Request#body_json` reads one value of the JSON body without a Ruby String of the whole body ([body JSON guide](../guides/body-json.md), `body_json.rb`), `Nginx::Request#store` keeps the validated principal and tenant across the phases of a request (`request_store.rb`), the Ruby API raises outside the phases it is made for (the execution-context type), and output that a handler writes is sent with the status that it set (`body_with_status.rb`), so a rejection needs no `error_page` location. On `next`: the MCP gateway parts ([MCP tool authorization guide](../guides/mcp-tool-authorization.md), [mcp-gateway.md](archive/mcp-gateway.md)): `Nginx::MCP::Policy` refuses a `tools/call` of a tool that the profile of the validated token may not call, `Nginx::MCP::Request#check_tenant` refuses a request whose argument or header names another tenant, `Nginx::MCP::Pin` stops a tool whose definition changed in an answer of `tools/list`, in JSON or in an SSE stream, and checks `Mcp-Param-*` with its `x-mcp-header` marks, `Nginx::MCP.unauthorized`, `.insufficient_scope` and `.method_not_found` answer 401 with `resource_metadata`, 403 with `insufficient_scope` and 404 with -32601, and the location sends the gateway's token to the server of the tenant (`mcp_tool_authorization.rb`, with two tenants and read and write tools behind stand-in servers). On `next`: [`Nginx::Signature::JWT`](../class_and_method/README.md#nginxsignaturejwt) validates the access token of the recipe in the gateway, with its audience, and [`Nginx::Signature::RemoteKeys`](../class_and_method/README.md#nginxsignatureremotekeys) fetches the public keys from the URL of the authorization server ([guide](../guides/verify-tokens.md), `signature.rb`, `signature_remote_keys.rb`). Unverified: the recipe with a real MCP client, server and authorization server | `next`: the validation of the client's JWT with the keys from the URL of a stand-in authorization server, the policy of the tools per profile, the tenant check and the pinning of `tools/list`, in one nginx (`mcp_tool_authorization.rb`) | [Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md) |
| <a id="row-mcp-burst-control"></a>[Loop and burst protection for agents](#mcp-burst-control) | An MCP service whose agent clients repeat calls in bursts or hold many streams open, while legitimate repeated reads must still pass. | `limit_req` and `limit_conn` counters in shared memory, `client_max_body_size`, the rejection status through `limit_req_status`, `limit_conn_status` and `error_page`. | The nonempty key (tenant, principal) and the class of the call (tool, short call or stream) that selects a configured limit; truthful retry guidance in the rejection. | Today: a key from `mruby_set` for `limit_req` ([rate-limit guide](../guides/rate-limit.md), run on `next` by `test/t/cases/guides.rb`), and `limit_conn` per client key with a JSON 429 through `error_page` (`agent_proxy.rb` on `next`). On `next`: `Nginx::MCP::Limit` of the MCP gateway parts ([MCP gateway guide](../guides/mcp-gateway.md)) counts the calls of a principal to one tool in fixed windows in a shared dictionary, which every worker of one nginx counts together, and answers 429 with `RateLimit`, `RateLimit-Policy`, `Retry-After` and a JSON-RPC error; `Nginx::MCP::Repeat` refuses a `tools/call` repeated with the same tool and arguments, counting a SHA-256 of them (`mcp_gateway.rb`, with the mode `mcp_limit` of `_workers.rb` for four workers). The tool and the principal come from the JSON-RPC body that `Nginx::MCP::Request#check` compared with `Mcp-Method` and `Mcp-Name`, read with `Nginx::Request#body_json` in an access handler. v3: a limit across several nginx servers needs a count outside one nginx: Redis as an nginx upstream ([worker-timers.md](worker-timers.md), designed and not built); totals that hosts exchange are designed only for the budgets of the reference proxy; a class of the call by stream or short call, and a limit of concurrent streams per key, are not built (`limit_conn` stays the tool for those). Unverified: which thresholds tell a loop from legitimate repeated reads | `next`: a limit per principal and tool and the refusal of repeated calls, in one nginx (`mcp_gateway.rb`); counts across several nginx servers are at `direction` | [Protect an MCP service with nginx](../guides/mcp-gateway.md) |
| <a id="row-mcp-tool-profiles"></a>[Client-specific tool profiles](#mcp-tool-profiles) | The provider of one domain service whose clients expect different tool surfaces (granular tools, or `search` and `fetch`), without a second service for each client. | The configured routes, the subrequest that asks the service for its list of tools, the relay of the calls and of their answers. | Which profile a verified request gets, from its route or from a claim of its token; the rejection of a request without a profile; the tools of the list that the profile has; the calls that it allows; and for whom an answer of `tools/list` is kept. | On `next`: `Nginx::MCP::Policy` holds the tools of each profile, and one object selects the tools of the list and refuses the calls. `Nginx::Signature::JWT` verifies the token whose claim names the client ([guide](../guides/verify-tokens.md)). `Nginx::Async::HTTP.sub_request` with a method, a body and headers ([guide](../guides/http-api.md)) gives an access handler the whole answer of the service, of known length, chunked or an SSE stream, before the client gets anything, so an answer that cannot be read is refused. `Nginx::MCP::Cache` keeps the whole list in a shared dictionary, for the public or for one token as the service says, and the tools are selected after it (`mcp_tool_profiles.rb` runs all of this). An mruby output body filter could not refuse such an answer: it replaces only a response of known length, which it reads whole into memory, and passes a response of unknown length (chunked, SSE) on unread (`ngx_http_mruby_body_filter` in `src/http/ngx_http_mruby_module.c`; no test runs a stream through such a location). The [body reader](../guides/body-reader.md) reads a response of unknown length, but cannot change it. The mapping of names, arguments and results belongs to a versioned backend MCP server; the routing to it is in the [routing guide](../guides/routing.md) (`guides.rb`), and no test runs it for MCP. | `next`: the tools of each profile, by the route and by the token (`mcp_tool_profiles.rb`); a backend MCP server for each profile, with other names, arguments or results, is at `direction` | [Show each MCP client its own tools](../guides/mcp-tool-profiles.md) |
| <a id="row-mcp-progressive-retrieval"></a>[Progressive document retrieval](#mcp-progressive-retrieval) | The user of an AI application that gets whole documents larger than it can use, and the service whose tool responses are too large. | The relay, `client_max_body_size` and the proxy timeouts. | The retrieval profile of the request and its budgets per tenant. The backend owns passages, versions and continuation tokens; Ruby does not cut JSON or SSE. | Today: routing and `limit_req` keys as in the rows above, and the shared dictionary ([`mruby_shared_dict`](../directives/README.md#mruby_shared_dict), `shared_dict.rb` on `next`) for budgets that all workers share. Budgets per key in a shared dictionary are run by `agent_reference.rb` (token and money budgets of the reference implementation of the agent proxy) and by `guides.rb` (a daily limit per API key); no test runs a budget per tenant of retrieval. | `designing`: what the mock must show, in [Progressive document retrieval](#progressive-document-retrieval) | None |
| <a id="row-mcp-next-step-guidance"></a>[Next-step guidance on empty results and errors](#mcp-next-step-guidance) | The AI application that gets an empty or failed tool result and cannot tell no match from denied access or an outage, so it stops or retries blindly. | The relay of the backend's typed results; `error_page` for the gateway's own rejections. | Truthful, protocol-correct guidance in the gateway's own rejections (identity, limits), and the backend MCP server of each profile, which passes those signals on. Domain suggestions come from the service. | Today: JSON error bodies through `error_page` locations (the agent proxy's 401 and 429 on `next`). Changing a backend's JSON in nginx: the body filter of the row on profiles, with the same limits. On `next`, output that a handler writes is sent with the status that it set (`body_with_status.rb`), so the handler that rejects a request can write the JSON body itself. v3: no further row of the plan. | `direction` | None |
| <a id="row-mcp-trajectory-logging"></a>[Asynchronous logging of interaction trajectories](#mcp-trajectory-logging) | The operator who wants the sequence of tool calls per client, with outcomes and durations, without collecting raw queries or documents. | `access_log` with variables (`$request_id`, `$request_time`, `$upstream_status`). | Which metadata to record (method, tool, profile, outcome) and the correlation ID; no raw payload. | Today: a log handler reads `$upstream_status` (`agent_proxy.rb` on `next`), and cannot wait: `Nginx::Async` raises there (`test/t/cases/async_sleep_in_log.rb`). On `next` it runs before `access_log`, whose line has the variables that it assigned (`log_before_access_log.rb`), declared with [`mruby_variable`](../directives/README.md#mruby_variable) (`mruby_variable.rb`). `Nginx::MCP.log_variables` of the MCP gateway parts ([MCP gateway guide](../guides/mcp-gateway.md)) assigns the method, the tool, the name and version of the client, the result (the code of a JSON-RPC error, which the body reader `Nginx::MCP.read_response` reads from the answer of the service, in JSON or in an SSE stream) and the state of the cache, without the values of the arguments (`mcp_gateway.rb`, which checks that the access log has none). On v2 the log handlers run after `access_log`, whose line has a variable that `mruby_set` set earlier. v3: a bounded queue that a worker timer sends with `sub_request` ([worker-timers.md](worker-timers.md), designed and not built), for an export that does not go through `access_log` or `ngx_otel_module` | `next`: a record of each call through `access_log` (`mcp_gateway.rb`); a queue of the trajectory that Ruby exports is at `designing` ([worker-timers.md](worker-timers.md), sections 5 and 8) and waits for the promotion of v3 | [Protect an MCP service with nginx](../guides/mcp-gateway.md) |
| <a id="row-streamed-response-guardrails"></a>[Guardrails on streamed responses](#streamed-response-guardrails) | The operator of a gateway in front of model APIs or MCP servers, who must keep some text of a streamed answer (a card number, a refused word) from the client, and learns of it only when the event with that text arrives. | The relay of the stream, the end of the response toward the client, and the close of the connection to the upstream. | For each listed event, before it goes on: whether it passes as it came, gets other data or is left out, whether the text of several events together is refused, and the last events with which the response ends. | On `next`: the SSE event filter with the parameter `change` ([directive](../directives/README.md#the-parameter-change), `event_change.rb`), `Nginx::Filter::Event#json`, and `Nginx::Request#store` for a check across events. The recipes, a mask, a stop at a word and a phrase held back, run against stand-ins (`guides.rb`). A check by an external service for each event is not possible: `Nginx::Async` raises in the filter. A response that is not a stream passes the filter unchecked, so an access handler refuses the request that does not ask for one. Unverified: how each client library takes the last events that the code gives | `next` | [Apply a guardrail to a streamed response](../guides/event-guardrail.md) |
| <a id="row-llm-api-fallback"></a>[Model API fallback](#llm-api-fallback) | The application operator whose provider answers 429, 529 or a 5xx, and who wants endpoint selection and provider keys out of each application. | `proxy_next_upstream` (`http_429`, selected 5xx, `non_idempotent` for a POST), `proxy_next_upstream_tries` and `_timeout`, `error_page 529 = @name` with `proxy_intercept_errors on`, and per location the credential, `Host` and TLS SNI (`proxy_set_header`, `proxy_ssl_server_name`, `proxy_ssl_name`). | The allowlisted endpoints compatible with the request's model, the credential that replaces the client's, whether the request is safe to replay, and the cooldown of a provider after a 429. | Today: routing by the `model` of the body with the credential replaced, and an upstream 529 passed to the client unchanged (`agent_proxy.rb` on `next`). On `next`, the reference proxy sends a request that a provider answered with 529 through `error_page 529 = @fallback` to the fallback provider of its model, with that provider's credential, `Host` and SNI, and `agent_reference.rb` runs it. No test runs a fallback after a 429 or a 5xx, or through `proxy_next_upstream`. The shared dictionary ([`mruby_shared_dict`](../directives/README.md#mruby_shared_dict), `shared_dict.rb` on `next`) can hold the cooldown; no test runs it. An endpoint that sends no response header is given up after [`mruby_upstream_first_byte_timeout`](../directives/README.md#mruby_upstream_first_byte_timeout), and `proxy_next_upstream timeout` sends the request to the next one (`upstream_first_byte_timeout.rb` on `next`); no test runs it with the routing by model. v3: the Ruby balancer API (another credential on each attempt inside one location). | `next`: the fallback after a 529 (`agent_reference.rb`); the fallback after a 429 or a 5xx and the cooldown are at `direction`, written in [LLM fallback, bot policy and semantic cache](#llm-fallback-bot-policy-and-semantic-cache) | [Fall back when a provider is overloaded](../../examples/agent-proxy/README.md#fall-back-when-a-provider-is-overloaded) in `examples/agent-proxy/` |
| <a id="row-ai-crawler-and-bot-control"></a>[Dynamic control of AI crawlers and bots](#ai-crawler-and-bot-control) | The site or API operator whose expensive endpoints AI crawlers load, and who keeps a lighter public representation available under a policy that changes often. | `limit_req` and `limit_conn` classes, `map`, `set_real_ip_from` for trusted proxies, routing to a lightweight endpoint. | The class of a request from its properties (verified client, heuristic bot, ordinary client), the limit class or endpoint for it, and an optional isolated honeypot route. | Today: a key from `mruby_set` for `limit_req` (rate-limit guide), and a deny list read from a file ([access-control guide](../guides/access-control.md)), both run on `next` by `guides.rb`, and the shared dictionary ([`mruby_shared_dict`](../directives/README.md#mruby_shared_dict), `shared_dict.rb` on `next`) for adaptive counters that all workers share; no test runs such a counter. Also on `next`: a lookup of a client's identity in an external HTTP service, with a method, a body and headers of `Nginx::Async::HTTP.sub_request` ([guide](../guides/http-api.md), `sub_request_options.rb`, which looks up a token); no test runs a lookup of a crawler. Also on `next`: the verification of requests that agents sign, with `Nginx::Signature::WebBotAuth` ([signature-verification.md](archive/signature-verification.md) has the design). v3: a list that a worker timer reads again from a service, and Redis as an nginx upstream ([worker-timers.md](worker-timers.md), designed and not built). | `next`: a limit for each agent that signs its requests, with its keys from a stand-in of its URL (`guide_signed_agents.rb`); the classes from other properties, the lightweight endpoint and the honeypot route are at `direction` | [Tell signed agents apart](../guides/signed-agents.md) |
| <a id="row-semantic-cache"></a>[Semantic cache](#semantic-cache) | The operator who pays for repeated similar LLM requests and wants an external cache to answer them without changing the application. | The relay to the original upstream on a miss, a timeout or an uncertain match. | Whether a request may be cached (never a modifying tool call), the partition key (tenant, authorization scope, model, prompt and policy versions), and the lookup before the upstream. | On `next`: `Nginx::Async::HTTP.sub_request` sends the lookup to an HTTP service, with a method, a body and headers ([guide](../guides/http-api.md), `sub_request_options.rb`); no test runs a lookup in a cache. How a response is stored in the cache is not designed yet, and no row of the v3 plan covers storing a response. Also on `next`: `Nginx::Request#body_json` reads the fields of the key from the request body (`body_json.rb`). v3: Redis as an nginx upstream, for a cache whose service speaks its protocol ([worker-timers.md](worker-timers.md), designed and not built). | `direction` | None |
| <a id="row-log-handler-telemetry"></a>[Telemetry from the log handler](#log-handler-telemetry) | The team that wants status, latency, routing decisions and token usage in a collector, without sending prompts or credentials and without stalling a worker. | `access_log` and its variables; traces through `ngx_otel_module` by configuration. | Which fields to record, the sampling, and the events queued per worker. | Today: a log handler, which cannot wait, as in the trajectory row. On `next` it runs before `access_log` (`log_before_access_log.rb`), and it can assign a variable that `mruby_variable` declares (`log_before_access_log.rb` has a log handler do it, `mruby_variable.rb` other handlers). A blocking client in an operator's script (mruby-socket of the default build) stalls its worker (AGENTS.md, "Design principles"). On `next`, the SSE event filter reads the usage of a stream (`event_filter.rb`), and in [the observability guide](../guides/observability.md) a log handler puts that usage and the model that answered into variables that `ngx_otel_module` sends as attributes of the request's span, named as the OpenTelemetry semantic conventions for generative AI (v0.1.0) name them; `guide_observability.rb` checks the span that an OTLP receiver gets, in one cell of the full build matrix ("OpenTelemetry" in `docs/test/README.md`). v3: worker timers that send with `sub_request`, for events that Ruby queues and sends itself ([worker-timers.md](worker-timers.md), designed and not built). | `next`: the export through `ngx_otel_module` (`guide_observability.rb`); the export of events that Ruby queues is at `designing` ([worker-timers.md](worker-timers.md), sections 5 and 8) and waits for the promotion of v3 | [Trace requests with OpenTelemetry](../guides/observability.md) |

Each use below has a heading, which the links of the plan and the queue point at, and names the section with its design. The guides of the site link the `<a id="row-...">` in the first cell of each row of the table above, where the features and the status are.

### MCP tool authorization

MCP tool authorization and tenant validation: status `next`; the recipe is in [Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md), and the design in [Tool authorization and tenant validation](#tool-authorization-and-tenant-validation).

### MCP burst control

Loop and burst protection for agents: status `next`; the recipe is in [Protect an MCP service with nginx](../guides/mcp-gateway.md), and the design in [Loop and burst protection](#loop-and-burst-protection).

### MCP tool profiles

Client-specific tool profiles: status `next`; the recipe is in [Show each MCP client its own tools](../guides/mcp-tool-profiles.md), and the design in [Client-specific tool profiles](#client-specific-tool-profiles).

### MCP progressive retrieval

Progressive document retrieval: status `designing`; the design is in [Progressive document retrieval](#progressive-document-retrieval).

### MCP next-step guidance

Next-step guidance on empty results and errors: status `direction`; the design is in [Recovery guidance](#recovery-guidance).

### MCP trajectory logging

Asynchronous logging of interaction trajectories: status `next`; the recipe, a record without the values of the arguments, is in [Protect an MCP service with nginx](../guides/mcp-gateway.md), and the design in [Interaction trajectories](#interaction-trajectories).

### Streamed response guardrails

Guardrails on streamed responses: status `next`; the recipes are in [Apply a guardrail to a streamed response](../guides/event-guardrail.md), and the design in [Guardrails on a stream](#guardrails-on-a-stream).

<a id="llm-api-fallback"></a>

### Model API fallback

Model API fallback: status `next`, for the fallback after a 529 that the reference proxy in [`examples/agent-proxy/`](../../examples/agent-proxy/README.md#fall-back-when-a-provider-is-overloaded) runs; the design of the rest is in [LLM fallback, bot policy and semantic cache](#llm-fallback-bot-policy-and-semantic-cache).

### AI crawler and bot control

Dynamic control of AI crawlers and bots: status `next`, for the limit of each agent that signs its requests ([Tell signed agents apart](../guides/signed-agents.md)); the design of the rest is in [LLM fallback, bot policy and semantic cache](#llm-fallback-bot-policy-and-semantic-cache).

### Semantic cache

Semantic cache: status `direction`; the design is in [LLM fallback, bot policy and semantic cache](#llm-fallback-bot-policy-and-semantic-cache).

### Log handler telemetry

Telemetry from the log handler: status `next`, for the export through `ngx_otel_module` that [the observability guide](../guides/observability.md) shows; the design of events that Ruby queues is in [Interaction trajectories](#interaction-trajectories).

## Protecting MCP services

### Tool authorization and tenant validation

For `tools/call`, a verified principal and tenant select an allowed tool set.
Validate method, tool name and the relationship of tenant-bearing arguments to
that context. A backend must still enforce object-level authorization; the
proxy's coarse rejection is not a substitute. Header/body disagreement, an
unknown tool, malformed arguments or an unavailable authorization dependency
must fail closed under a defined protocol-correct response.

The first recipe uses two tenants and read/write mock tools. A read-only
agent is denied a write tool, and a caller cannot switch tenants in arguments.
The permitted call reaches only its allowlisted backend, once.

The recipe runs in `test/t/cases/mcp_tool_authorization.rb`, with the parts of
part B of [mcp-gateway.md](archive/mcp-gateway.md) in the gem `Nginx::MCP` of
the default build of `next`: they check the MCP headers against the JSON-RPC
body, answer refusals as MCP revision 2026-07-28 asks, decide `tools/call`
from a set of tools per principal, tenant or profile that the operator gives,
check the argument and the header that carry the tenant, and refuse a tool
whose definition changed in the answer of `tools/list`.
[Authorize MCP tools per tenant](../guides/mcp-tool-authorization.md) is the
guide. The operator's script states the policy; the backend still enforces
object-level authorization. The proposal also lists what the parts leave out
(an OAuth server, the validation of a JWT, sessions of the older revisions,
combining servers).

### Loop and burst protection

Bound request rate, concurrent calls, body size and permitted work classes.
Use nginx's shared counters with nonempty tenant/principal keys; worker-local Ruby
globals do not implement a shared quota. Classification chooses configured limits,
not an already-existing per-request arbitrary rate setter. Distinguish a short
call from a long stream and a resource limit from a provider's rate-limit response.

When the gateway rejects work, preserve HTTP/MCP error semantics for the negotiated
version and provide only truthful retry guidance. It cannot recognize every
semantic loop from request frequency, and repeated legitimate reads must not be
silently blocked as errors. Test dry-run classification and ordinary-client false
positives before an enforcement recipe is presented as usable.

## Adapting MCP interfaces

### Client-specific tool profiles

A deployment may offer a granular set of search/read tools to one client and a
`search`/`fetch` profile to another, backed by the same domain service. Select a
configured profile explicitly; do not assume every client has
one permanent contract. The profile must define both `tools/list` schemas and
`tools/call` behavior. Hiding a tool in discovery is not authorization.

[The first recipe](../guides/mcp-tool-profiles.md) gives out the seven tools of
one stand-in service in two profiles, and `test/t/cases/mcp_tool_profiles.rb`
runs it. What it decides, and why:

- **One policy for the list and the calls.** The gateway selects the tools of
  `tools/list` and refuses a `tools/call` with the same `Nginx::MCP::Policy`, so
  the two cannot disagree. The definitions of the tools stay those of the
  service.
- **The route or the token chooses the profile.** The tools may differ by the
  authorization of the request, and must not differ by the connection (MCP
  tools, 2026-07-28). At `/mcp`, the claim `client_id` of the verified token
  decides. Each route of a profile is a resource of its own: the gateway accepts
  only a token whose audience is that endpoint, so a client that `/mcp` limits
  cannot change its profile by another route, unless the authorization server
  gives it a token for that route.
- **A request without a profile is refused.** An unknown client gets 403, an
  unknown route 404, and nothing reaches the service.
- **The gateway asks for the list and answers itself.** The handler has the
  whole answer of the service before the client gets a byte, whether it is of
  known length, chunked or an SSE stream. It answers in JSON, and with 502 when
  it cannot read the answer. A 401 or 403 of the service goes on with its
  `WWW-Authenticate`, whatever its body is, because the client needs the
  challenge to ask for another token or scope. An answer above the limit ends the
  request without a response, because nginx ends it before the handler goes on.
- **The cache is in front of the selection.** It keeps the whole list as the
  `cacheScope` of the service allows, once for a public one, and the gateway
  selects the tools for each request, so no client gets the tools of another
  from the cache. The list goes to the client as `private`.
- **Only the methods that the gateway knows.** It answers `server/discover`
  itself, because the instructions of the service can name tools of other
  profiles, and refuses every method other than `tools/list` and `tools/call`,
  and a request of another revision of MCP than 2026-07-28.
- **The checks of the transport are in the gateway.** It answers
  `server/discover` and a cached list without the service, so it refuses itself
  what the transport asks a server to refuse: a web page of an origin that the
  rules do not name, another HTTP method than POST, and a request without an
  `id`.
- **The rules belong to the server block.** nginx makes them when it reads its
  configuration and keeps them under the URL of the endpoint, and the script has
  no setting. Several gateways in one `http` block then keep apart, and nginx
  refuses a configuration that has two rules for one URL.

Mapping a profile's names, arguments and results is the job of the profile's
backend MCP server; the gateway would route to it and enforce its policy. No
recipe runs that yet.

### Progressive document retrieval

A client may request a bounded passage first and continue when more context is
needed. The domain service owns passage boundaries, document ID, version,
provenance, offsets and the opaque continuation token. The gateway may enforce
response/request budgets or select that retrieval profile; it must not truncate
raw JSON or SSE, invent tokens, or turn an incomplete source into a complete one.

Validate continuation ownership and expiry, preserve the source version across
chunks, and tell the client when a version change requires a fresh retrieval.
The mock must reconstruct the original document exactly, expose completion, and
reject a token from another tenant. Measure both time to first useful passage and
additional calls; smaller responses are not automatically better research.

## Guiding and observing MCP use

### Recovery guidance

A backend can return typed empty, unsupported, partial or temporarily unavailable
results with concrete next steps. The backend MCP server of a profile may expose those signals in
the client's expected shape. It must not turn a permission failure into "no
results", a timeout into "not found", or invent a successful search from an error.
Domain-specific suggestions come from the service, not untrusted document text.
Keep tool errors distinct from JSON-RPC protocol errors.

Test that clients can distinguish these states and that suggestions preserve the
original query's meaning and do not encourage infinite retry. Preserve provenance
and retrieval completeness. Whether guidance actually improves an investigation
requires client-level evaluation; passing a JSON schema is not evidence of that.

### Interaction trajectories

Observe the sequence of method/tool, profile, outcome, duration and correlation ID
without collecting raw queries, documents, arguments, tokens or provider keys by
default. A deployment-specific opt-in policy must define any richer collection.
A correlation ID for observation is not an MCP protocol session: revision
2026-07-28 has no protocol sessions, while clients of the revisions 2025-03-26
to 2025-11-25 still send `Mcp-Session-Id`, and the gateway decides what it
does with that header. Cross-request linkage needs a documented,
validated mechanism with bounded retention, not a fabricated session identifier.

The current log handler cannot wait for network I/O. It puts its events into a
bounded queue, and a worker timer sends them
([worker-timers.md](worker-timers.md), sections 3 and 5, for the counters of lost
events, the reload, the shutdown and the delivery). Durable audit requirements may
need a separate service and admission policy. Do not claim exactly-once export.

## Guardrails on a stream

A provider or an MCP server sends its answer event by event, and the client
shows each piece as it comes. A check at the end of the answer is too late, so
the gateway checks each event before it goes on:

- The check is Ruby code of the operator, and its decision is about whole
  events: pass, change, leave out, or end the response. nginx keeps the
  transport: it frames the events, ends the response and closes the connection
  to the upstream ([sse-event-edit.md](archive/sse-event-edit.md)).
- What the filter cannot check does not pass by default. A failure of the check
  is visible to the client, as 502, as a closed connection or as an incomplete
  response, and in the log.
- How a stream ends for its reader (a `finish_reason`, a terminal event, a
  JSON-RPC response) belongs to the API, so the code gives the last events. The
  C code knows no API.
- A guardrail service of its own (a classifier, for example) is asked about the
  request before it goes upstream, with
  [`Nginx::Async::HTTP.sub_request`](../guides/http-api.md). Asking one for the
  events of an answer needs a filter that can wait, and is not designed.

## LLM fallback, bot policy and semantic cache

- **Fallback:** select compatible endpoints before response bytes reach the
  client. `proxy_next_upstream` supports 429 and selected 5xx, not all 5xx, and
  passes a POST on only with `non_idempotent`, which is the replay decision;
  529 uses a named `error_page` location. Bound retries and elapsed time, require
  replay-safe work and a replayable body, and separate local admission rejection
  from upstream failure. Preserve provider cooldown signals. Each destination owns
  its credentials, Host and SNI; clear incompatible authentication headers.
  Per-attempt header reconstruction in one location depends on the planned
  balancer. No replay after a partial stream or automatic duplication of tool
  side effects. Compatible model and wire format are required; no translation.
- **Bot policy:** combine bounded heuristics with verified identities where
  available, choose configured rate/connection classes or a published lightweight
  endpoint. User-Agent is not proof; trust forwarding headers only from configured
  proxies. Optional honeypots are isolated, bounded and contain no private data;
  they cannot trigger outbound actions. Measure false positives.
- **Semantic cache:** an external service owns embedding, similarity and entries.
  Lookup happens before generation, in a handler that calls the service with
  `Nginx::Async::HTTP.sub_request`, not in log phase. Partition by tenant, authorization scope, model, prompt and
  policy versions; define TTL, invalidation, maximum lookup time and cache-outage
  fallback. Never cache modifying tool calls. Evaluate false matches against
  domain-specific correctness criteria, not hit rate alone.

## Delivery and acceptance

First preserve current correctness. Then add
mock recipes alongside the existing agent-proxy work, one policy boundary at a
time. These are the directions of the work; detailed API shapes, compatibility
profiles and release placement remain under design. A later implementation PR
must resolve them and update the corresponding status, not silently promote this
proposal to a shipped contract.

Every recipe must pass the following before it is advertised as verified:

- Explicit protocol/API versions and local mocks, plus a separate real-client
  compatibility result where claimed. For MCP, Streamable HTTP of 2026-07-28, the
  Streamable HTTP revisions 2025-03-26 to 2025-11-25 (with `Mcp-Session-Id`, the
  GET stream and `Last-Event-ID`) and legacy HTTP+SSE are distinct cases, including Origin, token audience, cancellation,
  discovery and required error headers. No unconditional retry of `tools/call`.
- Allow/deny, cross-tenant access, malformed and oversized input, timeout,
  disconnect, unavailable dependencies, reload and shutdown. Side effects happen
  at most as often as the documented replay contract permits.
- No raw payloads or credentials in default telemetry, bounded queue and cache
  failure behavior, visible loss accounting, and preserved document provenance.
- Functional assertions on actual responses, plus perf/soak comparisons required
  by AGENTS.md. Record instructions per request, throughput, p95 latency, memory
  per open stream, Ruby calls and queue pressure. Do not add Ruby work for every
  byte or event unless its bounded need and measured cost justify it.
- Client-level experiments compare task success, correct recovery, unnecessary
  calls and source completeness. No security, quality or speed superiority claim
  follows from implementing a hook alone.

## Sources and current evidence

- [MCP transport, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- Read on 2026-12-20, for [mcp-gateway.md](archive/mcp-gateway.md) and item 20 of
  section 7 of the plan:
  [MCP Streamable HTTP, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
  (the headers `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*`, their check
  against the body, the error -32020);
  [MCP schema, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  (the error -32022);
  [MCP authorization server discovery, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
  (`resource_metadata` and the well-known URIs);
  [MCP tools, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
  (the tool definition, and when the set of tools may change);
  [Zuplo, rug pulls of remote MCP servers (2026-06-16)](https://zuplo.com/blog/remote-mcp-server-rug-pull)
  (Zuplo's MCP gateway does not pin tool definitions today);
  [Kong AI MCP OAuth2](https://developer.konghq.com/plugins/ai-mcp-oauth2/)
  (token validation by introspection or JWKS)
- Read on 2026-12-23, for the recipe of the tool profiles, in revision 2026-07-28:
  [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
  (the list may vary by the authorization of the request and not by the
  connection, its order, the error for an unknown tool);
  [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
  (an answer in JSON or in an SSE stream, the statuses of the errors, the
  validation of `Origin`, 405 for GET and DELETE, a message without an `id`);
  [MCP caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)
  (`ttlMs`, and `cacheScope` `private` for a filtered list);
  [MCP pagination](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/pagination)
  (opaque cursors, and a page without an entry);
  [MCP subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)
  (how a client learns that the tools changed);
  [MCP discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
  (the result of `server/discover`);
  [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  (401 for an invalid token, the challenge of an insufficient scope), its
  [client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
  and [security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
  (what a `client_id` is, and what it does not prove);
  [the MCP schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/schema/2026-07-28/schema.ts)
  (`ttlMs` and `cacheScope` in a list of tools)
- [nginx retry rules](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream)
  and [request buffering](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering)
- [nginx request limiting](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html)
- [Current async phase checks](../../src/http/ngx_http_mruby_async.c) and
  [log-phase regression](../../test/t/cases/async_sleep_in_log.rb)
- [Current agent-proxy tests](../../test/t/cases/agent_proxy.rb) and
  [rate-limit guide](../guides/rate-limit.md)
