# AI gateway and site access control

[The glossary](../glossary.md) defines the terms for models, agents, their
traffic and the AI gateway.

**Planned v3 uses, not ready-made integrations.** ngx_mruby can put Ruby
policy inside nginx without moving the byte relay into an application. The
[working model API relay](agent-proxy.md) already checks client keys, selects models
and relays streams on `next`. The uses below extend the AI gateway in front
of model APIs and MCP servers, and separately control requests arriving at a
website from AI crawlers and agents. They also cover log-handler telemetry.
They are not completed integrations or a promise that every part ships in v3.0.0.

## MCP access policy

When an end user calls MCP tools from an AI application, this configuration
would restrict the operations and data that user can access.

The MCP server operator would place ngx_mruby between the AI application and
the MCP server. The MCP gateway would check the authenticated user against the MCP tool
name and arguments in `tools/call` before forwarding to a configured service.
It would reject updates from a search-only user or requests for documents
outside that user's access scope. The MCP server would still enforce data access.

Identity validation and MCP tool authorization are separate. Validate token issuer,
audience and scope with the resource server's authorization machinery; Ruby uses
the validated identity, not a self-declared agent ID. Include the verified user
identity and the permitted data scope in policy and accounting keys; in a
service that separates data by user group, that scope also includes the group
whose data the user is allowed to access. Check routing metadata
against the JSON-RPC body, and preserve the service's discovery contract,
errors and cancellation behavior.
An MCP gateway is not automatically an OAuth server or an MCP tool-discovery
aggregator.

[Protect an MCP service with nginx](mcp-gateway.md) runs the first recipes
for Streamable HTTP of 2026-07-28: the check of the headers against the
body, a limit per principal and tool, the refusal of repeated calls, a
cache of `tools/list` and a record without the values of the arguments.
[Authorize MCP tools per tenant](mcp-tool-authorization.md) runs the recipe
of MCP tool authorization in front of the servers of two tenants: the tools
that each profile may call, the refusal of a request that names another
tenant, the stop of a tool whose definition changed in the answer of
`tools/list`, and the gateway's own token toward each server. Three transports need distinct compatibility tests: Streamable HTTP
of 2026-07-28, the Streamable HTTP revisions 2025-03-26 to 2025-11-25 (with
`Mcp-Session-Id`, a GET stream and `Last-Event-ID`), and the older HTTP+SSE.
Do not retry a modifying MCP tool call or forward a token to a different audience.

Also bound call bursts, concurrent streams and payload size with nginx limits.
A configured profile can return protocol-correct retry guidance without deciding
whether the agent has completed its investigation. Rate signals alone do not identify
a semantic loop; test legitimate repeated reads before enforcing a heuristic.

The ledger rows [MCP tool authorization and tenant validation](../proposals/edge-control.md#row-mcp-tool-authorization) and [Loop and burst protection for agents](../proposals/edge-control.md#row-mcp-burst-control) list the features these uses need and their status.

### Adapt the interface, not the domain

One service can offer specialized MCP tools to one AI application and a
`search`/`fetch` entry to another.
[Show each MCP client its own tools](mcp-tool-profiles.md) runs the first recipe:
the gateway lists only the tools of the client's profile and refuses the calls of
the others, and the route or the verified access token chooses the profile. A
profile that changes the names, the arguments or the results of a tool would route
to a versioned backend MCP server of its own; no recipe shows that yet. Hiding an
MCP tool is not access control, so the calls are checked as well.

Progressive document retrieval would let an agent read a bounded passage and
ask for more through MCP tools. The backend owns source IDs, versions, offsets and continuation tokens.
The MCP gateway may select that profile or enforce budgets, but must not cut JSON/SSE
or invent a continuation. The AI application must know when the source is incomplete.

The ledger rows [Client-specific tool profiles](../proposals/edge-control.md#row-mcp-tool-profiles) and [Progressive document retrieval](../proposals/edge-control.md#row-mcp-progressive-retrieval) list the features these uses need and their status.

### Guide and observe the next step

Typed empty, partial and failed results can carry truthful recovery guidance.
Preserve the distinction between no matches, permission denial and unavailable
data. Domain suggestions belong to the service; an MCP gateway must not change query
meaning or promote text from an untrusted document into instructions.

Observe MCP tool sequences through minimal outcome metadata and bounded retention,
not raw queries or documents by default. Correlation is an observability contract,
not an MCP session. Non-blocking export needs the planned queue described below.

Search and reading MCP tools would return both source material and guidance
for further exploration. The agent in the user's usual AI application would
use those responses to choose its next search, read more or stop. This
interaction would support Agentic RAG as models and AI applications evolve,
without adding another agent orchestration engine to the MCP gateway.

The ledger rows [Next-step guidance on empty results and errors](../proposals/edge-control.md#row-mcp-next-step-guidance) and [Asynchronous logging of interaction trajectories](../proposals/edge-control.md#row-mcp-trajectory-logging) list the features these uses need and their status.

<a id="llm-fallback-policy"></a>

## Model API fallback policy

An application operator wants to keep endpoint selection and provider keys out
of each app. The proposed policy selects an allowlisted fallback for an upstream
429 or selected 5xx response, before any response reaches the client. It must
also decide when to stop and return the original error. A local concurrency
limit is not a provider failure and must not trigger another upstream attempt.

nginx supplies `proxy_next_upstream` and named `error_page` locations. Their
retry rules are not a complete cross-provider policy. nginx passes a POST to the
next server only when `proxy_next_upstream` also lists `non_idempotent`, and
listing it is the replay decision of this section. POST replay can duplicate
work and charges; bound attempts and total time, respect provider cooldowns,
and require a replay-safe operation and a replayable body. Never restart a
stream after bytes have reached the client. A reset after streaming begins is
reported as an interrupted response, not hidden by concatenating a second one.

Each destination needs its own credentials, Host and TLS SNI. Compatible API
paths, model capabilities and body formats are prerequisites: replacing a key
does not convert Messages to Responses. Rebuilding headers for each peer attempt
inside one location needs the planned balancer API. The
[reference proxy](agent-proxy.md#implemented-on-next-the-reference-proxy)
gives each provider its own credential, Host and SNI, and sends a 529 to
another provider through a named location instead.

The ledger row [Model API fallback](../proposals/edge-control.md#row-llm-api-fallback) lists the features this use needs and its status.

## AI crawler traffic policy

A site or API operator wants to protect an expensive endpoint while keeping a
lighter public representation available. Ruby can combine request properties
with configured rules; nginx applies request-rate and concurrency limits or
routes to a separate text endpoint. A changing policy belongs at this edge when
copying it into every application would be harder to maintain.

User-Agent, IP and payload shape are signals, not proof of identity or intent.
Only trust forwarded addresses from configured proxies. Bound body inspection
and avoid a full parse of an arbitrary upload. Distinguish independently checked
identities and verified request signatures from heuristic classifications as AI
crawlers, training crawlers or AI scrapers. Verification of identity does not
itself authorize access.
The part with signatures runs today:
[Tell signed agents apart](signed-agents.md) verifies the signature of an agent
and gives each agent a limit of its own; its test uses a stand-in for the agent.
Return an explicit rejection or an intentionally published lightweight
representation. Test false positives with ordinary clients.

A honeypot is an optional isolated route, not a default punishment or a claim of
bot detection. It must not expose private data, trigger outbound work or consume
unbounded resources. A counter that all workers share, and that a reload keeps,
can live in a [shared dictionary](../directives/README.md#mruby_shared_dict) of
one host; no test runs an adaptive policy on it yet, and it is not a
distributed quota service.

The ledger row [Dynamic control of AI crawlers and bots](../proposals/edge-control.md#row-ai-crawler-and-bot-control) lists the features this use needs and its status.

## Guardrails on streamed responses

A gateway that must not let some text reach the client has to act before the
event with that text goes on. This part runs today:
[Apply a guardrail to a streamed response](event-guardrail.md) masks a card
number in the stream of an MCP server, ends the answer of a model API at a
refused word, and holds text back until a phrase is ruled out; its tests use
stand-ins for the services. The Ruby code decides by itself: it cannot ask an
external guardrail for each event. A handler can ask one about the request,
before the request goes upstream.

The ledger row [Guardrails on streamed responses](../proposals/edge-control.md#row-streamed-response-guardrails) lists the features this use needs and its status.

## Cache and telemetry hooks

A team wants to observe request status, latency and routing decisions without
sending prompts or credentials to a collector. Today's log handler can record
request metadata. It cannot wait for a network response: `Nginx::Async` is
rejected in the log phase, and a blocking client stalls the worker.

What runs today sends a trace without network work in Ruby.
[Trace requests with OpenTelemetry](observability.md) has the SSE event filter
read the usage of a streamed answer and a log handler put it into variables
that `ngx_otel_module` sends as attributes of the request's span; a test checks
the span that a collector gets.

Events that Ruby collects and sends itself are
[designed and not built](../proposals/worker-timers.md): the log handler puts them
into a bounded queue of its worker, and a timer of the worker sends the queue to
an HTTP collector while the worker serves its requests. The design says what
happens when the queue is full, at a reload and a shutdown, and when the collector
fails: lost events are counted, except after a crash of the worker, and no
response waits for the collector. An event can arrive twice, so an audit trail
that requires durable delivery needs a separate explicit contract.

Semantic caching is a separate request-time decision, not a log-phase feature.
An external service owns embedding, similarity search and cached answers; the
AI gateway may consult it from a handler before the request goes upstream,
[with a method, a body and headers](http-api.md); no test runs such a lookup yet. Partition by the
user or group whose data is accessible, authorization scope, model, prompt
version and policy version, and define expiry and invalidation. On a timeout
or an uncertain match, use the original upstream. Do not cache MCP tool side effects or
claim that similar prompts have equivalent answers without domain-specific tests.

The ledger rows [Telemetry from the log handler](../proposals/edge-control.md#row-log-handler-telemetry) and [Semantic cache](../proposals/edge-control.md#row-semantic-cache) list the features these uses need and their status.

## Design and verification

The [v3 edge-control proposal](../proposals/edge-control.md) records dependencies,
failure behavior and acceptance tests. It extends the existing agent-proxy plan
without adding a second relay engine, embedding runtime or generic API converter.
Mock recipes, interoperability tests and measurements must land before these
uses are described as verified. Start today with the
[local model-routing trial](../../examples/start/README.md#model-routing).

[The use-case ledger](../proposals/edge-control.md#use-cases-and-the-features-they-need) lists every use
with the features it needs and its status.
