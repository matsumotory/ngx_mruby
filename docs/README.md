# Documentation

<a id="documents"></a>

Install ngx_mruby and write nginx request handlers in Ruby. These guides cover the
**v3 development branch `next`**. For stable releases, see the [v2 documentation](https://ngx.mruby.org/v2/).

## Try a working example

- [Set the rules of an AI gateway in one Ruby file](../examples/gateway/README.md). An image and one file: change where a model goes, refuse a key over its token limit, and choose the MCP tools of a client.
- [Try model routing in Docker](../examples/start/README.md#model-routing). Change the Ruby mapping and resend a request to see which upstream receives it.
- [Install ngx_mruby in your nginx build](install/README.md). Check the requirements and choose a build method.

## Proxy model API requests

- [Run the proxy and check token usage](guides/agent-proxy.md)
- [Read the routing and budget configuration](guides/proxy-examples.md)
- [Read token counts from streamed responses](guides/event-filter.md)
- [Trace requests with OpenTelemetry](guides/observability.md)

## Add a policy to your application

### Connections and access control

- [Deny requests by client address](guides/access-control.md)
- [Limit requests per API key](guides/rate-limit.md)
- [Tell signed agents apart](guides/signed-agents.md): a limit for each crawler or agent that signs its requests (since v3.0.0-rc.5)
- [Check the client before proxying a TCP connection](guides/tcp.md)
- [Choose a TLS certificate by server name](guides/certificate-lookup.md)

### Request routing

- [Choose a backend for HTTP requests](guides/routing.md)
- [Route requests with pattern matching in mruby 4.1](guides/pattern-matching.md)
- [Set headers for the upstream](guides/upstream-headers.md)
- [Extract one value from a JSON body](guides/body-json.md)
- [Log the tenant and plan for each request](guides/access-log.md)

### Response handling

- [Set a deadline for the first byte](guides/first-byte-deadline.md)
- [Build a response from a subrequest](guides/subrequest.md)
- [Call an HTTP API from a handler](guides/http-api.md) (since v3.0.0-rc.5)
- [Apply a guardrail to a streamed response](guides/event-guardrail.md) (since v3.0.0-rc.5)
- [Change the response body with a filter](guides/body-filter.md)
- [Read a whole response body](guides/body-reader.md) (since v3.0.0-rc.1)

### MCP services

- [Protect an MCP service with nginx](guides/mcp-gateway.md): header checks, limits, a cache of `tools/list` and logs (since v3.0.0-rc.4)
- [Authorize MCP tools per tenant](guides/mcp-tool-authorization.md): the tools of each profile, the tenant check and the pinning of `tools/list` in front of MCP servers (since v3.0.0-rc.4)
- [Show each MCP client its own tools](guides/mcp-tool-profiles.md): the list of tools and the calls of each profile of one MCP service, chosen by the route or by the access token (since v3.0.0-rc.5)
- [Verify access tokens in nginx](guides/verify-tokens.md): the signature, the issuer and the audience of a JWT, checked in an access handler with the public keys of the issuer from a file or from its URL (since v3.0.0-rc.5)

## Look up an API or build option

- [Directives](directives/README.md): where nginx calls Ruby and how to configure it.
- [Ruby classes and methods](class_and_method/README.md): the API available to handlers.
- [Build reference](reference/build.md): compile options and bundled gems.
- [Glossary](glossary.md) of model APIs, agents and protocols.
- [llms.txt](https://ngx.mruby.org/llms.txt) and [the index in JSON](https://ngx.mruby.org/docs-index.json): every page of this version as Markdown.

## Understand the request lifecycle

- [Request phases](concepts/request-phases.md): the order of handlers.
- [Filters](concepts/filters.md): headers, body chunks and their constraints.
- [Waiting without blocking](concepts/async.md): yielding work to nginx.
- [Lifetimes](concepts/lifetimes.md): request-owned and shared worker state.

## Operate and upgrade

- [Release notes](releases/README.md): read behavior changes before upgrading.
- [Releases on GitHub](https://github.com/matsumotory/ngx_mruby/releases): the tag and the source of each version.
- [Upgrading](install/README.md#upgrading): replace the module, restart nginx
  and check the version that runs.
- [Migration from v2](migration/README.md): changes required for v3.
- [Trust boundary](security/trust-boundary.md): what the module and each script must validate.
- [Security policy](../SECURITY.md): supported releases and private vulnerability reporting.

## Explore planned features

- [Plans for the AI gateway and site access control](guides/edge-control.md)

## Contribute or follow development

- [Contributing](../CONTRIBUTING.md): scope, review and contribution steps.
- [Testing](test/README.md): the test suites and how to run them.
- [CI runs of `next`](https://github.com/matsumotory/ngx_mruby/actions/workflows/test.yml?query=branch%3Anext): the state of the development branch.
- [Development procedure](DEVELOPMENT.md): branch workflow and shared handoffs.
- [Current work](HANDOFF.md): the heads, the open pull requests, and the work that is ready to start or waits.
- [Branch strategy](../README.md#branch-strategy): maintenance and development lines.
- [Other use cases](use_case/README.md): additional examples, with their context.

## License

ngx_mruby is distributed under the [MIT License](../MITL).
