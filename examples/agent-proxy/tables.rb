# The tables of the reference agent proxy (README.md in this folder): the
# client keys, the models and the providers that proxy.rb looks up. nginx
# runs this file in each worker when the worker starts (mruby_init_worker in
# nginx.conf). The keys and credentials are public demonstration values: do
# not use them for a service that others can reach.
module AgentProxy
  # The counters of a key start again this many seconds after its first
  # charge. A key whose budget is used up gets 429 with this retry-after.
  BUDGET_PERIOD = 3600

  # Client key => the id of the client in the counters and the log, the
  # models it may use, and its budgets for BUDGET_PERIOD: tokens (every
  # input token counts, cache reads included, and every output token), and
  # money in millionths of a US dollar. Both budgets count the requests of
  # both APIs. The budgets of team are above what the README and the load
  # tests of the repository use. A key may also have credentials: provider
  # => the credential that the proxy sends to that provider for this key in
  # place of the provider's own, as a project key for each member of the
  # organization (OpenAI asks for one); trial has its own for provider b.
  KEYS = {
    'local-key-team' => { 'id' => 'team', 'models' => %w[mock-claude-large mock-claude-small mock-gpt],
                          'tokens' => 1_000_000_000, 'micro_usd' => 10_000_000_000 },
    'local-key-trial' => { 'id' => 'trial', 'models' => %w[mock-claude-small mock-gpt],
                           'tokens' => 200, 'micro_usd' => 1_000_000,
                           'credentials' => { 'b' => { 'authorization' => 'Bearer local-upstream-b-trial' } } }
  }

  # Model => the path of its API, its provider, and the provider that gets
  # the request when the first answers 529 (c, which takes the Messages
  # API only, for every model of /v1/messages); its prices; and the fields
  # of GET /v1/models. Claude Code lists a model from the gateway only when
  # its id contains "claude".
  #
  # The prices are in millionths of a dollar per million tokens: $0.30 per
  # million tokens is 300_000, the cache-read price of mock-claude-large.
  # input is the price of the input tokens that the cache does not hold;
  # cache_write that of the tokens written to the cache for the shorter
  # lifetime (5 minutes in the Messages API, 30 minutes in the Responses
  # API), cache_write_long for the longer one (1 hour, 12 hours);
  # cache_read that of the tokens read from it; output that of the output
  # tokens. One price for each kind: a price that depends on the length of
  # the prompt or on the processing tier is not expressed.
  MODELS = {
    'mock-claude-large' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
                             'prices' => { 'input' => 3_000_000, 'output' => 15_000_000, 'cache_write' => 3_750_000,
                                           'cache_write_long' => 6_000_000, 'cache_read' => 300_000 },
                             'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-claude-small' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'c',
                             'prices' => { 'input' => 1_000_000, 'output' => 5_000_000, 'cache_write' => 1_250_000,
                                           'cache_write_long' => 2_000_000, 'cache_read' => 100_000 },
                             'display_name' => 'Mock Claude Small', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-gpt' => { 'api' => '/v1/responses', 'provider' => 'b',
                    'prices' => { 'input' => 2_000_000, 'output' => 8_000_000, 'cache_write' => 2_500_000,
                                  'cache_write_long' => 5_000_000, 'cache_read' => 200_000 },
                    'display_name' => 'Mock GPT', 'created_at' => '2026-12-01T00:00:00Z' }
  }

  # Provider => the upstream block of nginx.conf (with the scheme), the
  # Host and TLS server name that it gets, and the credential that the
  # proxy sends in place of the client's: in x-api-key, as the Anthropic
  # API reads it, or in Authorization, as the OpenAI API reads it. a and c
  # take the Messages API, b the Responses API.
  PROVIDERS = {
    'a' => { 'upstream' => 'http://provider_a', 'host' => 'provider-a.test', 'x-api-key' => 'local-upstream-a' },
    'b' => { 'upstream' => 'http://provider_b', 'host' => 'provider-b.test',
             'authorization' => 'Bearer local-upstream-b' },
    'c' => { 'upstream' => 'http://provider_c', 'host' => 'provider-c.test', 'x-api-key' => 'local-upstream-c' }
  }

  # A model without all five prices stops the worker when it starts, with
  # this message in the error log, instead of letting its requests through
  # uncharged. A tables.rb of 3.0.0-beta.1 (input_price and output_price)
  # has no such check: AgentProxy.admit then answers its models with 500.
  PRICE_KEYS = %w[input output cache_write cache_write_long cache_read]
  MODELS.each do |id, model|
    raise "#{id}: 'prices' needs #{PRICE_KEYS.join(', ')}" unless PRICE_KEYS.all? { |k| (model['prices'] || {})[k] }
  end
end
