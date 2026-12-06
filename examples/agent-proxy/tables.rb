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
  # models it may use, and its budgets for BUDGET_PERIOD: tokens, and money
  # in millionths of a US dollar. The budgets of team are above what the
  # README and the load tests of the repository use.
  KEYS = {
    'local-key-team' => { 'id' => 'team', 'models' => %w[mock-claude-large mock-claude-small mock-gpt],
                          'tokens' => 1_000_000_000, 'micro_usd' => 10_000_000_000 },
    'local-key-trial' => { 'id' => 'trial', 'models' => %w[mock-claude-small],
                           'tokens' => 200, 'micro_usd' => 1_000_000 }
  }

  # Model => the path of its API, its provider, and the provider that gets
  # the request when the first answers 529 (every model of /v1/messages
  # names one); the price of a token in millionths of a dollar; and the
  # fields of GET /v1/models. Claude Code lists a model from the gateway
  # only when its id contains "claude".
  MODELS = {
    'mock-claude-large' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'b',
                             'input_price' => 3, 'output_price' => 15,
                             'display_name' => 'Mock Claude Large', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-claude-small' => { 'api' => '/v1/messages', 'provider' => 'a', 'fallback' => 'b',
                             'input_price' => 1, 'output_price' => 5,
                             'display_name' => 'Mock Claude Small', 'created_at' => '2026-12-01T00:00:00Z' },
    'mock-gpt' => { 'api' => '/v1/responses', 'provider' => 'b',
                    'input_price' => 2, 'output_price' => 8,
                    'display_name' => 'Mock GPT', 'created_at' => '2026-12-01T00:00:00Z' }
  }

  # Provider => the upstream block of nginx.conf (with the scheme), the
  # Host and TLS server name that it gets, and the credential that the
  # proxy sends in place of the client's: in x-api-key, as the Anthropic
  # API reads it, or in Authorization, as the OpenAI API reads it.
  PROVIDERS = {
    'a' => { 'upstream' => 'http://provider_a', 'host' => 'provider-a.test', 'x-api-key' => 'local-upstream-a' },
    'b' => { 'upstream' => 'http://provider_b', 'host' => 'provider-b.test',
             'authorization' => 'Bearer local-upstream-b' }
  }
end
