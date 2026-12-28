# The code of the reference agent proxy (README.md in this folder). nginx
# runs this file once while it reads the configuration (mruby_init in
# nginx.conf), and the handlers of nginx.conf call these methods. The keys,
# models and providers that they look up are in tables.rb.
module AgentProxy
  # The error types of the statuses that the proxy answers itself, in the
  # error format of the Messages API and of the Responses API.
  MESSAGES_ERROR_TYPES = { 400 => 'invalid_request_error', 401 => 'authentication_error', 403 => 'permission_error',
                           404 => 'not_found_error', 405 => 'invalid_request_error', 429 => 'rate_limit_error',
                           500 => 'api_error', 529 => 'overloaded_error' }
  RESPONSES_ERROR_TYPES = { 429 => 'rate_limit_error', 500 => 'server_error', 529 => 'server_error' }

  module_function

  # The client of the key in Authorization (Bearer) or in x-api-key, or nil.
  def client(r)
    auth = r.headers_in['Authorization'].to_s
    KEYS[auth.start_with?('Bearer ') ? auth[7..-1] : r.headers_in['x-api-key'].to_s]
  end

  # Answers the request with status and a JSON error body in the format of
  # the API of its path. The proxy forwards the errors of the providers
  # unchanged; these are its own.
  def reject(r, status, message, retry_after = nil)
    body = if r.uri == '/v1/responses'
             { 'error' => { 'message' => message, 'type' => RESPONSES_ERROR_TYPES[status] || 'invalid_request_error',
                            'param' => nil, 'code' => nil } }
           else
             { 'type' => 'error', 'error' => { 'type' => MESSAGES_ERROR_TYPES[status], 'message' => message } }
           end
    r.content_type = 'application/json'
    r.headers_out['retry-after'] = retry_after.to_s if retry_after
    Nginx.rputs JSON.generate(body)
    Nginx.return status
  end

  # The access handler of /v1/messages and /v1/responses: the key, the
  # method, the model of the body, a background response and the budgets of the
  # key decide whether the request goes on to the provider of its model.
  def admit(r)
    return reject(r, 400, 'the WebSocket transport is not supported') unless r.headers_in['Upgrade'].to_s.empty?

    client = client(r)
    return reject(r, 401, 'invalid API key') unless client

    store = r.store
    store[:client] = client['id']
    store[:credentials] = client['credentials']
    v = Nginx::Var.new
    v.agent_client = client['id']
    unless r.method == 'POST'
      r.headers_out['allow'] = 'POST'
      return reject(r, 405, 'the method must be POST')
    end
    model = begin
      r.body_json('model', reject_case_variants: true)
    rescue Nginx::JSONError
      return reject(r, 400, 'the request body is not valid JSON with one model')
    end
    return reject(r, 400, 'the request body has no model') unless model.is_a?(String)

    spec = MODELS[model]
    unless spec && spec['api'] == r.uri && client['models'].include?(model)
      return reject(r, 403, "this key may not use the model on #{r.uri}")
    end
    return reject(r, 400, 'background responses are not supported') if r.uri == '/v1/responses' && background?(r)

    # tables.rb stops the worker when a model lacks its prices; a tables.rb
    # copied from 3.0.0-beta.1 has no such check, so its models are refused
    # here instead of going through uncharged.
    unless spec['prices']
      Nginx.errlogger Nginx::LOG_ERR, "agent proxy: the model #{model} has no 'prices' in tables.rb"
      return reject(r, 500, "the model #{model} has no prices in tables.rb")
    end

    dict = Nginx::SharedDict['agent_usage']
    if dict.get("tokens:#{client['id']}").to_i >= client['tokens'] ||
       dict.get("micro_usd:#{client['id']}").to_i >= client['micro_usd']
      return reject(r, 429, 'the budget of this key is used up', BUDGET_PERIOD)
    end

    store[:model] = model
    store[:fallback] = spec['fallback']
    v.agent_model = model
    route(r, spec['provider'])
    Nginx.return Nginx::DECLINED
  end

  # Whether a request of the Responses API asks for a background response. The
  # provider answers it before the work is done, without the usage, and the
  # client gets the result later, by a request that this proxy does not relay:
  # the key could not be charged. A body with the name twice or in another case
  # counts as one that asks.
  def background?(r)
    r.body_json('background', reject_case_variants: true)
  rescue Nginx::JSONError
    true
  end

  # The access handler of @fallback, where error_page sends a request whose
  # provider answered 529: the provider of the fallback of the model.
  def fall_back(r)
    name = r.store[:fallback]
    return reject(r, 529, 'the provider is overloaded') unless name

    route(r, name)
    Nginx.return Nginx::DECLINED
  end

  # Assigns the variables that proxy_pass and proxy_set_header read: the
  # upstream block, the Host and TLS server name, and the credential for
  # the provider: the client's own credential for it when the key has one
  # (credentials in tables.rb), otherwise the provider's. proxy_set_header
  # sends no header whose value is empty. The provider's name goes to
  # $agent_provider of the log line.
  def route(r, name)
    provider = PROVIDERS[name]
    own = r.store[:credentials]
    credential = (own && own[name]) || provider
    v = Nginx::Var.new
    v.agent_upstream = provider['upstream']
    v.agent_upstream_host = provider['host']
    v.agent_upstream_api_key = credential['x-api-key'].to_s
    v.agent_upstream_authorization = credential['authorization'].to_s
    v.agent_provider = name
  end

  # The event filter: keeps the usage of message_start and message_delta
  # (Messages API) or of the terminal response.* event (Responses API) in
  # the store of the request: the input and output tokens, the tokens
  # written to the prompt cache (:cache_write, with the part written for
  # the longer lifetime in :cache_write_long) and those read from it
  # (:cache_read). A value of a later event replaces that of an earlier
  # one; message_delta has the output tokens so far. A field that the
  # event does not have is left as it is. :complete says that an event had the
  # output tokens. Without it, as after a response.failed whose usage is null,
  # charge estimates the usage.
  def read_usage(r)
    e = Nginx::Filter::Event.new
    case e.name
    when 'message_start'
      usage = e.json('message', 'usage')
      keep_messages(r.store, usage) if usage
    when 'message_delta'
      usage = e.json('usage')
      return unless usage

      keep_messages(r.store, usage)
      r.store[:complete] = true if usage['output_tokens']
    else
      usage = e.json('response', 'usage')
      return unless usage

      keep_responses(r.store, usage)
      r.store[:complete] = true if usage['output_tokens']
    end
  end

  # The body reader, which runs at the end of every response: keeps the usage
  # of an answer without a stream, which is one JSON object with a usage field
  # on both APIs. For a stream, read_usage has kept it. The body reader does
  # not decode a compressed answer, and keeps only max_size of a longer one:
  # the usage of these is estimated, as that of an answer without the field.
  def read_answer(r)
    store = r.store
    return if !store[:model] || store[:complete]

    b = Nginx::Filter::Body.new
    return if b.truncated? || b.content_encoding

    usage = begin
      b.json('usage')
    rescue Nginx::JSONError
      nil
    end
    return unless usage.is_a?(Hash) && usage['output_tokens']

    store[:complete] = true
    MODELS[store[:model]]['api'] == '/v1/responses' ? keep_responses(store, usage) : keep_messages(store, usage)
  end

  # The fields of a usage object of the Messages API, whose input_tokens
  # leaves out the tokens written to the cache and read from it.
  def keep_messages(store, usage)
    store[:input_tokens] = usage['input_tokens'] if usage['input_tokens']
    store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']
    store[:cache_write] = usage['cache_creation_input_tokens'] if usage['cache_creation_input_tokens']
    store[:cache_read] = usage['cache_read_input_tokens'] if usage['cache_read_input_tokens']
    split = usage['cache_creation']
    store[:cache_write_long] = split['ephemeral_1h_input_tokens'] if split && split['ephemeral_1h_input_tokens']
  end

  # The fields of a usage object of the Responses API, whose input_tokens
  # includes the tokens written to the cache and read from it.
  def keep_responses(store, usage)
    store[:input_tokens] = usage['input_tokens'] if usage['input_tokens']
    store[:output_tokens] = usage['output_tokens'] if usage['output_tokens']
    details = usage['input_tokens_details']
    return unless details

    store[:cache_read] = details['cached_tokens'] if details['cached_tokens']
    store[:cache_write] = details['cache_write_tokens'] if details['cache_write_tokens']
    split = details['cache_write_tokens_details']
    store[:cache_write_long] = split['ttl_12h_tokens'] if split && split['ttl_12h_tokens']
  end

  # The usage of a response whose own usage the proxy did not read: a stream
  # that ended before the event with its output tokens, as the client closed
  # the connection or the provider failed, a stream whose last event had no
  # usage or was above the max_size of the event filter, and an answer without
  # a stream that ended early or that read_answer could not read. The provider
  # counts what it wrote until then, so the key is charged an estimate: one
  # input token for each four bytes of the request body, when no event had the
  # input tokens, and one output token for each event that passed
  # ($mruby_event_count), or, without events, for each four bytes that the
  # provider sent, or for each byte of a compressed answer or stream, whose
  # events the event filter does not read. A request that the provider got and
  # did not answer is charged its input tokens; one that the provider answered
  # with an error is not charged.
  def estimate(store)
    v = Nginx::Var.new
    answered = last_try(v.upstream_header_time)
    return unless answered ? v.status.to_s.start_with?('2') : last_try(v.upstream_connect_time)

    output = v.mruby_event_count.to_i
    if output.zero?
      output = last_try(v.upstream_response_length).to_i
      output = (output + 3) / 4 if ['', 'identity'].include?(v.upstream_http_content_encoding.to_s)
    end
    store[:input_tokens] ||= (v.content_length.to_i + 3) / 4
    store[:output_tokens] = output if store[:output_tokens].to_i < output
  end

  # An $upstream_* variable has a value for each provider that the request went
  # to, such as "0.012 : 0.008" after a fallback, and "-" where there is none:
  # the value of the last provider, or nil.
  def last_try(value)
    last = value.to_s.split(' ')[-1]
    last unless last == '-'
  end

  # The log handler, which runs before access_log: charges the usage that
  # read_usage or read_answer kept to the counters of the key, and assigns the
  # tokens and the price to the variables of the log line. admit and route
  # assigned the client, the model and the provider before the request went on.
  #
  # The price is in picodollars (prices per million tokens in millionths of
  # a dollar, times tokens), rounded up to a whole millionth of a dollar, so
  # that the rounding never lets a budget be exceeded. The Responses API
  # counts the tokens written to the cache and read from it inside
  # input_tokens, the Messages API beside it. Tokens written to the cache
  # beyond the split of message_start (a message_delta may report more) are
  # priced as written for the shorter lifetime. The input tokens of the log
  # line and of the token budget are all input tokens, cache reads included.
  def charge(r)
    store = r.store
    return unless store[:model]

    estimate(store) unless store[:complete]
    return unless store[:input_tokens] || store[:output_tokens]

    spec = MODELS[store[:model]]
    price = spec['prices']
    input = store[:input_tokens].to_i
    output = store[:output_tokens].to_i
    write = store[:cache_write].to_i
    long = store[:cache_write_long].to_i
    read = store[:cache_read].to_i
    long = write if long > write
    uncached = spec['api'] == '/v1/responses' ? input - read - write : input
    uncached = 0 if uncached < 0
    total_input = uncached + write + read
    pico = uncached * price['input'] + (write - long) * price['cache_write'] + long * price['cache_write_long'] +
           read * price['cache_read'] + output * price['output']
    micro_usd = (pico + 999_999) / 1_000_000
    v = Nginx::Var.new
    v.agent_input_tokens = total_input.to_s
    v.agent_output_tokens = output.to_s
    v.agent_micro_usd = micro_usd.to_s
    dict = Nginx::SharedDict['agent_usage']
    dict.incr("tokens:#{store[:client]}", total_input + output, BUDGET_PERIOD)
    dict.incr("micro_usd:#{store[:client]}", micro_usd, BUDGET_PERIOD)
  end

  # The content handler of GET /v1/models: the models of the key, in the
  # format of the Models API, which Claude Code reads for model discovery.
  def models(r)
    client = client(r)
    return reject(r, 401, 'invalid API key') unless client

    Nginx::Var.new.agent_client = client['id']
    data = client['models'].map do |id|
      spec = MODELS[id]
      { 'type' => 'model', 'id' => id, 'display_name' => spec['display_name'], 'created_at' => spec['created_at'] }
    end
    r.content_type = 'application/json'
    Nginx.rputs JSON.generate({ 'data' => data, 'has_more' => false,
                                'first_id' => data.empty? ? nil : data[0]['id'],
                                'last_id' => data.empty? ? nil : data[-1]['id'] })
    Nginx.return Nginx::HTTP_OK
  end
end
