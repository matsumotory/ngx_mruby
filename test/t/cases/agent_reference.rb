# The reference agent proxy of examples/agent-proxy
# (docs/proposals/archive/agent-proxy-example.md). test/t/cases/_workers.rb runs its
# mode "agent_reference": an nginx with two workers that runs proxy.rb,
# tables.rb and the http {} block of nginx.conf of the example
# (test/conf/workers/agent_reference.conf, ports 18180 and 18185), in front
# of the mock providers of test/soak/mock_llm.rb (12372 and 12373), and the
# requests of test/t/cases/_agent_reference.rb. This file checks what they
# got.
#
# The mock counts (bytes of the request body + 3) / 4 input tokens, and as
# many output tokens as it sends text events (x-mock-events). The prices of
# tables.rb are in millionths of a dollar per million tokens, so that the
# arithmetic below, in dollars per million tokens, gives millionths of a
# dollar.

t = SimpleTest.new "ngx_mruby test: the reference agent proxy of examples/agent-proxy"

REFERENCE = workers_nginx('agent_reference')

def reference(key)
  (REFERENCE[key] || []).first
end

# The fields of the access log line of the request with this id.
def reference_log(id)
  line = reference("log_#{id}")
  line ? JSON.parse(line) : nil
end

def reference_line(id, client, model, provider, status, upstream_status, input = '-', output = '-', micro_usd = '-')
  { 'id' => id, 'client' => client, 'model' => model, 'provider' => provider, 'status' => status,
    'upstream_status' => upstream_status, 'input_tokens' => input, 'output_tokens' => output,
    'micro_usd' => micro_usd }
end

MESSAGES_401 = '{"type":"error","error":{"type":"authentication_error","message":"invalid API key"}}'.freeze

t.assert('agent reference', 'nginx starts with the files of the example and two workers') do
  t.assert_nil reference('error')
  t.assert_equal 2, reference('workers').to_s.split(',').size
  t.assert_equal reference('master'), reference('pid_file')
end

t.assert('agent reference', 'GET /v1/models lists the models of the key, as Claude Code reads them') do
  t.assert_equal '200|{"data":[' \
                 '{"type":"model","id":"mock-claude-large","display_name":"Mock Claude Large","created_at":"2026-12-01T00:00:00Z"},' \
                 '{"type":"model","id":"mock-claude-small","display_name":"Mock Claude Small","created_at":"2026-12-01T00:00:00Z"},' \
                 '{"type":"model","id":"mock-gpt","display_name":"Mock GPT","created_at":"2026-12-01T00:00:00Z"}],' \
                 '"has_more":false,"first_id":"mock-claude-large","last_id":"mock-gpt"}', reference('models')
  t.assert_equal '200|{"data":[' \
                 '{"type":"model","id":"mock-claude-small","display_name":"Mock Claude Small","created_at":"2026-12-01T00:00:00Z"},' \
                 '{"type":"model","id":"mock-gpt","display_name":"Mock GPT","created_at":"2026-12-01T00:00:00Z"}],' \
                 '"has_more":false,"first_id":"mock-claude-small","last_id":"mock-gpt"}', reference('models_trial')
  t.assert_equal "401|#{MESSAGES_401}", reference('models_none')
  t.assert_equal reference_line('models', 'team', '-', '-', 200, ''), reference_log('models')
end

t.assert('agent reference', 'a Messages stream reaches the client byte for byte, with the credential of provider a') do
  t.assert_true reference('stream').to_s.start_with?('200|event: message_start\n'), reference('stream')
  t.assert_equal 'true', reference('stream_same')
  t.assert_equal 'x-mock-port:12372,x-mock-x-api-key:local-upstream-a,content-type:text/event-stream',
                 reference('stream_headers')
  # 2048 bytes: 512 input tokens; 50 events; 512 * 3 + 50 * 15
  t.assert_equal reference_line('stream', 'team', 'mock-claude-large', 'a', 200, '200', '512', '50', '2286'),
                 reference_log('stream')
end

t.assert('agent reference', 'an answer without a stream goes through and is charged') do
  t.assert_true reference('answer').to_s.start_with?('200|{"id":"msg_mock"'), reference('answer')
  t.assert_equal 'true', reference('answer_same')
  # 512 bytes: 128 input tokens; 6 output tokens: 128 * 1 + 6 * 5
  t.assert_equal reference_line('answer', 'team', 'mock-claude-small', 'a', 200, '200', '128', '6', '158'),
                 reference_log('answer')
  t.assert_equal 'true', reference('answer_responses_same')
  # 1024 bytes: 256 * 2 + 6 * 8
  t.assert_equal reference_line('answer_responses', 'team', 'mock-gpt', 'b', 200, '200', '256', '6', '560'),
                 reference_log('answer_responses')
  t.assert_equal 'true', reference('answer_fallback_same')
  # 128 * 3 + 6 * 15
  t.assert_equal reference_line('answer_fallback', 'team', 'mock-claude-large', 'c', 200, '529 : 200', '128', '6', '474'),
                 reference_log('answer_fallback')
end

t.assert('agent reference', 'the tokens of prompt caching of an answer without a stream are counted and priced') do
  t.assert_equal 'true', reference('answer_cache_messages_same')
  # as cache_messages below: 512 * 3 + 1000 * 3.75 + 100 * 6 + 10000 * 0.3 + 6 * 15
  t.assert_equal reference_line('answer_cache_messages', 'team', 'mock-claude-large', 'a', 200, '200', '11612', '6', '8976'),
                 reference_log('answer_cache_messages')
  t.assert_equal 'true', reference('answer_cache_responses_same')
  # as cache_responses below, with 100 of the 1000 written for the longer
  # lifetime: 256 * 2 + 900 * 2.5 + 100 * 5 + 4000 * 0.2 + 6 * 8
  t.assert_equal reference_line('answer_cache_responses', 'team', 'mock-gpt', 'b', 200, '200', '5256', '6', '4110'),
                 reference_log('answer_cache_responses')
end

t.assert('agent reference', 'an answer without a stream whose usage the proxy cannot read is charged by its size') do
  # more than 4 MB: a token for each four bytes: 128 * 1 + output * 5
  t.assert_equal 'true', reference('answer_large_same')
  output = (reference('answer_large_bytes').to_i + 3) / 4
  t.assert_true output > 1_000_000
  t.assert_equal reference_line('answer_large', 'team', 'mock-claude-small', 'a', 200, '200', '128', output.to_s,
                                (128 + output * 5).to_s), reference_log('answer_large')
  # compressed: a token for each byte
  t.assert_equal 'true', reference('answer_gzip_same')
  t.assert_true reference('answer_gzip_headers').to_s.end_with?('content-encoding:gzip'), reference('answer_gzip_headers')
  output = reference('answer_gzip_bytes').to_i
  t.assert_equal reference_line('answer_gzip', 'team', 'mock-claude-small', 'a', 200, '200', '128', output.to_s,
                                (128 + output * 5).to_s), reference_log('answer_gzip')
end

t.assert('agent reference', 'an answer without a stream that the client leaves is charged by what the provider sent') do
  # 100 bytes of the answer: 25 tokens: 128 * 1 + 25 * 5
  t.assert_equal reference_line('answer_left', 'team', 'mock-claude-small', 'a', 200, '200', '128', '25', '253'),
                 reference_log('answer_left')
  # nothing: the input tokens
  t.assert_equal reference_line('answer_unseen', 'team', 'mock-claude-small', 'a', 499, '-', '128', '0', '128'),
                 reference_log('answer_unseen')
end

t.assert('agent reference', 'a stream whose last event has no usage is charged by its events') do
  t.assert_equal 'true', reference('stream_failed_same')
  # 1024 bytes: 256 input tokens; 8 events, 3 of them with text: 256 * 2 + 8 * 8
  t.assert_equal reference_line('stream_failed', 'team', 'mock-gpt', 'b', 200, '200', '256', '8', '576'),
                 reference_log('stream_failed')
end

t.assert('agent reference', 'a stream that the provider compressed is charged by its size') do
  t.assert_equal 'true', reference('stream_gzip_same')
  t.assert_true reference('stream_gzip_headers').to_s.end_with?('content-encoding:gzip'), reference('stream_gzip_headers')
  # a token for each byte; nginx counts the chunk sizes of the provider as
  # well, at most 8 bytes for each of the 11 events and 5 at the end
  output = reference_log('stream_gzip')['output_tokens'].to_i
  bytes = reference('stream_gzip_bytes').to_i
  t.assert_true output >= bytes && output <= bytes + 11 * 8 + 5, "#{output} tokens for #{bytes} bytes"
  t.assert_equal reference_line('stream_gzip', 'team', 'mock-gpt', 'b', 200, '200', '256', output.to_s,
                                (256 * 2 + output * 8).to_s), reference_log('stream_gzip')
end

t.assert('agent reference', 'an answer without a stream counts for the budget of the key') do
  t.assert_equal 'true', reference('answer_budget_same')
  # 134 tokens of the 100 of the key
  t.assert_equal reference_line('answer_budget', 'answers', 'mock-claude-small', 'a', 200, '200', '128', '6', '158'),
                 reference_log('answer_budget')
  t.assert_equal '429|{"type":"error","error":{"type":"rate_limit_error","message":"the budget of this key is used up"}}',
                 reference('answer_over_budget')
end

t.assert('agent reference', 'a Responses stream goes to provider b on https with its own credential, Host and server name') do
  t.assert_equal 'true', reference('responses_same')
  t.assert_equal 'x-mock-port:12373,x-mock-authorization:Bearer local-upstream-b,x-front-sni:provider-b.test,' \
                 'x-front-host:provider-b.test,content-type:text/event-stream', reference('responses_headers')
  # 1024 bytes: 256 input tokens; 3 events; 256 * 2 + 3 * 8
  t.assert_equal reference_line('responses', 'team', 'mock-gpt', 'b', 200, '200', '256', '3', '536'),
                 reference_log('responses')
end

t.assert('agent reference', 'a 529 of provider a sends the request, its body of 2 MB included, to provider c') do
  t.assert_equal 'true', reference('fallback_same')
  t.assert_equal 'x-mock-port:12373,x-mock-x-api-key:local-upstream-c,x-front-sni:provider-c.test,' \
                 'x-front-host:provider-c.test,content-type:text/event-stream', reference('fallback_headers')
  # 2000000 bytes: 500000 input tokens; 5 events; 500000 * 3 + 5 * 15
  t.assert_equal reference_line('fallback', 'team', 'mock-claude-large', 'c', 200, '529 : 200', '500000', '5', '1500075'),
                 reference_log('fallback')
end

t.assert('agent reference', 'the provider gets the path that the proxy checked, not the one that the client wrote') do
  t.assert_equal 'true', reference('path_messages_same')
  # 256 bytes: 64 input tokens; 2 events; 64 * 1 + 2 * 5
  t.assert_equal reference_line('path_messages', 'team', 'mock-claude-small', 'a', 200, '200', '64', '2', '74'),
                 reference_log('path_messages')
  t.assert_equal 'true', reference('path_responses_same')
  t.assert_equal '/v1/responses?a=%2F..', reference('path_responses_uri')
end

t.assert('agent reference', 'another method than POST gets 405 and does not reach the provider') do
  t.assert_equal '405|{"type":"error","error":{"type":"invalid_request_error","message":"the method must be POST"}}',
                 reference('delete_messages')
  t.assert_equal '405|{"error":{"message":"the method must be POST","type":"invalid_request_error","param":null,"code":null}}',
                 reference('get_responses')
  %w[delete_messages get_responses].each do |id|
    t.assert_equal 'allow:POST,content-type:application/json', reference("#{id}_headers")
    t.assert_equal reference_line(id, 'team', '-', '-', 405, ''), reference_log(id)
  end
end

t.assert('agent reference', 'another error of the provider reaches the client unchanged') do
  t.assert_equal '429|{"type":"error","error":{"type":"rate_limit_error","message":"mock: status 429"}}',
                 reference('provider_429')
  t.assert_equal 'true', reference('provider_429_same')
  t.assert_equal reference_line('provider_429', 'team', 'mock-claude-small', 'a', 429, '429'),
                 reference_log('provider_429')
end

t.assert('agent reference', 'the proxy answers a request that it does not send on, in the error format of the API') do
  t.assert_equal "401|#{MESSAGES_401}", reference('no_key')
  t.assert_equal '401|{"error":{"message":"invalid API key","type":"invalid_request_error","param":null,"code":null}}',
                 reference('no_key_responses')
  t.assert_equal '403|{"type":"error","error":{"type":"permission_error",' \
                 '"message":"this key may not use the model on /v1/messages"}}', reference('other_api')
  t.assert_equal '403|{"type":"error","error":{"type":"permission_error",' \
                 '"message":"this key may not use the model on /v1/messages"}}', reference('other_model')
  t.assert_equal '403|{"error":{"message":"this key may not use the model on /v1/responses",' \
                 '"type":"invalid_request_error","param":null,"code":null}}', reference('unknown_model')
  bad = '400|{"type":"error","error":{"type":"invalid_request_error",' \
        '"message":"the request body is not valid JSON with one model"}}'
  t.assert_equal bad, reference('bad_json')
  t.assert_equal bad, reference('duplicate_model')
  t.assert_equal bad, reference('variant_model')
  t.assert_equal '400|{"type":"error","error":{"type":"invalid_request_error","message":"the request body has no model"}}',
                 reference('no_model')
  t.assert_equal '400|{"error":{"message":"the WebSocket transport is not supported",' \
                 '"type":"invalid_request_error","param":null,"code":null}}', reference('websocket')
  t.assert_equal '404|{"type":"error","error":{"type":"not_found_error","message":"not found"}}', reference('other_path')
  t.assert_equal 'content-type:application/json', reference('no_key_headers')
  t.assert_equal reference_line('no_key', '-', '-', '-', 401, ''), reference_log('no_key')
  t.assert_equal reference_line('other_model', 'trial', '-', '-', 403, ''), reference_log('other_model')
  t.assert_equal reference_line('bad_json', 'team', '-', '-', 400, ''), reference_log('bad_json')
end

t.assert('agent reference', 'the tokens of prompt caching are counted and priced, on both APIs') do
  t.assert_equal 'true', reference('cache_messages_same')
  # 2048 bytes: 512 uncached input tokens, 1100 written to the cache (100 of
  # them for the longer lifetime), 10000 read from it; 2 events:
  # 512 * 3 + 1000 * 3.75 + 100 * 6 + 10000 * 0.3 + 2 * 15
  t.assert_equal reference_line('cache_messages', 'team', 'mock-claude-large', 'a', 200, '200', '11612', '2', '8916'),
                 reference_log('cache_messages')
  t.assert_equal 'true', reference('cache_responses_same')
  # input_tokens 5256 of the Responses API include the 1000 written and the
  # 4000 read, so 256 are uncached; 3 events:
  # 256 * 2 + 1000 * 2.5 + 4000 * 0.2 + 3 * 8
  t.assert_equal reference_line('cache_responses', 'team', 'mock-gpt', 'b', 200, '200', '5256', '3', '3836'),
                 reference_log('cache_responses')
end

t.assert('agent reference', 'the provider gets no Accept-Encoding, so the usage of its stream is read') do
  t.assert_true reference('compressed').to_s.start_with?('200|event: message_start\n'), reference('compressed')
  t.assert_equal 'true', reference('compressed_same')
  t.assert_equal 'x-mock-port:12372,x-mock-x-api-key:local-upstream-a,content-type:text/event-stream,' \
                 'x-mock-content-encoding:identity', reference('compressed_headers')
  # 512 * 3 + 2 * 15
  t.assert_equal reference_line('compressed', 'team', 'mock-claude-large', 'a', 200, '200', '512', '2', '1566'),
                 reference_log('compressed')
end

t.assert('agent reference', 'a request without X-Request-Id is logged with the id that nginx generates') do
  t.assert_equal '200', reference('generated_id')
  line = reference_log('generated_id')
  t.assert_true line.is_a?(Hash), reference('log_generated_id').inspect
  t.assert_equal reference_line(line && line['id'], 'team', '-', '-', 200, ''), line
end

t.assert('agent reference', 'a key over its budget gets 429 with retry-after from both workers') do
  t.assert_equal 'true', reference('budget_same')
  # 256 bytes: 64 input tokens; 200 events; 264 tokens of the 200 of trial
  t.assert_equal reference_line('budget', 'trial', 'mock-claude-small', 'a', 200, '200', '64', '200', '1064'),
                 reference_log('budget')
  requests = reference('over_budget_requests').to_i
  t.assert_equal '2', reference('over_budget_workers'), "after #{requests} requests"
  requests.times do |i|
    t.assert_equal '429|{"type":"error","error":{"type":"rate_limit_error","message":"the budget of this key is used up"}}',
                   reference("over_budget_#{i}")
    t.assert_equal 'retry-after:3600,content-type:application/json', reference("over_budget_#{i}_headers")
    t.assert_equal reference_line("over_budget_#{i}", 'trial', '-', '-', 429, ''), reference_log("over_budget_#{i}")
  end
end

t.assert('agent reference', 'the budget of a key counts the requests of both APIs') do
  t.assert_equal 'true', reference('shared_responses_same')
  # the key's own credential for provider b (credentials of trial)
  t.assert_equal 'x-mock-port:12373,x-mock-authorization:Bearer local-upstream-b-trial,x-front-sni:provider-b.test,' \
                 'x-front-host:provider-b.test,content-type:text/event-stream', reference('shared_responses_headers')
  # 256 bytes: 64 uncached input tokens, and 300 written to the cache, 100
  # of them for the longer lifetime (input_tokens 364 of the Responses API
  # include them); 150 events; 514 tokens of the 200 of the key:
  # 64 * 2 + 200 * 2.5 + 100 * 5 + 150 * 8
  t.assert_equal reference_line('shared_responses', 'shared', 'mock-gpt', 'b', 200, '200', '364', '150', '2328'),
                 reference_log('shared_responses')
  t.assert_equal '429|{"type":"error","error":{"type":"rate_limit_error","message":"the budget of this key is used up"}}',
                 reference('shared_messages')
  t.assert_equal reference_line('shared_messages', 'shared', '-', '-', 429, ''), reference_log('shared_messages')
end

# The mock puts the SHA-256 of the request body that it got in
# safeguard_results, so the comparison covers the request as well.
t.assert('agent reference', 'safeguards and safeguard_results of the Messages API pass byte for byte') do
  t.assert_equal '1', reference('safeguards_results')
  t.assert_equal 'true', reference('safeguards_stream_same')
  # 118 bytes: 30 * 3 + 2 * 15
  t.assert_equal reference_line('safeguards_stream', 'team', 'mock-claude-large', 'a', 200, '200', '30', '2', '120'),
                 reference_log('safeguards_stream')
  t.assert_equal 'true', reference('safeguards_answer_same')
  # 119 bytes: 30 * 3 + 6 * 15
  t.assert_equal reference_line('safeguards_answer', 'team', 'mock-claude-large', 'a', 200, '200', '30', '6', '180'),
                 reference_log('safeguards_answer')
end

t.assert('agent reference', 'safeguard_results passes byte for byte through an event filter that changes other events') do
  t.assert_equal 'x-mock-port:12372,content-type:text/event-stream', reference('safeguards_change_headers')
  t.assert_equal 'true', reference('safeguards_change_same')
end

t.assert('agent reference', 'a background response of the Responses API gets 400 and does not reach the provider') do
  %w[background background_stream background_twice background_case background_text].each do |id|
    t.assert_equal '400|{"error":{"message":"background responses are not supported",' \
                   '"type":"invalid_request_error","param":null,"code":null}}', reference(id)
    t.assert_equal reference_line(id, 'team', '-', '-', 400, ''), reference_log(id)
  end
  # 60 and 59 bytes: 15 * 2 + 6 * 8
  %w[background_false background_null].each do |id|
    t.assert_equal 'true', reference("#{id}_same")
    t.assert_equal reference_line(id, 'team', 'mock-gpt', 'b', 200, '200', '15', '6', '78'), reference_log(id)
  end
end

t.assert('agent reference', 'the access log has one line for each request') do
  t.assert_equal (29 + reference('over_budget_requests').to_i).to_s, reference('log_lines')
end

t.assert('agent reference', 'a stream that the client leaves before its usage is charged by the events that passed') do
  # message_start has 512 input tokens; 5 events: 512 * 3 + 5 * 15
  t.assert_equal reference_line('left_messages', 'left', 'mock-claude-large', 'a', 200, '200', '512', '5', '1611'),
                 reference_log('left_messages')
  # no event has the input tokens: 1024 bytes / 4; 8 events: 256 * 2 + 8 * 8
  t.assert_equal reference_line('left_responses', 'left', 'mock-gpt-plain', 'plain', 200, '200', '256', '8', '576'),
                 reference_log('left_responses')
  # 517 and 264 tokens of the 700 of the key
  t.assert_equal '429|{"type":"error","error":{"type":"rate_limit_error","message":"the budget of this key is used up"}}',
                 reference('left_budget')
end

t.assert('agent reference', 'a body of the 128 MB of the Messages API is accepted') do
  t.assert_equal 'HTTP/1.1 100 Continue', reference('largest_body')
end

t.assert('agent reference', 'nginx ended without an error or a leak') do
  t.assert_equal 'master exited 0; 2 of 2 workers ended', reference('exit')
  t.assert_equal '0', reference('error_lines')
  t.assert_nil reference('error_line')
  t.assert_nil reference('sanitizer')
  (REFERENCE['valgrind'] || []).each { |v| t.assert_equal '0', v.split(':', 2)[1] }
end

t.report
