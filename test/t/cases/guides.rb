# The samples of the guides and use cases of the site ("Samples" in
# site/README.md). The site copies the configuration, the script, the request
# and the response file of each sample into its page, so this case sends each
# request file and compares the response with the response file: the status
# line, each header that the file lists, and the whole body.
# Config: test/conf/conf.d/72-guide-hello.conf (port 18161),
# 73-guide-routing.conf (18163, backends 18164 and 18165), 74-guide-access.conf
# (18162), 75-guide-rate-limit.conf (18166), 76-guide-body-filter.conf (18167),
# stream/42-guide-tcp.conf (12364) with 77-guide-tcp-backend.conf (18168),
# 78-guide-daily-quota.conf (18214), 79-guide-first-byte.conf (18215, its
# upstream servers 18216 and 18217), 80-guide-access-log.conf (18218),
# 81-guide-subrequest.conf (18219), 82-guide-upstream-headers.conf (18221,
# its upstream 18222), 83-guide-pattern-matching.conf (18223),
# 84-guide-body-json.conf (18224), 85-guide-event-filter.conf (18225, the
# stand-in of its upstream 18226), 86-guide-certificate.conf (18227, TLS),
# 103-guide-body-reader.conf (18233, the stand-in of its upstream 18234),
# 115-guide-event-mask.conf, 116-guide-event-stop.conf and
# 117-guide-event-phrase.conf (18297, their stand-ins in
# 118-guide-event-stand-in.conf on the same port), and
# 141-guide-filter-rescue.conf (18309).

t = SimpleTest.new "ngx_mruby test: the samples of the guides of the site"

# Reads a file of test/html as lines without their line ends.
def guide_lines(name)
  File.open(html_path(name)) { |f| f.read }.split("\n", -1)
end

# Splits raw response bytes into the status line, the header fields (names in
# lower case) and the body, decoding a chunked body.
def guide_parse(raw)
  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  lines[1..-1].to_a.each do |l|
    name, value = l.split(':', 2)
    fields[name.downcase] = value.to_s.strip
  end
  body = body.to_s
  if fields['transfer-encoding'] == 'chunked'
    decoded = ''
    rest = body
    loop do
      size_line, rest = rest.split("\r\n", 2)
      size = size_line.to_s.to_i(16)
      break if size == 0
      decoded += rest.to_s.byteslice(0, size).to_s
      rest = rest.to_s.byteslice(size + 2, rest.to_s.bytesize).to_s
    end
    body = decoded
  end
  [lines[0].to_s, fields, body]
end

# Sends the request of the file request_name to port and returns the status
# of the connection, the request line and the parsed response. The lines
# before the first empty line are the request line and the headers; the
# lines after it, without the line end of the file, are the body, whose
# Content-Length the file gives.
def guide_send(port, request_name)
  lines = guide_lines(request_name)
  blank = lines.index('') || lines.size
  head = lines[0...blank]
  body = lines[(blank + 1)..-1].to_a
  body.pop while body.last == ''
  status, raw = tcp_client(port, head.join("\r\n") + "\r\n\r\n" + body.join("\n"))
  [status, head[0]] + guide_parse(raw)
end

# Sends the request of request_name to port and compares the response with
# the file response_name.
def guide_compare(t, sample, port, request_name, response_name)
  expected = guide_lines(response_name)
  blank = expected.index('')
  expected_fields = expected[1...blank]
  expected_body = expected[(blank + 1)..-1].join("\n")
  status, line, got_status, got_fields, got_body = guide_send(port, request_name)

  t.assert(sample, "#{line} to #{port}: the server closes the connection after the response") do
    t.assert_equal 'EOF', status
  end
  t.assert(sample, "#{line} to #{port}: the status line of #{response_name}") do
    t.assert_equal expected[0], got_status
  end
  expected_fields.each do |field|
    name, value = field.split(':', 2)
    t.assert(sample, "#{line} to #{port}: the header #{name} of #{response_name}") do
      t.assert_equal value.strip, got_fields[name.downcase]
    end
  end
  t.assert(sample, "#{line} to #{port}: the whole body of #{response_name}") do
    t.assert_equal expected_body, got_body
  end
end

guide_compare(t, 'use case: hello world', 18161, 'guide_hello.request', 'guide_hello.response')

guide_compare(t, 'guide: routing', 18163, 'guide_routing.request', 'guide_routing.response')
t.assert('guide: routing', 'a request without X-Tenant goes to backend a') do
  status, raw = tcp_client(18163, "GET /orders HTTP/1.1\r\nHost: 127.0.0.1:18163\r\nConnection: close\r\n\r\n")
  got_status, _, got_body = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal "backend a on port 18164\n", got_body
end

guide_compare(t, 'guide: access control', 18162, 'guide_access.request', 'guide_access.response')
t.assert('guide: access control', 'a location whose list does not hold the client answers 200') do
  status, raw = tcp_client(18162, "GET /open/report HTTP/1.1\r\nHost: 127.0.0.1:18162\r\nConnection: close\r\n\r\n")
  got_status, _, got_body = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal "welcome\n", got_body
end
t.assert('guide: access control', 'a list that cannot be read lets no request pass') do
  list = html_path('guide_access_open.txt')
  File.rename(list, "#{list}.moved")
  begin
    status, raw = tcp_client(18162, "GET /open/report HTTP/1.1\r\nHost: 127.0.0.1:18162\r\nConnection: close\r\n\r\n")
  ensure
    File.rename("#{list}.moved", list)
  end
  got_status, = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', got_status
end

# The first request of the key passes; the second, within the minute of
# rate=1r/m, gets the 429 of guide_rate_limit.response.
t.assert('guide: rate limit', 'the first request of the key answers 200') do
  _, _, got_status, _, got_body = guide_send(18166, 'guide_rate_limit.request')
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal "accepted\n", got_body
end
guide_compare(t, 'guide: rate limit', 18166, 'guide_rate_limit.request', 'guide_rate_limit.response')
t.assert('guide: rate limit', 'requests with a new made-up key each share the limit of the address') do
  got = %w[made-up-1 made-up-2 made-up-3].map do |key|
    _, raw = tcp_client(18166, "GET /api/orders HTTP/1.1\r\nHost: 127.0.0.1:18166\r\nX-API-Key: #{key}\r\nConnection: close\r\n\r\n")
    guide_parse(raw)[0]
  end
  t.assert_equal ['HTTP/1.1 200 OK', 'HTTP/1.1 429 Too Many Requests', 'HTTP/1.1 429 Too Many Requests'], got
end

guide_compare(t, 'guide: body filter', 18167, 'guide_body_filter.request', 'guide_body_filter.response')

# The body filter that rescues its exceptions: a body that is not JSON goes on
# as it came, and a JSON object gets the field.
guide_compare(t, 'guide: a filter that rescues', 18309, 'guide_filter_rescue.request', 'guide_filter_rescue.response')
t.assert('guide: a filter that rescues', 'a JSON object gets the field') do
  status, raw = tcp_client(18309, "GET /status/api HTTP/1.1\r\nHost: 127.0.0.1:18309\r\nConnection: close\r\n\r\n")
  got_status, _, got_body = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal({ 'status' => 'ok', 'served_by' => 'edge' }, JSON.parse(got_body))
end

guide_compare(t, 'guide: tcp', 12364, 'guide_tcp.request', 'guide_tcp.response')

# The daily limit of the shared dictionary: demo-free may send two requests;
# the third gets the 429 of guide_daily_quota.response. A key that is not
# listed gets 401 and adds no entry.
2.times do |i|
  t.assert('guide: daily limit', "request #{i + 1} of demo-free answers 200") do
    _, _, got_status, _, got_body = guide_send(18214, 'guide_daily_quota.request')
    t.assert_equal 'HTTP/1.1 200 OK', got_status
    t.assert_equal "accepted\n", got_body
  end
end
guide_compare(t, 'guide: daily limit', 18214, 'guide_daily_quota.request', 'guide_daily_quota.response')
t.assert('guide: daily limit', 'a key that is not listed answers 401') do
  status, raw = tcp_client(18214, "GET /api/orders HTTP/1.1\r\nHost: 127.0.0.1:18214\r\nX-API-Key: made-up\r\nConnection: close\r\n\r\n")
  got_status, = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 401 Unauthorized', got_status
end

# The first server of the upstream sends nothing for 5 seconds; after the
# first-byte deadline of 1 second nginx sends the request to the backup.
first_byte_started = Time.now
guide_compare(t, 'guide: first-byte deadline', 18215, 'guide_first_byte.request', 'guide_first_byte.response')
first_byte_elapsed = Time.now - first_byte_started
t.assert('guide: first-byte deadline', 'the backup answers before the first server would have answered') do
  t.assert_true first_byte_elapsed < 4.5, "the response took #{first_byte_elapsed} seconds"
end

# The access log of the store and mruby_variable: one request with a known
# key, one refused with 401, and the two lines that access_log wrote.
t.assert('guide: access log', 'the lines of logs/guide_access.log') do
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'guide_access.log')
  offset = File.exist?(log) ? File.size(log) : 0
  ['demo-key', 'made-up'].each do |key|
    tcp_client(18218, "GET /api/orders HTTP/1.1\r\nHost: 127.0.0.1:18218\r\nX-API-Key: #{key}\r\nConnection: close\r\n\r\n")
  end
  lines = File.open(log) { |f| f.seek(offset); f.read.to_s }
  t.assert_equal guide_lines('guide_access_log.expected').join("\n"), lines
end

guide_compare(t, 'guide: subrequest', 18219, 'guide_subrequest.request', 'guide_subrequest.response')

guide_compare(t, 'guide: upstream headers', 18221, 'guide_upstream_headers.request', 'guide_upstream_headers.response')
t.assert('guide: upstream headers', 'a key that is not listed answers 401, whatever it begins with') do
  status, raw = tcp_client(18221, "GET /orders HTTP/1.1\r\nHost: 127.0.0.1:18221\r\nX-API-Key: acme-made-up\r\nConnection: close\r\n\r\n")
  got_status, = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 401 Unauthorized', got_status
end

guide_compare(t, 'guide: pattern matching', 18223, 'guide_pattern_matching.request', 'guide_pattern_matching.response')
t.assert('guide: pattern matching', 'a request that no pattern matches answers 404') do
  status, raw = tcp_client(18223, "POST /v1/orders/42 HTTP/1.1\r\nHost: 127.0.0.1:18223\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
  got_status, = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 404 Not Found', got_status
end

# body_json: a listed model passes and the content handler reads it from the
# store; a model that is not listed gets 403, and a body that is not JSON, or
# that has the name in another case as well, 400.
guide_compare(t, 'guide: body_json', 18224, 'guide_body_json.request', 'guide_body_json.response')
[['{"model":"other-model","messages":[]}', 'HTTP/1.1 403 Forbidden'],
 ['{"model":"claude-opus-5-5",', 'HTTP/1.1 400 Bad Request'],
 ['{"model":"claude-opus-5-5","Model":"other-model"}', 'HTTP/1.1 400 Bad Request']].each do |body, expected|
  t.assert('guide: body_json', "#{body} answers #{expected}") do
    status, raw = tcp_client(18224, "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:18224\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
    got_status, = guide_parse(raw)
    t.assert_equal 'EOF', status
    t.assert_equal expected, got_status
  end
end

# The event filter: the client gets the four events of the stand-in
# unchanged, and access_log writes the usage that the filter read from two of
# them (guide_event_filter.expected).
t.assert('guide: event filter', 'the stream and the line of logs/guide_usage.log') do
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'guide_usage.log')
  offset = File.exist?(log) ? File.size(log) : 0
  status, raw = tcp_client(18225, "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:18225\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
  got_status, got_fields, got_body = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal 'text/event-stream', got_fields['content-type']
  t.assert_equal %w[message_start content_block_delta message_delta message_stop], got_body.scan(/^event: (.*)$/).flatten
  t.assert_equal '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}', got_body[/^data: (.*message_delta.*)$/, 1]
  lines = File.open(log) { |f| f.seek(offset); f.read.to_s }
  t.assert_equal guide_lines('guide_event_filter.expected').join("\n"), lines
end

# The filters that change a stream (docs/guides/event-guardrail.md). The
# stand-ins answer with the text of the request, split into deltas at each
# "|"; guardrail_events sends a request file with another text and returns the
# data of the events that the client gets.
guide_compare(t, 'guide: guardrail, mask', 18297, 'guide_event_mask.request', 'guide_event_mask.response')
guide_compare(t, 'guide: guardrail, stop', 18297, 'guide_event_stop.request', 'guide_event_stop.response')
guide_compare(t, 'guide: guardrail, phrase', 18297, 'guide_event_phrase.request', 'guide_event_phrase.response')

def guardrail_send(request_name)
  head, body = File.read(html_path(request_name)).split("\n\n", 2)
  request = JSON.parse(body)
  yield request
  body = JSON.generate(request)
  head = head.sub(/^Content-Length: .*$/, "Content-Length: #{body.bytesize}")
  status, raw = tcp_client(18297, head.split("\n").join("\r\n") + "\r\n\r\n" + body)
  [status] + guide_parse(raw)
end

def guardrail_events(request_name, text)
  _, got_status, _, got_body = guardrail_send(request_name) { |request| request['messages'][0]['content'] = text }
  [got_status, got_body.scan(/^data: (.*)$/).flatten.map { |data| data == '[DONE]' ? data : JSON.parse(data) }]
end

t.assert('guide: guardrail, stop', 'an answer without the word reaches the client whole') do
  got_status, events = guardrail_events('guide_event_stop.request', 'A blue| bird| sings.')
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal '[DONE]', events.pop
  t.assert_equal ['', 'A blue', ' bird', ' sings.', nil], events.map { |e| e['choices'][0]['delta']['content'] }
  t.assert_equal 'stop', events.last['choices'][0]['finish_reason']
end

t.assert('guide: guardrail, stop', 'the word in one delta, and in a delta for each of its letters') do
  _, events = guardrail_events('guide_event_stop.request', 'It is |BLUEBIRD| now.')
  t.assert_equal ['', 'It is ', nil], events[0..-2].map { |e| e['choices'][0]['delta']['content'] }
  t.assert_equal '[DONE]', events.last
  _, events = guardrail_events('guide_event_stop.request', "It is |#{'bluebird'.split('').join('|')}| now.")
  t.assert_equal ['', 'It is ', 'b', 'l', 'u', 'e', 'b', 'i', 'r', nil], events[0..-2].map { |e| e['choices'][0]['delta']['content'] }
  t.assert_equal 'content_filter', events[-2]['choices'][0]['finish_reason']
end

t.assert('guide: guardrail, phrase', 'an answer without the phrase reaches the client whole and in order') do
  texts = ['The project', ' is', ' called', ' something else;', ' ', 'a bird,', ' blue', ' as', ' the sky.']
  got_status, events = guardrail_events('guide_event_phrase.request', texts.join('|'))
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal %w[message_start content_block_start] + ['content_block_delta'] * texts.size +
                 %w[content_block_stop message_delta message_stop], events.map { |e| e['type'] }
  t.assert_equal texts, events[2, texts.size].map { |e| e['delta']['text'] }
  t.assert_equal 'end_turn', events[-2]['delta']['stop_reason']
end

t.assert('guide: guardrail, phrase', 'the client gets no letter of the phrase, however it is split, and not the text held before it') do
  phrase = 'project bluebird'
  [phrase, phrase.split('').join('|'), 'proj|ect| blue|bird'].each do |split|
    _, events = guardrail_events('guide_event_phrase.request', "Today I talk about |a thing that has a name: |#{split}| and more.")
    t.assert_equal ['Today I talk about '], events.map { |e| e['delta'] && e['delta']['text'] }.compact
    t.assert_equal %w[content_block_stop message_delta message_stop], events[-3..-1].map { |e| e['type'] }
    t.assert_equal 'refusal', events[-2]['delta']['stop_reason']
  end
end

t.assert('guide: guardrail, phrase', 'a delta of another type between the parts of the phrase') do
  text = 'Today I talk about |a thing that has a name: |proj|^|ect blue|^|^|bird| and more.'
  _, events = guardrail_events('guide_event_phrase.request', text)
  t.assert_equal ['Today I talk about '], events.map { |e| e['delta'] && e['delta']['text'] }.compact
  t.assert_equal 0, events.count { |e| e['delta'] && e['delta']['type'] == 'citations_delta' }
  t.assert_equal 'refusal', events[-2]['delta']['stop_reason']
end

t.assert('guide: guardrail, phrase', 'deltas of another type keep their place in an answer without the phrase') do
  texts = ['^', 'The project', '^', ' is', ' called', '^', '^', ' something else;', ' a bird,', ' blue', '^']
  _, events = guardrail_events('guide_event_phrase.request', texts.join('|'))
  t.assert_equal %w[message_start content_block_start] + ['content_block_delta'] * texts.size +
                 %w[content_block_stop message_delta message_stop], events.map { |e| e['type'] }
  t.assert_equal texts, events[2, texts.size].map { |e| e['delta']['type'] == 'citations_delta' ? '^' : e['delta']['text'] }
end

t.assert('guide: guardrail', 'a request that does not ask for a stream gets 400') do
  %w[guide_event_stop.request guide_event_phrase.request].each do |name|
    [[:delete, nil], [:set, false], [:set, 'true'], [:set, 1]].each do |change, value|
      got = guardrail_send(name) { |request| change == :delete ? request.delete('stream') : request['stream'] = value }
      t.assert_equal ['EOF', 'HTTP/1.1 400 Bad Request'], got[0, 2]
    end
  end
end

t.assert('guide: guardrail', 'a request that has a checked name in another case as well gets 400') do
  [['guide_event_stop.request', 'Stream', false], ['guide_event_stop.request', 'N', 2], ['guide_event_phrase.request', 'STREAM', false]].each do |name, key, value|
    got = guardrail_send(name) { |request| request[key] = value }
    t.assert_equal ['EOF', 'HTTP/1.1 400 Bad Request'], got[0, 2]
  end
end

t.assert('guide: guardrail, stop', 'a request for more than one choice gets 400') do
  { 1 => 200, nil => 200, 2 => 400, 0 => 400, '1' => 400, [1] => 400 }.each do |n, status|
    got = guardrail_send('guide_event_stop.request') { |request| request['n'] = n }
    t.assert_equal [n, status], [n, got[1][/ (\d+) /, 1].to_i]
  end
end

# The body reader: the client gets the answer of the stand-in MCP server
# unchanged, chunked, and access_log writes the names of the tools that the
# reader read from it (guide_body_reader.expected).
t.assert('guide: body reader', 'the answer and the line of logs/guide_mcp_tools.log') do
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'guide_mcp_tools.log')
  offset = File.exist?(log) ? File.size(log) : 0
  request = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  status, raw = tcp_client(18233, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18233\r\nContent-Type: application/json\r\nContent-Length: #{request.bytesize}\r\nConnection: close\r\n\r\n#{request}")
  got_status, got_fields, got_body = guide_parse(raw)
  t.assert_equal 'EOF', status
  t.assert_equal 'HTTP/1.1 200 OK', got_status
  t.assert_equal 'chunked', got_fields['transfer-encoding']
  t.assert_equal %w[search fetch], got_body.scan(/"name":"([^"]*)"/).flatten
  t.assert_equal '{"jsonrpc":"2.0","id":1,"result":{"tools":[', got_body[0, 43]
  # nginx can close the connection before it writes the log line, when it
  # closes with a lingering close after the request body: wait for the line
  lines = ''
  50.times do
    lines = File.open(log) { |f| f.seek(offset); f.read.to_s }
    break if lines.end_with?("\n")
    sleep 0.1
  end
  t.assert_equal guide_lines('guide_body_reader.expected').join("\n"), lines
end

# The certificate chosen by server name: the case connects with the openssl
# command to port 18227 once with each server name of the table, once with
# a name that the table does not have, and once without a server name, and
# writes the CN of the subject of the certificate that nginx sent beside the
# name (guide_certificate.expected).
t.assert('guide: certificate lookup', 'the certificate that port 18227 sends for each server name') do
  lines = ['a.example.test', 'b.example.test', 'c.example.test', nil].map do |name|
    sni = name ? "-servername #{name}" : '-noservername'
    subject = `openssl s_client #{sni} -connect 127.0.0.1:18227 < /dev/null 2> /dev/null | openssl x509 -noout -subject -nameopt RFC2253 2> /dev/null`
    "#{name || '(no server name)'} #{subject[/CN=[^,\n]*/]}\n"
  end
  t.assert_equal File.open(html_path('guide_certificate.expected')) { |f| f.read }, lines.join
end

t.report
