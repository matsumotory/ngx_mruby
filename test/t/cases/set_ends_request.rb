# An mruby_set handler that nginx does not wait for can end the request after its
# wait, with a status, an exception or the text of Nginx.rputs. The client gets that
# result as long as nothing of another response has gone out, wherever nginx is with
# the request, and nginx then answers the next request. Otherwise nginx closes the
# connection.
# The nginx is that of test/t/cases/_set_ends_request.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: an mruby_set handler that ends the request while nginx is elsewhere with it"

r = {}
`ruby test/t/cases/_set_ends_request.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer'] || r['alerts']

places = {
  'upstream' => 'for an upstream to answer',
  'request_body' => 'for an upstream that gets the body unbuffered',
  'reading' => 'for the body of the request',
  'auth_request' => 'for auth_request',
  'limit_req' => 'in limit_req',
  'cache_lock' => 'for the lock of a cache',
  'access_sleep' => 'for an access handler that sleeps',
  'access_sub_request' => 'for an access handler that waits for a subrequest',
  'content_sleep' => 'for a content handler that sleeps',
  'content_sub_request' => 'for a content handler that waits for a subrequest',
  'error_page' => 'for an upstream, in a location with an error_page'
}
connections = { 'keep' => 'HTTP/1.1', 'close' => 'HTTP/1.1 with Connection: close', 'http2' => 'HTTP/2' }

# What the client gets for the next request: nginx closes the connection when the
# request asks for it, and with "last".
nexts = proc { |connection, last| connection == 'http2' || (connection == 'keep' && !last) ? '200 next' : 'closed' }

{ 'status' => ['403', 'a status after a subrequest'], 'sleep_status' => ['403', 'a status after a sleep'],
  'raise' => ['500', 'an exception after a subrequest'],
  'sleep_raise' => ['500', 'an exception after a sleep'] }.each do |key, (status, name)|
  places.each do |place, waits|
    # nginx closes the connection after a 500, and when the client still sends
    last = status == '500' || place == 'request_body' || place == 'reading'
    t.assert("mruby_set ends the request - #{name}, while nginx waits #{waits}") do
      connections.each do |connection, version|
        expected = "#{status} #{place == 'error_page' ? 'page' : '-'}, #{nexts.call(connection, last)}"
        t.assert_equal expected, r["#{key}_#{place}_#{connection}"], version
      end
    end
  end

  # HTTP/2 gets the header of the response at once. With HTTP/1.1, it stands behind the
  # subrequest with the body, and nothing of it has gone out.
  t.assert("mruby_set ends the request - #{name}, while nginx sends the body of an upstream") do
    connections.each do |connection, version|
      expected = if key.start_with?('sleep')
                   "200 part closed, #{nexts.call(connection, true)}"
                 elsif connection == 'http2'
                   '200 closed, 200 next'
                 else
                   "#{status} -, #{nexts.call(connection, status == '500')}"
                 end
      t.assert_equal expected, r["#{key}_parts_#{connection}"], version
    end
  end

  # nothing of the body that the filter has read reaches the client
  t.assert("mruby_set ends the request - #{name}, while a body filter reads the body of an upstream") do
    connections.each do |connection, version|
      t.assert_equal "#{status} -!, #{nexts.call(connection, status == '500')}", r["#{key}_body_filter_#{connection}"], version
    end
  end

  t.assert("mruby_set ends the request - #{name}, while a body filter holds the header of an upstream") do
    connections.each do |connection, version|
      # a page that nginx makes, behind which the filter adds "!"
      expected = "#{status} -!, #{nexts.call(connection, status == '500')}"
      t.assert_equal expected, r["#{key}_header_held_#{connection}"], version
      t.assert_equal expected, r["#{key}_header_held_unbuffered_#{connection}"], version
    end
  end
end

# The client gets the fields that the code has set, and none of the upstream, whose
# response does not reach it. nginx makes the page, and in the location with an
# error_page a content handler, whose response has no type.
html = 'Content-Type: text/html'
{ 'status' => ['a status after a subrequest', '403', html, ''],
  'sleep_status' => ['a status after a sleep', '403', html, ''],
  'raise' => ['an exception after a subrequest', '500', html, ''],
  'status_and_fields' => ['a status and fields of the code', '403', "#{html} | X-Code: 1 | X-Both: code",
                          'X-Code: 1 | X-Both: code'] }
  .each do |key, (name, status, fields, of_page)|
  t.assert("mruby_set ends the request - #{name}, while a body filter holds more fields of an upstream") do
    { 'fields_held' => ['-!', fields], 'fields_held_unbuffered' => ['-!', fields],
      'fields_held_error_page' => ['page', of_page] }.each do |place, (body, expected)|
      connections.each do |connection, version|
        answer = "#{status} #{body}, #{nexts.call(connection, status == '500')}"
        t.assert_equal answer, r["#{key}_#{place}_#{connection}"], "#{place}, #{version}"
        next if connection == 'http2'

        t.assert_equal expected, r["#{key}_#{place}_#{connection}_fields"], "#{place}, #{version}"
      end
    end
  end
end
t.assert('mruby_set ends the request - Nginx.redirect, while a body filter holds more fields of an upstream') do
  %w[keep close].each do |connection|
    t.assert_equal "302 -!, #{nexts.call(connection)}", r["redirect_fields_held_#{connection}"], connection
    t.assert_equal "#{html} | Location: http://localhost/login", r["redirect_fields_held_#{connection}_fields"], connection
  end
end
{ 'status' => ['a status', ''], 'status_and_location' => ['a status and a Location of the code', ' | Location: /code'] }
  .each do |key, (name, location)|
  t.assert("mruby_set ends the request - #{name}, while a body filter holds a charset and a Location of an upstream") do
    connections.each do |connection, version|
      t.assert_equal "403 -!, #{nexts.call(connection)}", r["#{key}_fields_held_charset_#{connection}"], version
      next if connection == 'http2'

      # the charset is that of the location
      t.assert_equal "#{html}; charset=utf-8#{location}", r["#{key}_fields_held_charset_#{connection}_fields"], version
    end
  end
end

# The page of a status is longer than a part of the response that it replaces.
{ 'status' => ['403', 'a status after a subrequest', ''], 'sleep_status' => ['403', 'a status after a sleep', ''],
  'raise' => ['500', 'an exception after a subrequest', ''],
  'redirect' => ['302', 'Nginx.redirect', ' | Location: http://localhost/login'] }
  .each do |key, (status, name, location)|
  t.assert("mruby_set ends the request - #{name}, while a body filter holds the header of a response in short parts") do
    connections.each do |connection, version|
      t.assert_equal "#{status} -!, #{nexts.call(connection, status == '500')}", r["#{key}_fields_held_slice_#{connection}"],
                     version
      next if connection == 'http2'

      t.assert_equal "#{html}#{location}", r["#{key}_fields_held_slice_#{connection}_fields"], version
    end
  end
end
t.assert('mruby_set does not end the request - a value, while a body filter holds the header of a response in short parts') do
  connections.each do |connection, version|
    t.assert_equal "200 part!, #{nexts.call(connection)}", r["value_fields_held_slice_#{connection}"], version
  end
end

# The file, and the response in the cache, do not reach the client either. The filter
# adds "!" to the page that nginx makes, and not to that of the location of the error_page.
{ 'fast_status' => ['403', 'a status'], 'fast_raise' => ['500', 'an exception'],
  'fast_redirect' => ['302', 'Nginx.redirect'] }.each do |key, (status, name)|
  t.assert("mruby_set ends the request - #{name}, while a thread reads the file of the response") do
    %w[file_held file_held_large file_held_error_page fields_held_cached].product(connections.keys) do |place, connection|
      body = place == 'file_held_error_page' && status != '302' ? 'page' : '-!'
      t.assert_equal "#{status} #{body}, #{nexts.call(connection, status == '500')}", r["#{key}_#{place}_#{connection}"],
                     "#{place} #{connection}"
    end
  end
  t.assert("mruby_set ends the request - #{name}, while a thread reads a response with more fields from the cache") do
    location = status == '302' ? ' | Location: http://localhost/login' : ''
    %w[keep close].each do |connection|
      t.assert_equal "#{html}#{location}", r["#{key}_fields_held_cached_#{connection}_fields"], connection
    end
  end
end
t.assert('mruby_set ends the request - Nginx.rputs, while a thread reads the file of the response') do
  %w[keep close].each { |connection| t.assert_equal '', r["fast_output_fields_held_cached_#{connection}_fields"], connection }
  %w[file_held file_held_large file_held_error_page fields_held_cached].product(connections.keys) do |place, connection|
    t.assert_equal "200 refused!, #{nexts.call(connection)}", r["fast_output_#{place}_#{connection}"],
                   "#{place} #{connection}"
  end
end
t.assert('mruby_set does not end the request - a value, while a thread reads the file of the response') do
  { 'file_held' => 'part!', 'file_held_large' => 'part!', 'file_held_error_page' => 'part!',
    'fields_held_cached' => 'upstream!' }.each do |place, body|
    connections.each_key do |connection|
      t.assert_equal "200 #{body}, #{nexts.call(connection)}", r["fast_value_#{place}_#{connection}"], "#{place} #{connection}"
    end
  end
end

t.assert('mruby_set does not end the request - a value, while a body filter holds more fields of an upstream') do
  %w[keep close].each do |connection|
    t.assert_equal "200 part!, #{nexts.call(connection)}", r["value_fields_held_#{connection}"], connection
    t.assert_equal 'Content-Type: text/up; charset=up | Content-Encoding: up | Set-Cookie: up=1; Path=/changed | ' \
                   'Set-Cookie: up=2 | X-Up: 1 | Link: </up> | Cache-Control: no-cache | ETag: "up" | X-Both: up',
                   r["value_fields_held_#{connection}_fields"], connection
  end
end

t.assert('mruby_set ends the request - a status after the response has started, in a location with a post_action') do
  connections.each do |connection, version|
    %w[parts rate].each do |place|
      t.assert_equal "200 part closed, #{nexts.call(connection, true)}",
                     r["sleep_status_#{place}_post_action_#{connection}"], "#{place}, #{version}"
    end
    t.assert_equal "403 -!, #{nexts.call(connection, false)}", r["sleep_status_body_filter_post_action_#{connection}"], version
  end
end

t.assert('mruby_set ends the request', 'the access log has the status after the response has started') do
  { 'status' => '403', 'sleep_status' => '403', 'raise' => '500', 'sleep_raise' => '500' }.each do |key, status|
    where = key == 'sleep_status' ? %w[parts body_filter parts_post_action body_filter_post_action] : %w[parts body_filter]
    where.product(connections.keys) do |place, connection|
      t.assert_equal status, r["#{key}_#{place}_#{connection}_status"], "#{key} #{place} #{connection}"
    end
  end
end

# The response of the location stands behind the subrequest then, and nothing of it
# reaches the client but the header of HTTP/2. With HTTP/1.1, the client gets the
# result of the handler.
{ 'status' => ['a status', '403 -', false], 'raise' => ['an exception', '500 -', true],
  'redirect' => ['Nginx.redirect', '302 -', false], 'output' => ['text after a subrequest', '200 refused', false],
  'output_before' => ['text before a subrequest', '200 refused', false],
  'earlier_output' => ['text of a handler before it', '200 refused', false],
  'later_output' => ['text of a handler after it', '200 refused', false] }.each do |key, (name, first, last)|
  t.assert("mruby_set ends the request - #{name}, when the location has answered") do
    %w[keep close].each do |connection|
      t.assert_equal "#{first}, #{nexts.call(connection, last)}", r["#{key}_answered_#{connection}"], connection
    end
    t.assert_equal '200 closed, 200 next', r["#{key}_answered_http2"]
  end
end

# The fields of the response of the location do not reach the client. Those that the
# location adds to a page, and those that the code has set, do. nginx makes the page,
# and in the location with an error_page a content handler, whose response has no type.
{ 'answered_send_timeout' => ['for longer than send_timeout', '-', '', ''],
  'answered_redirect' => ['with a redirect', '-', '', ''],
  'answered_file' => ['with a file', '-', '; charset=utf-8', ''],
  'answered_file_large' => ['with a file that nginx reads in parts', '-', '; charset=utf-8', ''],
  'answered_error_page' => ['with a file, in a location with an error_page', 'page', nil, ''],
  'answered_error' => ['with an error, in a location with an error_page for others', 'page', nil, ''],
  'answered_cached' => ['from a cache', '-', '; charset=utf-8', ''],
  'answered_gzip' => ['with a file that nginx compresses', 'page', nil, ''],
  'answered_body_filter' => ['with a file that a body filter has changed', '-!', '', 'X-Filtered: 1'],
  'answered_auth_request' => ['with a file, after auth_request', '-', '; charset=utf-8', ''],
  'answered_auth_request_upstream' => ['from an upstream, after auth_request', '-', '', ''],
  'answered_auth_request_satisfy' => ['with a file, after auth_request and with satisfy any', '-', '', ''],
  'answered_auth_request_body_filter' => ['with a file that a body filter has changed, after auth_request', '-!', '', ''],
  'answered_real_ip' => ['with a file, for a client behind a proxy', '-', '', ''],
  'answered_real_ip_upstream' => ['from an upstream, for a client behind a proxy', '-', '', ''] }
  .each do |place, (where, page, charset, field)|
  { 'status' => ['a status', '403'], 'raise' => ['an exception', '500'], 'output' => ['text', '200'],
    'redirect' => ['Nginx.redirect', '302'], 'status_and_fields' => ['a status and fields of the code', '403'],
    'value' => ['a value', nil] }.each do |key, (name, status)|
    next unless r.key?("#{key}_#{place}_keep")

    t.assert("mruby_set ends the request - #{name}, when the location has answered #{where}") do
      %w[keep close].each do |connection|
        key_of = "#{key}_#{place}_#{connection}"
        if status.nil?
          t.assert_equal place == 'answered_redirect' ? '301' : '200', r[key_of].to_s[0, 3], key_of
          t.assert_equal nexts.call(connection), r[key_of].to_s.split(', ').last, key_of
          next
        end
        text = key == 'output' ? "refused#{'!' if place.end_with?('body_filter')}" : page
        t.assert_equal "#{status} #{text}, #{nexts.call(connection, status == '500')}", r[key_of], key_of

        # nginx adds no charset to a redirect
        type = "Content-Type: text/html#{charset unless key == 'redirect'}" unless key == 'output' || charset.nil?
        fields = [type]
        fields << 'Location: http://localhost/login' if key == 'redirect'
        fields += ['X-Code: 1', 'X-Both: code'] if key == 'status_and_fields'
        # nginx adds the fields of add_header to a 200 and to a 302
        if %w[output redirect].include?(key) && charset != '' && place != 'answered_gzip'
          fields += ['X-Location: 1', 'Cache-Control: max-age=60']
        end
        fields += ['Transfer-Encoding: chunked', 'Content-Encoding: gzip'] if key == 'output' && place == 'answered_gzip'
        fields << field unless field.empty?
        t.assert_equal fields.compact.join(' | '), r["#{key_of}_fields"], key_of
      end
      # HTTP/2 has the header of the response
      t.assert_true r["#{key}_#{place}_http2"].to_s.end_with?(', 200 next'), "#{key}_#{place}_http2"
    end
  end
end

# The values that nginx has for the request, and not for the response, stay.
t.assert('mruby_set ends the request', 'the access log has the addresses of the client and of the upstream') do
  { 'answered_real_ip' => '192.0.2.1 127.0.0.1 -', 'answered_real_ip_upstream' => '192.0.2.1 127.0.0.1 127.0.0.1:18371' }
    .each do |place, logged|
    %w[status raise output value].product(%w[keep close]) do |key, connection|
      t.assert_equal logged, r["#{key}_#{place}_#{connection}_logged"], "#{key} #{place} #{connection}"
    end
  end
end

# nginx makes another subrequest for what follows the response, which it would send
{ 'status' => 'a status', 'raise' => 'an exception', 'output' => 'text' }.each do |key, name|
  t.assert("mruby_set ends the request - #{name}, when a location with add_after_body has answered") do
    t.assert_equal 'closed, closed', r["#{key}_answered_addition_keep"]
    t.assert_equal 'closed, closed', r["#{key}_answered_addition_close"]
    t.assert_equal '200 closed, 200 next', r["#{key}_answered_addition_http2"]
  end
end

{ 'status' => ['a status', '403 -', false], 'raise' => ['an exception', '500 -', true],
  'output' => ['text', '200 refused', false] }.each do |key, (name, first, last)|
  t.assert("mruby_set ends the request - #{name}, when a location with a post_action has answered") do
    %w[keep close].each do |connection|
      t.assert_equal "#{first}, #{nexts.call(connection, last)}", r["#{key}_answered_post_action_#{connection}"], connection
    end
    t.assert_equal '200 closed, 200 next', r["#{key}_answered_post_action_http2"]
  end
end

# An include has answered when its handler ends, and the page is not complete.
{ 'sleep_status' => ['a status', %w[include include_upstream include_post_action]],
  'sleep_sub_request_status' => ['a status after a sleep and a subrequest', %w[include include_upstream]],
  'sleep_raise' => ['an exception', %w[include]], 'sleep_output' => ['text', %w[include]],
  'sleep_close' => ['444', %w[include include_post_action]] }.each do |key, (name, where)|
  t.assert("mruby_set ends the request - #{name}, when an include of a page has answered") do
    where.each do |place|
      t.assert_equal 'closed, closed', r["#{key}_#{place}_keep"], place
      t.assert_equal 'closed, closed', r["#{key}_#{place}_close"], place
      t.assert_equal '200 closed, 200 next', r["#{key}_#{place}_http2"], place
    end
  end
end

# The request waits for its upstream then, and the client gets the result.
{ 'sleep_status' => ['a status', '403 -'], 'sleep_raise' => ['an exception', '500 -'],
  'sleep_output' => ['text', '200 refused'] }.each do |key, (name, first)|
  t.assert("mruby_set ends the request - #{name}, when the location of auth_request or of a subrequest has answered") do
    %w[auth_answered handler_answered].product(connections.keys) do |place, connection|
      t.assert_equal "#{first}, #{nexts.call(connection, key == 'sleep_raise')}", r["#{key}_#{place}_#{connection}"],
                     "#{place} #{connection}"
    end
  end
end

# The connection closes after the post_action in a location of auth_request as well.
{ 'status' => 'a status', 'raise' => 'an exception', 'output' => 'text', 'no_output' => 'a status of 202',
  'output_of_two' => 'text of the second of two handlers',
  'no_output_of_two' => 'a status of 202 of the second of two handlers' }.each do |key, name|
  t.assert("mruby_set ends the request - #{name}, when a location of auth_request with a post_action has answered") do
    connections.each do |connection, version|
      t.assert_equal "closed, #{nexts.call(connection, true)}", r["#{key}_auth_answered_post_action_#{connection}"], version
    end
  end
end

{ 'handler_waits' => 'a subrequest', 'handler_waits_headers' => 'a subrequest with headers of its own' }.each do |place, name|
  t.assert("mruby_set ends #{name} - a status, while a handler waits for the rest of its response") do
    connections.each do |connection, version|
      t.assert_equal "200 500, #{nexts.call(connection, false)}", r["sleep_status_#{place}_#{connection}"], version
    end
  end
end

t.assert('mruby_set ends the request - 444') do
  { 'upstream' => 'closed', 'parts' => '200 closed', 'answered' => '200 closed',
    'answered_post_action' => '200 closed' }.each do |place, http2|
    t.assert_equal 'closed, closed', r["close_#{place}_keep"], place
    t.assert_equal 'closed, closed', r["close_#{place}_close"], place
    t.assert_equal "#{http2}, 200 next", r["close_#{place}_http2"], place
  end
end

t.assert('mruby_set ends the request - Nginx::ERROR, for which there is no response') do
  %w[upstream upstream_post_action].product(connections.keys) do |place, connection|
    t.assert_equal "closed, #{nexts.call(connection, true)}", r["error_#{place}_#{connection}"], "#{place} #{connection}"
  end
end

t.assert('mruby_set ends the request', 'a post_action runs before the connection closes, except for 444') do
  # three connections: a status after a sleep in four places, Nginx::ERROR, and a
  # status, an exception, text, two values and Nginx::DECLINED when the location has
  # answered, and what ends the request in the location of auth_request, six times
  t.assert_equal '51', r['after']
end

[
  ['the first of two results counts', 'both', %w[upstream content_sub_request], '403 -', false],
  ['a status in the location of a body filter and an error_page', 'status', %w[header_held_error_page], '403 page', false],
  ['a status after one of two subrequests that end together', 'status_of_two', %w[upstream], '403 -', false],
  ['a status after a sleep and a subrequest, when the location of auth_request has answered', 'sleep_sub_request_status',
   %w[auth_answered], '403 -', false],
  ['Nginx.redirect with a URL', 'redirect', %w[upstream], '302 -', false],
  ['a status of 202, for which nginx has no response', 'no_output', %w[upstream], '500 -', true],
  ['text and Nginx::HTTP_OK', 'output_ok', %w[upstream], '200 refused', false],
  ['text and Nginx::HTTP_FORBIDDEN', 'output_status', %w[upstream], '403 -', false],
  ['text before a subrequest', 'output_before', %w[upstream content_sleep other_location], '200 refused', false],
  ['text between and after two sleeps', 'output_between', %w[upstream content_sleep], '200 refused', false],
  ['text of a handler before it', 'earlier_output', %w[upstream content_sleep], '200 refused', false],
  ['text of a handler after it', 'later_output', %w[upstream content_sleep], '200 refused', false],
  ['text and Nginx::HTTP_OK of a handler after it', 'later_output_ok', %w[upstream], '200 refused', false],
  ['text of a handler after it that waits as well', 'later_output_waits', %w[upstream], '200 refused', false],
  ['text of a handler in the location where the request is', 'value', %w[other_location_text], '200 refused', false],
  ['text of one handler, when another one declines', 'output_and_one_declined', %w[upstream], '200 refused', false]
].each do |name, key, where, first, last|
  t.assert("mruby_set ends the request - #{name}") do
    where.each do |place|
      connections.each_key do |connection|
        t.assert_equal "#{first}, #{nexts.call(connection, last)}", r["#{key}_#{place}_#{connection}"], "#{place} #{connection}"
      end
    end
  end
end

# Text is the response, with the status 200.
{ 'output' => ['after a subrequest', places.keys],
  'sleep_output' => ['after a sleep', %w[upstream limit_req access_sleep content_sub_request]] }.each do |key, (name, where)|
  where.each do |place|
    t.assert("mruby_set ends the request - text #{name}, while nginx waits #{places[place]}") do
      connections.each do |connection, version|
        last = place == 'request_body' || place == 'reading'
        t.assert_equal "200 refused, #{nexts.call(connection, last)}", r["#{key}_#{place}_#{connection}"], version
      end
    end
  end

  # a filter has read a part of the body of the upstream, or holds the header only
  t.assert("mruby_set ends the request - text #{name}, while a body filter reads the body of an upstream") do
    connections.each do |connection, version|
      expected = "200 refused!, #{nexts.call(connection, false)}"
      t.assert_equal expected, r["#{key}_body_filter_#{connection}"], version
      t.assert_equal expected, r["output_header_held_#{connection}"], version
      t.assert_equal expected, r["output_header_held_unbuffered_#{connection}"], version
    end
  end

  t.assert("mruby_set ends the request - text #{name}, while nginx sends the body of an upstream") do
    connections.each do |connection, version|
      expected = if key == 'sleep_output'
                   "200 part closed, #{nexts.call(connection, true)}"
                 elsif connection == 'http2'
                   '200 closed, 200 next'
                 else
                   "200 refused, #{nexts.call(connection, false)}"
                 end
      t.assert_equal expected, r["#{key}_parts_#{connection}"], version
    end
  end
end

# The status that the request has when the code begins to wait counts as well,
# whichever handler has set it: the code itself, an earlier handler of the location, or
# one of a location that an error_page or try_files has led the request from.
{ 'status_before' => 'the code sets before its subrequest',
  'earlier_status' => 'an mruby_set handler before it has set',
  'both_before' => 'both an mruby_set handler before it and the code set' }.each do |key, name|
  { 'upstream' => 'while nginx waits for an upstream',
    'content_sleep' => 'while a content handler sleeps',
    'error_page_named' => 'in the location of an error_page',
    'error_page_replaced' => 'in the location of an error_page that replaces the status' }.each do |place, where|
    t.assert("mruby_set ends the request - a status that #{name}, #{where}") do
      connections.each do |connection, version|
        t.assert_equal "403 -, #{nexts.call(connection, false)}", r["#{key}_#{place}_#{connection}"], version
      end
    end
  end
end

t.assert('mruby_set ends the request - a status from before the location of an error_page') do
  %w[error_page_named error_page_replaced earlier_error_page].product(connections.keys) do |place, connection|
    t.assert_equal "403 -, #{nexts.call(connection, false)}", r["value_#{place}_#{connection}"], "#{place} #{connection}"
  end
end

# The request goes on.
[
  ['a value after a subrequest', 'value',
   %w[upstream request_body auth_request limit_req cache_lock other_location], '200 upstream'],
  ['a value after a subrequest, while a body filter holds the header', 'value', %w[header_held_unbuffered], '200 part!'],
  ['a value after a sleep', 'sleep_value', %w[upstream limit_req cache_lock], '200 upstream'],
  ['text and Nginx::DECLINED', 'output_declined', %w[upstream], '200 upstream'],
  ['text and Nginx::OK', 'output_and_ok', %w[upstream], '200 upstream'],
  ['text and Nginx::DECLINED of a handler after it', 'later_output_declined', %w[upstream], '200 upstream'],
  ['text and Nginx::DECLINED, and a value of another one', 'one_output_declined', %w[upstream], '200 upstream'],
  ['text and Nginx::DECLINED of a handler for which nginx waits, and a value', 'held_output_declined', %w[upstream],
   '200 upstream'],
  ['text and Nginx::DECLINED, and a value of a handler for which nginx waits', 'output_declined_held', %w[upstream],
   '200 upstream'],
  ['text after a wait, Nginx::DECLINED after the next one, and a value of another one', 'output_between_declined',
   %w[upstream], '200 upstream'],
  ['text and Nginx::DECLINED, before an access handler ends', 'output_before_declined', %w[upstream access_value],
   '200 upstream'],
  # the text goes out before that of the content handler
  ['text and Nginx::DECLINED of a handler for which nginx waits, and output of a content handler', 'held_output_declined',
   %w[content_output], '200 refusedpage'],
  ['text and Nginx::DECLINED, and output of a content handler', 'output_declined_held', %w[content_output],
   '200 refusedpage'],
  ['text and Nginx::DECLINED, and output of a content handler', 'output_before_declined', %w[content_output],
   '200 refusedpage'],
  ['a value after two sleeps, and text and Nginx::DECLINED in another location', 'sleeps_twice',
   %w[other_location_declined], '200 upstream'],
  ['a value, when the location has answered', 'value', %w[answered answered_post_action], '200 answered'],
  ['a value after a sleep and a subrequest, when an include has answered', 'sleep_sub_request_value', %w[include],
   '200 answeredok'],
  ['a value after a sleep and a subrequest, when the location of auth_request has answered', 'sleep_sub_request_value',
   %w[auth_answered], '200 upstream'],
  ['values of two handlers, when a location of auth_request with a post_action has answered', 'value_of_two',
   %w[auth_answered_post_action], '200 upstream'],
  ['a value after a sleep and a subrequest, while a post_action runs', 'sleep_sub_request_value', %w[answered_post_action],
   '200 answered'],
  # the output of the access handler, which has written a part of it before
  ['text and Nginx::DECLINED, while an access handler waits', 'output_before_declined', %w[access_sleep], '200 refusedpartial'],
  ['text of an include that waits to go out, and Nginx::DECLINED', 'output_before_declined', %w[include_behind],
   '200 okrefusedend'],
  ['a value, while a handler waits for the rest of the response of a subrequest', 'sleep_value',
   %w[handler_waits handler_waits_headers], '200 200'],
  ['a value, when an include has answered', 'sleep_value', %w[include], '200 answeredok'],
  ['a value, when an include in the page of an upstream has answered', 'sleep_value', %w[include_upstream],
   '200 answeredrest'],
  ['a value, when the location of auth_request or of a subrequest has answered', 'sleep_value',
   %w[auth_answered handler_answered], '200 upstream'],
  # the page of the status is in the place of the include
  ['a status with which an include has answered', 'sleep_earlier_status', %w[include], '200 -ok'],
  ['Nginx::DECLINED, when the location has answered', 'declined', %w[answered answered_post_action], '200 answered'],
  ['Nginx::DECLINED', 'declined', %w[upstream error_page_replaced], '200 upstream'],
  ['Nginx::DECLINED in the location of an error_page', 'declined', %w[error_page_named], '403 upstream'],
  # the handler of the server has declined after the status
  ['a value in the location of an error_page', 'value', %w[error_page_path], '403 upstream'],
  ['a value after a sleep in the location of an error_page', 'sleep_value', %w[error_page_path], '403 upstream']
].each do |name, key, where, first|
  t.assert("mruby_set does not end the request - #{name}") do
    where.each do |place|
      connections.each_key do |connection|
        expected = "#{first}, #{nexts.call(connection, place == 'request_body')}"
        t.assert_equal expected, r["#{key}_#{place}_#{connection}"], "#{place} #{connection}"
      end
    end
  end
end

t.assert('mruby_set does not end the request - a value in the location of a post_action') do
  %w[value sleep_value].product(connections.keys) do |key, connection|
    t.assert_equal "200 answered, #{nexts.call(connection, false)}", r["#{key}_after_response_#{connection}"],
                   "#{key} #{connection}"
    t.assert_equal '200', r["#{key}_after_response_#{connection}_status"], "#{key} #{connection}"
  end
  t.assert_equal '0', r['errors']
end

# Only the copy of the mirror module ends.
{ 'copy_upstream' => 'while the copy waits for an upstream',
  'copy_parts' => 'while nginx reads the body of an upstream for the copy',
  'copy_answered' => 'when the location of the copy has answered' }.each do |place, name|
  t.assert("mruby_set ends a copy of the request - #{name}") do
    %w[status sleep_status raise output sleep_output].product(connections.keys) do |key, connection|
      t.assert_equal "200 upstream, #{nexts.call(connection, false)}", r["#{key}_#{place}_#{connection}"],
                     "#{key} #{connection}"
    end
  end
end

t.assert('mruby_set ends a copy of the request - after one of two subrequests that end together') do
  connections.each do |connection, version|
    t.assert_equal "200 upstream, #{nexts.call(connection, false)}", r["status_of_two_copy_upstream_#{connection}"], version
  end
end

t.assert('mruby_set does not end the request - a value after a sleep, in a copy whose location has answered') do
  connections.each do |connection, version|
    t.assert_equal "200 upstream, #{nexts.call(connection, false)}", r["sleeps_once_copy_returned_#{connection}"], version
  end
end

t.assert('mruby_set ends a subrequest of a copy of the request, in a location with a body filter') do
  %w[status sleep_status value].product(connections.keys) do |key, connection|
    t.assert_equal "200 answered, #{nexts.call(connection, false)}", r["#{key}_checked_copy_#{connection}"],
                   "#{key} #{connection}"
  end
end

t.assert('mruby_set ends the request', 'the handlers of the later phases do not run any more') do
  # but for one in each of three connections, which waits when Nginx::DECLINED has let
  # the request go on
  t.assert_equal '200 3', r['resumed']
end

t.assert('mruby_set ends the request', 'nginx stays until it is stopped, and logs no alert') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal nil, r['alerts']
  t.assert_equal 'exited 0', r['exit']
end

t.report
