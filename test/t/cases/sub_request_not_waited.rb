# Subrequests that a handler does not wait for: Nginx::Async::HTTP.sub_request raises
# FiberError in a block that a method written in C calls, and the code goes on. nginx
# runs the subrequest in the background. It runs to its end, also when nginx delays it
# and when the body of the request does not come. The connection of the client goes on
# after it, or closes when a part of the body came after the response or not at all.
# The nginx is that of test/t/cases/_sub_request_not_waited.rb (ports 18370 to 18372).

t = SimpleTest.new "ngx_mruby test: a subrequest that a handler does not wait for"

r = {}
`ruby #{suite_path('test/t/cases/_sub_request_not_waited.rb')}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

ended = r['ended'].to_s.split(' ')

{
  'text' => 'while nothing else of the request runs',
  'sleep' => 'while the handler waits',
  'limit_rate' => 'while nginx delays the response with limit_rate',
  'redirect' => 'after a wait and a redirect of the subrequest',
  'error_page' => 'after an error_page for the answer of its upstream',
  'mirror' => 'in the copy of the mirror module',
  'mirror_wait' => 'in the copy of the mirror module, which waits for it'
}.each do |name, text|
  t.assert('a subrequest in the background', "limit_req delays it #{text}") do
    t.assert_equal '200 text, 200 next closed', r["delay #{name}"]
    t.assert_true ended.include?("delay_#{name}"), 'the subrequest ends'
  end
end

{
  'large' => 'large',
  'without_file' => 'large, in a location without a file for it',
  'in_parts' => 'in parts, while nginx delays the response with limit_rate',
  'slices' => 'small, and it starts while nginx puts the response together from its slices'
}.each do |name, text|
  t.assert('a subrequest in the background', "the answer to it, which nobody gets, is #{text}") do
    t.assert_equal '200 text, 200 next closed', r["answer #{name}"]
    t.assert_true ended.include?("answer_#{name}"), 'the subrequest ends'
  end
end

bodies = {
  'service' => ['200 text', 'a subrequest of a service'],
  'slow_service' => ['200 text', 'a subrequest of a service that answers later'],
  'late_service' => ['200 text', 'a subrequest of a service, after a wait of its rewrite handler'],
  'slow' => ['200 text', 'a subrequest that runs longer than nginx waits for the body'],
  'status' => ['403', 'a request that ends with the status 403'],
  'moved_service' => ['200 text', 'an error_page of the subrequest for the answer of its upstream'],
  'moved_content' => ['200 text', 'an error_page of the subrequest for its content handler'],
  'moved_rewrite' => ['200 text', 'an error_page of the subrequest for its rewrite handler'],
  'moved_and_waits' => ['200 text', 'an error_page of the subrequest to a location whose rewrite handler waits'],
  'post_action' => ['200 text', 'a post_action whose handler ends with the status 403'],
  'to_return' => ['200 text', 'a post_action with return'],
  'to_named' => ['200 text', 'a post_action to a named location'],
  'to_wait' => ['', 'a post_action with auth_request, after a handler that ends without a response'],
  '408_to_wait' => ['', 'a post_action with auth_request, after a handler that ends with the status 408'],
  'upstream' => ['200 text', 'a request whose response comes from an upstream later'],
  'copy_leaves' => ['200 text', 'the copy of the mirror module, with mirror_request_body off'],
  'copy_waits' => ['200 text', 'the copy of the mirror module, which waits for it, with mirror_request_body off'],
  'copy_sleeps' => ['200 text', 'the copy of the mirror module, which waits for it after a sleep, ' \
                                'with mirror_request_body off']
}
tls = %w[slow_service moved_service status to_wait]
clients = Hash.new(%w[closed reset stopped late]).merge(
  'to_return' => %w[closed stopped],
  'to_named' => %w[closed stopped],
  'to_wait' => %w[closed reset stopped],
  '408_to_wait' => %w[closed reset stopped],
  'upstream' => %w[stopped late],
  'copy_waits' => %w[later late],
  'copy_sleeps' => %w[late]
)

(bodies.keys.map { |name| [name, false] } + tls.map { |name| [name, true] }).each do |name, with_tls|
  response, text = bodies[name]
  {
    'closed' => ['gone', 'the client closes the connection before the end of the body'],
    'later' => ['gone', 'the client closes the connection later, before the end of the body'],
    'reset' => ['gone', 'the client ends and then resets the connection before the end of the body'],
    'stopped' => ["#{response} closed", 'the rest of the body does not come'],
    'late' => ["#{response}#{', 200 next' if %w[copy_waits copy_sleeps].include?(name)} closed",
               'the rest of the body comes after the response, with another request']
  }.each do |client, (expected, what)|
    next unless clients[name].include?(client)

    t.assert('a subrequest in the background', "#{text}#{', with TLS' if with_tls}: #{what}") do
      t.assert_equal expected, r["#{'tls ' if with_tls}body #{name} #{client}"]
      t.assert_true ended.include?("#{name}_#{client}#{'?tls' if with_tls}"), 'the subrequest ends'
    end
  end
end

{ 'length' => 'a body', 'chunked' => 'a chunked body' }.each do |form, text|
  t.assert('a subrequest in the background', "#{text} without its end is not complete for a later handler") do
    t.assert_equal 'Nginx::Request#body_json: the request body is not complete', r["unread #{form}"]
  end
end

t.assert('a subrequest in the background', 'proxy_pass waits for the rest of a body no longer than client_body_timeout') do
  t.assert_equal ' closed', r['proxied']
end

t.assert('a subrequest in the background', 'a client with TLS that sends a part of the body and does not read') do
  t.assert_equal 'HTTP/1.1 200 OK', r['key_update']
end

t.assert('a subrequest in the background', 'nothing stays, and nginx goes on with other requests') do
  t.assert_equal '0', r['connections']
  t.assert_equal 'HTTP/1.1 200 OK', r['next']
  t.assert_equal '0', r['alerts']
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
