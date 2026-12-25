# A handler that waits in Nginx::Async::HTTP.sub_request and lets the request go
# on, and a client that closes the connection while nginx waits for the upstream:
# nginx goes on to the end of the response of the upstream where the configuration
# says so, as without the handler. It still ends the request when the client closes the
# connection while nginx sends the response that a handler has written.
# The nginx is that of test/t/cases/_async_client_leaves.rb (ports 18370 and
# 18371).

t = SimpleTest.new "ngx_mruby test: a client that leaves after a handler has waited for a subrequest"

r = {}
`ruby test/t/cases/_async_client_leaves.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

{
  'none' => 'no handler, and proxy_ignore_client_abort',
  'server_rewrite' => 'a server rewrite handler, and proxy_ignore_client_abort',
  'rewrite' => 'a rewrite handler, and proxy_ignore_client_abort',
  'http2_rewrite' => 'a rewrite handler, and proxy_ignore_client_abort, over HTTP/2',
  'access' => 'an access handler, and proxy_ignore_client_abort',
  'raises' => 'a rewrite handler whose subrequest raises before it sleeps, and proxy_ignore_client_abort',
  'status' => 'a rewrite handler that ends with a status, and proxy_ignore_client_abort in the location of the error_page',
  'content_status' => 'a content handler that ends with a status, and proxy_ignore_client_abort in the location of the error_page',
  'redirect' => 'a rewrite handler that calls Nginx.redirect, and proxy_ignore_client_abort in the other location',
  'store' => 'a rewrite handler, and proxy_store',
  'post_action' => 'a rewrite handler in the location of a post_action',
  'http2_post_action' => 'a rewrite handler in the location of a post_action, over HTTP/2'
}.each do |key, name|
  t.assert('async client leaves - nginx reads the response of the upstream', name) do
    t.assert_equal '200 answered', r[key]
  end
end

t.assert('async client leaves - the request ends', 'a rewrite handler') do
  t.assert_equal '499 closed', r['aborts']
end

{
  'content_output' => 'the output of a content handler',
  'content_waits_output' => 'the output of a content handler that has waited',
  'rewrite_waits_output' => 'the output of a rewrite handler that has waited'
}.each do |key, name|
  t.assert('async client leaves - the request ends before nginx has sent the response', name) do
    t.assert_equal '200', r[key]
  end
end

t.assert('async client leaves', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
