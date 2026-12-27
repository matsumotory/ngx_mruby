# Nginx::Async::HTTP.sub_request in the copy that "mirror" makes of a request:
# the copy runs to its end, and nginx answers the next request on the
# connection of the client. It does so as well when limit_req delays the subrequest.
# The location of a post_action has the same cases, with a handler that sleeps as
# well.
# Config: test/conf/conf.d/155-background-sub-request.conf (port 18339, server
# name background-sub-request).

t = SimpleTest.new "ngx_mruby test: a subrequest in the location of a mirror"

# The response to a request to path, and to one to /copies on the same
# connection, which nginx answers when the copy has ended: how the connection
# ended, and the bodies
def background_sub_request(path, server = 'background-sub-request')
  status, raw = tcp_client(18339, "GET #{path} HTTP/1.1\r\nHost: #{server}\r\n\r\n" \
                                  "GET /copies HTTP/1.1\r\nHost: background-sub-request\r\nConnection: close\r\n\r\n")
  bodies = raw.split('HTTP/1.1 ')[1..-1].to_a.map { |response| response.split("\r\n\r\n", 2)[1].to_s }
  [status, bodies]
end

{
  '/content' => ['a content handler', 'content got leaf'],
  '/content_status' => ['a content handler that sets a status', 'content got 404'],
  '/content_raise' => ['a content handler that raises', 'content raises'],
  '/rewrite' => ['a rewrite handler that lets the copy go on', 'rewrite got leaf,arrived'],
  '/rewrite_and_content' => ['a rewrite and a content handler', 'rewrite got leaf,content got slow leaf'],
  '/rewrite_sleep' => ['a rewrite handler that sleeps before it', 'rewrite got leaf,arrived'],
  '/rewrite_redirect' => ['a rewrite handler that redirects the copy', 'rewrite got leaf,content got leaf'],
  '/rewrite_body_filter' => ['a rewrite handler whose subrequest has a body filter',
                             'rewrite got 1501 bytes that end with x!,arrived'],
  '/set_sleep' => ['an mruby_set handler that sleeps before a "return"', 'set'],
  '/slow_main' => ['a content handler, when the request ends after its copy', 'content got leaf']
}.each do |path, (name, copies)|
  t.assert('background sub_request', name) do
    background_sub_request('/copies')
    t.assert_equal ['EOF', ['main', copies]], background_sub_request(path)
  end
end

t.assert('background sub_request', 'two copies of one request') do
  background_sub_request('/copies')
  status, bodies = background_sub_request('/two_copies')
  t.assert_equal ['EOF', 'main', ['arrived', 'content got leaf', 'rewrite got leaf']],
                 [status, bodies[0], bodies[1].to_s.split(',').sort]
end

{
  '/limited_content' => ['a content handler', 'content got leaf'],
  '/limited_rewrite' => ['a rewrite handler that sleeps before it', 'rewrite got leaf,arrived'],
  '/limited_redirect' => ['a content handler, after a wait and a redirect of the subrequest', 'content got leaf'],
  '/limited_not_waited' => ['a content handler that does not wait for it', 'content went on,leaf'],
  '/limited_limit_rate' => ['a content handler, while limit_rate delays the response', 'content got leaf']
}.each do |path, (name, copies)|
  t.assert('background sub_request', "limit_req delays the subrequest of #{name}") do
    # the subrequest comes less than 500 ms after this request to the same limit
    background_sub_request('/limited_leaf')
    t.assert_equal ['EOF', ['main', copies]], background_sub_request(path)
  end
end

{
  '/after/rewrite_sleep' => ['a rewrite handler that sleeps', 'rewrite slept,arrived'],
  '/after/rewrite_sub_request' => ['a rewrite handler that waits for a subrequest', 'rewrite got slow leaf,arrived'],
  '/after/access_sleep' => ['an access handler that sleeps', 'access slept,arrived'],
  '/after/content_sleep' => ['a content handler that sleeps', 'content slept'],
  '/after/content_sub_request' => ['a content handler that waits for a subrequest', 'content got slow leaf'],
  '/after/set_sleep' => ['an mruby_set handler that sleeps', 'set slept,arrived'],
  '/after_named' => ['a named location whose rewrite handler waits twice', 'rewrite slept,rewrite got leaf,content']
}.each do |path, (name, action)|
  t.assert('post_action', name) do
    background_sub_request('/copies')
    t.assert_equal ['EOF', ['main', action]], background_sub_request(path)
  end
end

t.assert('post_action', 'an mruby_set handler of the server block that sleeps') do
  background_sub_request('/copies')
  t.assert_equal ['EOF', ['slow leaf', 'set slept,set slept,arrived']], background_sub_request('/', 'post-action-set')
end

t.report
