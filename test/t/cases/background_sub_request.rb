# Nginx::Async::HTTP.sub_request in the copy that "mirror" makes of a request:
# the copy runs to its end, and nginx answers the next request on the
# connection of the client.
# Config: test/conf/conf.d/155-background-sub-request.conf (port 18339, server
# name background-sub-request).

t = SimpleTest.new "ngx_mruby test: a subrequest in the location of a mirror"

# The response to a request to path, and to one to /copies on the same
# connection, which nginx answers when the copy has ended: how the connection
# ended, and the bodies
def background_sub_request(path)
  host = "Host: background-sub-request\r\n"
  status, raw = tcp_client(18339, "GET #{path} HTTP/1.1\r\n#{host}\r\n" \
                                  "GET /copies HTTP/1.1\r\n#{host}Connection: close\r\n\r\n")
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

t.report
