# An SSI page whose second include has a rewrite or content handler that calls
# Nginx::Async::HTTP.sub_request: the page has the output of the handler,
# whether the first include ends before or after the subrequest.
# Config: test/conf/conf.d/153-include-sub-request.conf (port 18339, server
# name include-sub-request).

t = SimpleTest.new "ngx_mruby test: a handler of an SSI include that waits for a subrequest"

# The body of the page, which nginx sends in chunks, and how the connection
# ended
def include_sub_request(path)
  status, raw = tcp_client(18339, "GET #{path} HTTP/1.1\r\nHost: include-sub-request\r\nConnection: close\r\n\r\n")
  rest = raw.split("\r\n\r\n", 2)[1].to_s
  body = ''
  while rest.include?("\r\n")
    size, rest = rest.split("\r\n", 2)
    size = size.to_i(16)
    break if size == 0
    body << rest[0, size]
    rest = rest[size + 2..-1].to_s
  end
  [status, body]
end

# The first include => its output
firsts = { 'plain' => 'plain', 'slow' => 'slow', 'slower' => 'slower', 'content' => 'content got slow' }

{
  'content' => 'content got slow',
  'rewrite' => 'rewrite got slow',
  'redirect' => 'content got slow'
}.each do |handler, output|
  firsts.each do |first, first_output|
    t.assert('include with a subrequest', "#{handler} after #{first}") do
      t.assert_equal ['EOF', "[#{first_output}|#{output}|plain]"], include_sub_request("/page/#{handler}?first=#{first}")
    end
  end
end

t.report
