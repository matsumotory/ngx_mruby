# client_max_body_size for the handlers that run before nginx selects the
# location, with mruby_enable_read_request_body on, over HTTP/2 and HTTP/3.
# test/t/cases/request_body_limit.rb has the cases for HTTP/1.1.
# Config: test/conf/conf.d/157-request-body-limit-http2-http3.conf (port
# 18343, TCP and QUIC).

require 'tmpdir'

t = SimpleTest.new "ngx_mruby test: client_max_body_size before a location is selected, over HTTP/2 and HTTP/3"

# POSTs "size" bytes over HTTP/2 without TLS with curl, which sends a
# Content-Length unless "length" is false; returns the status of the
# response and the number of bytes that curl sent.
def request_body_limit_h2(host, size, length: true)
  Dir.mktmpdir('request_body_limit') do |dir|
    file = File.join(dir, 'body')
    File.binwrite(file, 'x' * size)
    # curl reads a body from a pipe without a length
    source = length ? "--data-binary @#{file}" : "-X POST -T - < #{file}"
    out = `curl -sS -o /dev/null --max-time 30 --http2-prior-knowledge --resolve #{host}.body-limit.test:18343:127.0.0.1 -w '%{http_version} %{http_code} %{size_upload}' http://#{host}.body-limit.test:18343/ #{source}`
    version, code, sent = out.split(' ')
    raise "curl spoke HTTP/#{version}: #{out}" unless version == '2'

    [code.to_i, sent.to_i]
  end
end

def request_body_limit_h3(host, size, length: true)
  headers = length ? { 'Content-Length' => size.to_s } : {}
  HttpVersions.request('3', 18343, '/', method: 'POST', body: 'x' * size, headers: headers,
                                        host: "#{host}.body-limit.test").code
end

# "URI=SIZE" of each request that a handler ran for since the last call.
def request_body_limit_seen
  _, response = tcp_client(18343, "GET / HTTP/1.0\r\nHost: seen.body-limit.test\r\n\r\n")
  response.split("\r\n\r\n", 2)[1].to_s
end

[['post-read-http2-http3', 'a post-read handler'],
 ['server-rewrite-http2-http3', 'a server rewrite handler']].each do |host, handler|
  # nginx takes at most 65535 bytes of a body that it does not read (its
  # initial window). curl counts what it has put into its buffers too.
  t.assert('request body limit over HTTP/2', "#{handler}: a content-length over the limit gets 413 before nginx reads the body") do
    request_body_limit_seen
    code, sent = request_body_limit_h2(host, 1_000_000)
    t.assert_equal 413, code
    t.assert_true sent < 500_000, "the client sent #{sent} bytes of 1,000,000"
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end

  t.assert('request body limit over HTTP/2', "#{handler}: a body as long as the limit is read") do
    request_body_limit_seen
    t.assert_equal [200, 4096], request_body_limit_h2(host, 4096)
    t.assert_equal 'seen: /=4096', request_body_limit_seen
  end

  t.assert('request body limit over HTTP/2', "#{handler}: a body without a content-length gets 413 while nginx reads it") do
    request_body_limit_seen
    code, = request_body_limit_h2(host, 1_000_000, length: false)
    t.assert_equal 413, code
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
  end

  t.assert('request body limit over HTTP/3', "#{handler}: a body over the limit gets 413, with a content-length and without one") do
    request_body_limit_seen
    [true, false].each do |length|
      t.assert_equal 413, request_body_limit_h3(host, 5000, length: length), "with a content-length: #{length}"
    end
    t.assert_equal 'seen:', request_body_limit_seen, 'the handler runs for no request'
    t.assert_equal 200, request_body_limit_h3(host, 4096)
    t.assert_equal 'seen: /=4096', request_body_limit_seen
  end
end

t.report
