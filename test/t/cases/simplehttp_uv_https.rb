# SimpleHttp on a build that has UV and no TCPSocket refuses an https request
# instead of sending it without TLS, and still makes an http request. The
# default build has TCPSocket and no UV; the hook script takes TCPSocket away
# and defines a stand-in UV for the time of one request, and puts both back.
# Config: test/conf/conf.d/109-simplehttp-uv-https.conf (port 18267).
# Hook script: test/html/simplehttp_uv_https.rb.

t = SimpleTest.new "ngx_mruby test: SimpleHttp on a build with UV and no TCPSocket"

def simplehttp_uv(path)
  HttpRequest.new.get(base(18267) + path).body.to_s
end

t.assert('simplehttp_uv_https', 'an https request raises and writes nothing') do
  t.assert_equal "result=raise:SimpleHttp: an https request needs TCPSocket, which this build does not include (the UV connection has no TLS)|sent=none|lookups=0",
                 simplehttp_uv('/run?scheme=https')
end

t.assert('simplehttp_uv_https', 'an http request is still written through UV') do
  body = simplehttp_uv('/run?scheme=http')
  t.assert_true body.include?("|sent=GET / HTTP/1.0|lookups=1"), body
end

t.assert('simplehttp_uv_https', 'TCPSocket is defined again and UV is not, after both requests') do
  t.assert_equal 'tcpsocket=true|uv=false', simplehttp_uv('/state')
end

t.assert('simplehttp_uv_https', 'SimpleHttp makes requests through TCPSocket again') do
  t.assert_equal 'tcpsocket=true|uv=false', HttpRequest.new.get(base(18267) + '/state').body.to_s
end

t.report
