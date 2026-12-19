# The hook script of test/conf/conf.d/109-simplehttp-uv-https.conf.
#
# /run?scheme=S makes one request with SimpleHttp.new(S, "127.0.0.1", 18267)
# on a build that has UV and no TCPSocket: it takes TCPSocket away, defines a
# stand-in UV module, and puts TCPSocket back and removes UV before the
# handler ends, also when the request raises. The test nginx runs one worker
# and the handler does not wait, so no other request sees the change. The
# stand-in answers every call at once and keeps the bytes that SimpleHttp
# writes in $simplehttp_uv_sent and the number of name lookups in
# $simplehttp_uv_lookups. The answer is one line:
#   result=raise:<message> or result=returned, then |sent=<first line of the
#   written bytes, or none>|lookups=<n>
# /state answers tcpsocket=<defined?>|uv=<defined?>|socket_branch=<b>, where b
# says whether a SimpleHttp made now takes its TCPSocket branch (@use_socket);
# making the object sends nothing.
r = Nginx::Request.new

if r.uri == "/state"
  socket_branch = SimpleHttp.new("http", "127.0.0.1", 18267).instance_variable_get(:@use_socket)
  Nginx.rputs "tcpsocket=#{Object.const_defined?(:TCPSocket)}|uv=#{Object.const_defined?(:UV)}|socket_branch=#{socket_branch}"
elsif Object.const_defined?(:UV)
  # A build that has UV of its own: this script would replace it.
  Nginx.rputs "skip=this build defines UV"
else
  scheme = r.var.arg_scheme.to_s
  $simplehttp_uv_sent = []
  $simplehttp_uv_lookups = 0
  tcpsocket = Object.const_get(:TCPSocket)
  result = nil
  begin
    Object.__send__(:remove_const, :TCPSocket)
    module UV
      class Addr
        def sin_addr; "127.0.0.1"; end
      end
      class Info
        def addr; UV::Addr.new; end
      end
      class TCP
        def connect(addr); yield 0; end
        def write(data); $simplehttp_uv_sent << data; yield 0; end
        def read_start; end
        def close; end
      end
      def self.getaddrinfo(host, service, **opts)
        $simplehttp_uv_lookups += 1
        yield 0, UV::Info.new
      end
      def self.run; end
      def self.ip4_addr(ip, port); [ip, port]; end
    end
    begin
      SimpleHttp.new(scheme, "127.0.0.1", 18267).get("/")
      result = "returned"
    rescue => e
      result = "raise:#{e.message}"
    end
  ensure
    Object.__send__(:remove_const, :UV) if Object.const_defined?(:UV)
    Object.const_set(:TCPSocket, tcpsocket) unless Object.const_defined?(:TCPSocket)
  end
  sent = $simplehttp_uv_sent.empty? ? "none" : $simplehttp_uv_sent.join.split("\r\n")[0]
  Nginx.rputs "result=#{result}|sent=#{sent}|lookups=#{$simplehttp_uv_lookups}"
end
