# Hook script of test/conf/conf.d/140-http-parser-messages.conf (port 18392),
# for test/t/cases/http_parser_messages.rb. The query names one check, whose
# value the response has.

def http_raised
  yield
  'nothing raised'
rescue => e
  "#{e.class}: #{e.message}"
end

# The CPU time that parse_response takes for a chunked response whose first
# chunk has size bytes, and count chunks of one byte follow.
def http_chunks_time(size, count)
  response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n#{size.to_s(16)}\r\n#{'a' * size}\r\n" + "1\r\na\r\n" * count + "0\r\n\r\n"
  (1..2).map do
    start = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    HTTP::Parser.new.parse_response(response)
    Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - start
  end.min
end

value =
  case Nginx::Request.new.args
  when 'encode'
    # all the bytes of the String have their form in the result
    encoded = HTTP::URL.encode("a\0b c\xFF~" + 'x' * 200_000)
    [encoded.size, encoded[0, 11], encoded[11..-1] == 'x' * 200_000].inspect
  when 'decode'
    HTTP::URL.decode('a%00b+c%FF~%4').bytes.join(' ')
  when 'first-request'
    r = HTTP::Parser.new.parse_request("GET /a?x=1 HTTP/1.1\r\nHost: a\r\n\r\nPOST /b HTTP/1.1\r\nHost: b\r\nX: y\r\n\r\n")
    [r.method, r.path, r.query, r.headers.to_a, r.body].inspect
  when 'upgrade-request'
    r = HTTP::Parser.new.parse_request("GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\nraw")
    [r.path, r.body].inspect
  when 'request-with-3'
    r = HTTP::Parser.new.parse_request("GET /abcd3 HTTP/1.1\r\nHost: a\r\n\r\n")
    [r.method, r.path, r.headers.to_a].inspect
  when 'first-response'
    # the responses before the final one, and the one after it
    first = ["HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 103 Early Hints\r\n\r\n", "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n"]
    first.map do |before|
      r = HTTP::Parser.new.parse_response(before + "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 500 X\r\nContent-Length: 1\r\n\r\nx")
      [r.status_code, r.body]
    end.inspect
  when 'not-a-string'
    parser = HTTP::Parser.new
    parser.parse_request("GET / HTTP/1.1\r\n\r\n")
    [[1], 1, :a].map { |v| [http_raised { parser.parse_request(v) }, http_raised { parser.execute(v) }].map { |m| m.split(':')[0] } }.inspect
  when 'part-of-a-string'
    # The part ends before the empty line that ends the headers.
    part = ("HTTP/1.1 100 Continue\r\nX-Pad: " + 'p' * 100 + "\r\n\r\n")[0, 90]
    http_raised { HTTP::Parser.new.parse_response(part) }
  when 'request-then-response'
    parser = HTTP::Parser.new
    parser.parse_request("GET /x?y=1 HTTP/1.1\r\nHost: a\r\n\r\n")
    r = parser.parse_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    [r.status_code, r.path, r.body].inspect
  when 'execute'
    # nothing but the parser refers to the message after the block
    parser = HTTP::Parser.new
    parser.parse_response("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n") { |r| r.status_code }
    GC.start
    others = Array.new(2000) { HTTP::Response.new }
    done = parser.execute('hello, world')
    [done, others.map(&:body).uniq].inspect
  when 'execute-kept'
    parser = HTTP::Parser.new
    r = parser.parse_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
    done = parser.execute('hello')
    [done, r.status_code, r.body].inspect
  when 'execute-first'
    http_raised { HTTP::Parser.new.execute('hello') }
  when 'chunks'
    r = HTTP::Parser.new.parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n1\r\nf\r\n0\r\n\r\n")
    # as well when the body is longer than half of the longest String
    large = HTTP::Parser.new.parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + 9_000_000.to_s(16) + "\r\n" + 'a' * 9_000_000 + "\r\n1\r\nb\r\n0\r\n\r\n")
    [r.body, r.content_length, r.chunked?, large.body.size, large.body[-2, 2]].inspect
  when 'many-chunks'
    # A chunk that is appended does not copy the chunks before it: 500 of them
    # after a large chunk take the time of the large chunk and of 500 others.
    ratio = http_chunks_time(4_000_000, 500) / (http_chunks_time(4_000_000, 1) + http_chunks_time(10, 500))
    ratio < 8 ? 'as fast after a large chunk' : "#{ratio} times as slow after a large chunk"
  end
Nginx.rputs value
