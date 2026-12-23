# The checks of test/t/cases/http_parser_messages.rb. The mruby of the test
# build runs this file, because the default build of nginx does not take
# mruby-http. The argument names one check, whose value the script prints.

def http_raised
  yield
  'nothing raised'
rescue => e
  "#{e.class}: #{e.message}"
end

value =
  case ARGV[0]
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
  end
puts value
