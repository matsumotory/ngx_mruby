#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) in which an
# mruby_set handler that nginx does not wait for ends the request while nginx is
# elsewhere with it, and prints what the client gets: for that request, and for
# the next one on the same connection. It runs with CRuby, like the other helpers
# in this directory, for test/t/cases/set_ends_request.rb.
#
# Usage: ruby test/t/cases/_set_ends_request.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# The script prints one line "KEY=VALUE" for each exchange, and the lines that
# private_nginx describes. KEY is END_PLACE_CONNECTION, with the names of ENDS
# and PLACES below and of the connection: "keep" for one that stays open, "close"
# for a request with "Connection: close", and "http2". VALUE has a part for each
# request, joined with ", ": the status and the body of the response ("403 page"),
# with "-" for a whole page that nginx makes and "part" for one or more parts of the
# upstream's "/parts", "closed" when nginx closed the connection or the stream,
# after the status and what came of the body, if anything did, and "no answer" when
# none came in WAIT seconds. More lines:
#
# KEY_status=  $status in the access log, for a request whose response had started, or
#           with the handler in the location of a post_action
# KEY_logged=  $remote_addr, $realip_remote_addr and $proxy_host in the access log, for a place
#           whose name starts with "answered_real_ip"
# KEY_fields=  the fields of the response header, but for those that nginx writes for every
#           response, joined with " | ", for HTTP/1.1 and a place whose name starts with
#           "fields_held" or "answered"
# after=    how many requests of a post_action the upstream has answered
# errors=   how often the error log says that nginx has no response for the status 200
# alerts=   the lines of the level alert in the error log, without duplicates
# resumed=  how often a handler of a later phase ran after the request had ended

require 'zlib'
require_relative '_private_nginx'

WAIT = 10

$after = Queue.new
upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  loop do
    Thread.new(upstream.accept) do |sock|
      head = ''.b
      head << sock.readpartial(4096) until head.include?("\r\n\r\n")
      if head.start_with?('GET /parts')
        # the header and 4 bytes of 40 at once, and 4 more every 50 ms
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"1\"\r\nContent-Length: 40\r\n\r\n")
        10.times do
          sock.write('part')
          sleep 0.05
        end
      elsif head.start_with?('GET /include')
        # a page with the include of a location at once, and the rest of it after 500 ms
        page = "<!--# include virtual=\"#{head[%r{/include(/\S*)}, 1]}\" -->"
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: #{page.size + 4}\r\n\r\n#{page}")
        sleep 0.5
        sock.write('rest')
      elsif head.start_with?('GET /late')
        # the header at once, and the body after 500 ms
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"1\"\r\nContent-Length: 40\r\n\r\n")
        sleep 0.5
        sock.write('part' * 10)
      elsif head.start_with?('GET /fields')
        # the same, with more fields in the header
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 40\r\nContent-Type: text/up; charset=up\r\n" \
                   "Content-Encoding: up\r\nSet-Cookie: up=1; Path=/\r\nSet-Cookie: up=2\r\nX-Up: 1\r\nLink: </up>\r\n" \
                   "Cache-Control: no-cache\r\nETag: \"up\"\r\nX-Both: up\r\n\r\n")
        sleep 0.5
        sock.write('part' * 10)
      elsif head.start_with?('GET /sliced')
        # a part of the body for the slice module: the header of the first one at once,
        # and its body after 500 ms
        first, last = head[/^Range: bytes=([\d-]+)/i, 1].split('-').map(&:to_i)
        sock.write("HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Length: #{last - first + 1}\r\n" \
                   "Content-Range: bytes #{first}-#{last}/40\r\nETag: \"up\"\r\n\r\n")
        sleep 0.5 if first.zero?
        sock.write(('part' * 10)[first..last])
      elsif head.start_with?('GET /charset')
        # the same, with a charset for nginx and a Location
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 40\r\nX-Accel-Charset: koi8-r\r\n" \
                   "Location: /up\r\n\r\n")
        sleep 0.5
        sock.write('part' * 10)
      else
        sleep 0.5 if head.match?(%r{\A[A-Z]+ /slow})
        # nginx has nothing else to wait for then
        if head.start_with?('GET /after')
          sleep 0.05
          $after << true
        end
        sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"1\"\r\nCache-Control: max-age=60\r\n" \
                   "Content-Length: 8\r\n\r\nupstream")
      end
      sock.close
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
      nil
    end
  end
end

# What both clients have in common: they collect what nginx sends in @data.
class Client
  def initialize(sock)
    @sock = sock
    @data = ''.b
  end

  private

  # The part of VALUE for a response.
  def answer(status, body, ended = true)
    text = body.sub(%r{\A<html>\r\n.*</html>\r\n}m, '-').sub(/(part)+p?a?r?/, 'part')
    [status, text, ended ? nil : 'closed'].reject { |part| part.to_s.empty? }.join(' ')
  end

  # Reads until the block returns something. Returns :closed or :"no answer"
  # when it never does.
  def read
    deadline = now + WAIT
    loop do
      found = yield
      return found if found

      left = deadline - now
      return :'no answer' if left <= 0 || !IO.select([@sock], nil, nil, left)

      chunk = @sock.read_nonblock(4096, exception: false)
      return :closed if chunk.nil?

      @data << chunk unless chunk == :wait_readable
    end
  rescue Errno::ECONNRESET
    :closed
  end

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end

class Http1 < Client
  attr_reader :fields

  # body has more bytes than arrive before the response, when it is given.
  def request(method, path, headers = '', body = nil)
    headers += "Content-Length: #{body.join.size}\r\n" if body
    @sock.write("#{method} #{path} HTTP/1.1\r\nHost: localhost\r\n#{headers}\r\n#{body&.first}")
    head = read { @data.slice!(0, @data.index("\r\n\r\n") + 4) if @data.include?("\r\n\r\n") }
    return head if head.is_a?(Symbol)

    status = head[%r{\AHTTP/1\.1 (\d+)}, 1]
    @fields = head.split("\r\n").drop(1).grep_v(/\A(?:Server|Date|Connection|Content-Length):/)
    if head.match?(/^Transfer-Encoding: chunked/i)
      ended = read { @data.include?("0\r\n\r\n") }
      text = chunks
    else
      length = method == 'HEAD' ? 0 : head[/^Content-Length: (\d+)/i, 1].to_i
      ended = read { @data.bytesize >= length }
      text = @data.slice!(0, length)
    end
    text = Zlib.gunzip(text) if ended == true && head.match?(/^Content-Encoding: gzip/i)
    @sock.write(body.last) if body
    answer(status, text, ended == true)
  rescue Errno::EPIPE, Errno::ECONNRESET
    :closed
  end

  private

  # Takes the chunks that have arrived out of @data, and returns their text.
  def chunks
    text = ''.b
    while (size = @data.slice!(/\A\h+\r\n/).to_s.hex).positive?
      text << @data.slice!(0, size + 2)[0, size]
    end
    @data.slice!(/\A\r\n/)
    text
  end
end

# A client with prior knowledge of HTTP/2. It decodes what nginx sends for
# :status only: an index of the static table (RFC 7541, appendix A), or the
# digits after the index of the name.
class Http2 < Client
  STATUS = { 0x88 => '200', 0x89 => '204', 0x8c => '400', 0x8d => '404', 0x8e => '500' }.freeze

  def initialize(sock)
    super
    @stream = -1
    @sock.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".b + frame(4, 0, 0, ''))
  end

  def request(method, path, _headers = '', body = nil)
    @stream += 2
    # fields without indexing: 2 is :method, 4 is :path and 1 is :authority;
    # 0x86 is ":scheme: http"
    fields = "\x02#{method.size.chr}#{method}\x04#{path.size.chr}#{path}\x86\x01\x09localhost".b
    @sock.write(frame(1, body ? 4 : 5, @stream, fields))
    @sock.write(frame(0, 0, @stream, body.first)) if body
    status = nil
    text = ''.b
    ended = read do
      done = nil
      until done || (frame = next_frame).nil?
        type, flags, payload = frame
        status = STATUS[payload.getbyte(0)] || payload[2, 3] if type == 1
        text << payload if type.zero?
        done = [3, 7].include?(type) ? :closed : [0, 1].include?(type) && flags & 1 == 1
      end
      done
    end
    status ? answer(status, text, ended == true) : ended
  rescue Errno::EPIPE, Errno::ECONNRESET
    :closed
  end

  private

  def frame(type, flags, stream, payload)
    [payload.bytesize].pack('N')[1, 3] + [type, flags, stream].pack('CCN') + payload
  end

  # the next frame of the stream, or of the connection when it closes it
  def next_frame
    while @data.bytesize >= 9
      length = "\0#{@data[0, 3]}".b.unpack1('N')
      return nil if @data.bytesize < 9 + length

      type, flags, stream = @data[3, 6].unpack('CCN')
      payload = @data.slice!(0, 9 + length)[9..]
      return [type, flags, payload] if stream == @stream || type == 7
    end
    nil
  end
end

SUB_REQUEST = 'Nginx::Async::HTTP.sub_request "/check"'.freeze

# The end of the mruby_set handler. nginx does not wait for one that calls
# sub_request, nor for the second of two that sleep. The subrequest takes 100 ms.
def after_sub_request(code)
  "mruby_set_code $first '#{SUB_REQUEST}; #{code}';"
end

def after_fast_sub_request(code)
  "mruby_set_code $first 'Nginx::Async::HTTP.sub_request \"/fast_check\"; #{code}';"
end

def after_sleep(code)
  "mruby_set_code $first 'Nginx::Async.sleep 10; \"first\"'; " \
    "mruby_set_code $second 'Nginx::Async.sleep 100; #{code}';"
end

SET_STATUS = "mruby_set_code $before 'Nginx.return Nginx::HTTP_FORBIDDEN';".freeze
SET_TEXT = 'Nginx.rputs "refused"'.freeze

ENDS = {
  'status' => after_sub_request('Nginx.return Nginx::HTTP_FORBIDDEN'),
  'raise' => after_sub_request('raise "refused"'),
  'redirect' => after_sub_request('Nginx.redirect "http://localhost/login"'),
  'close' => after_sub_request('Nginx.return 444'),
  'error' => after_sub_request('Nginx.return Nginx::ERROR'),
  'output' => after_sub_request('Nginx.rputs "refused"'),
  # the code adds a field to the response, and replaces one of the upstream
  'status_and_fields' => after_sub_request('h = Nginx::Request.new.headers_out; h["X-Code"] = "1"; h["X-Both"] = "code"; ' \
                                           'Nginx.return Nginx::HTTP_FORBIDDEN'),
  # a field that nginx sends for the Location of an upstream
  'status_and_location' => after_sub_request('Nginx::Request.new.headers_out["Location"] = "/code"; ' \
                                             'Nginx.return Nginx::HTTP_FORBIDDEN'),
  'output_ok' => after_sub_request('Nginx.rputs "refused"; Nginx.return Nginx::HTTP_OK'),
  'no_output' => after_sub_request('Nginx.return 202'),
  'both' => "#{after_sub_request('Nginx.return Nginx::HTTP_FORBIDDEN')} mruby_set_code $third " \
            "'Nginx::Async::HTTP.sub_request \"/slow_check\"; Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE';",
  # the subrequests of two handlers end at once, and together
  'status_of_two' => "mruby_set_code $first 'Nginx::Async::HTTP.sub_request \"/fast_check\"; \"first\"'; " \
                     "mruby_set_code $second 'Nginx::Async::HTTP.sub_request \"/fast_check\"; " \
                     "Nginx.return Nginx::HTTP_FORBIDDEN';",
  # one after the other: the second ends the request
  'output_of_two' => "mruby_set_code $first '#{SUB_REQUEST}; \"first\"'; mruby_set_code $second '#{SUB_REQUEST}; #{SET_TEXT}';",
  'no_output_of_two' => "mruby_set_code $first '#{SUB_REQUEST}; \"first\"'; " \
                        "mruby_set_code $second '#{SUB_REQUEST}; Nginx.return 202';",
  'value_of_two' => "mruby_set_code $first '#{SUB_REQUEST}; \"first\"'; mruby_set_code $second '#{SUB_REQUEST}; \"second\"';",
  # the subrequest ends at once, before a thread has read a file
  'fast_status' => after_fast_sub_request('Nginx.return Nginx::HTTP_FORBIDDEN'),
  'fast_raise' => after_fast_sub_request('raise "refused"'),
  'fast_redirect' => after_fast_sub_request('Nginx.redirect "http://localhost/login"'),
  'fast_output' => after_fast_sub_request('Nginx.rputs "refused"'),
  'fast_value' => after_fast_sub_request('"first"'),
  'sleep_status' => after_sleep('Nginx.return Nginx::HTTP_FORBIDDEN'),
  'sleep_raise' => after_sleep('raise "refused"'),
  'sleep_output' => after_sleep('Nginx.rputs "refused"'),
  'sleep_close' => after_sleep('Nginx.return 444'),
  'sleep_sub_request_status' => after_sleep('Nginx::Async::HTTP.sub_request "/fast_check"; Nginx.return Nginx::HTTP_FORBIDDEN'),
  'sleep_sub_request_value' => after_sleep('Nginx::Async::HTTP.sub_request "/fast_check"; "second"'),
  'sleep_earlier_status' => "#{SET_STATUS} #{after_sleep('"second"')}",
  'output_status' => after_sub_request('Nginx.rputs "text"; Nginx.return Nginx::HTTP_FORBIDDEN'),
  'output_declined' => after_sub_request('Nginx.rputs "text"; Nginx.return Nginx::DECLINED'),
  'output_and_ok' => after_sub_request('Nginx.rputs "text"; Nginx.return Nginx::OK'),
  # the text is written before the wait, or between two and after them
  'output_before' => "mruby_set_code $first '#{SET_TEXT}; #{SUB_REQUEST}; \"first\"';",
  'output_between' => after_sleep('Nginx.rputs "ref"; Nginx::Async.sleep 20; Nginx.rputs "used"'),
  # another handler of the location writes the text: before this one, after it, and
  # before a wait of its own
  'earlier_output' => "mruby_set_code $text '#{SET_TEXT}'; #{after_sub_request('"first"')}",
  'later_output' => "#{after_sub_request('"first"')} mruby_set_code $text '#{SET_TEXT}';",
  'later_output_ok' => "#{after_sub_request('"first"')} mruby_set_code $text '#{SET_TEXT}; Nginx.return Nginx::HTTP_OK';",
  'later_output_waits' => "#{after_sub_request('"first"')} " \
                          "mruby_set_code $text '#{SET_TEXT}; Nginx::Async::HTTP.sub_request \"/slow_check\"; \"text\"';",
  'later_output_declined' => "#{after_sub_request('"first"')} " \
                             "mruby_set_code $text '#{SET_TEXT}; Nginx.return Nginx::DECLINED';",
  # one of two that wait lets the request go on, which takes back its own text only
  'output_and_one_declined' => "#{after_sub_request('Nginx.return Nginx::DECLINED')} " \
                               "mruby_set_code $second '#{SET_TEXT}; #{SUB_REQUEST}; \"second\"';",
  'one_output_declined' => "mruby_set_code $first '#{SET_TEXT}; #{SUB_REQUEST}; Nginx.return Nginx::DECLINED'; " \
                           "mruby_set_code $second '#{SUB_REQUEST}; \"second\"';",
  # the same, when nginx waits for the first of the two: the first takes its text back,
  # or the second does before the first ends
  'held_output_declined' => "mruby_set_code $first '#{SET_TEXT}; Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED'; " \
                            "mruby_set_code $second '#{SUB_REQUEST}; \"second\"';",
  'output_declined_held' => "mruby_set_code $first 'Nginx::Async.sleep 200; \"first\"'; " \
                            "mruby_set_code $second '#{SET_TEXT}; #{SUB_REQUEST}; Nginx.return Nginx::DECLINED';",
  'output_before_declined' => "mruby_set_code $first '#{SET_TEXT}; #{SUB_REQUEST}; Nginx.return Nginx::DECLINED';",
  # the text is written after a wait, and taken back after the next one
  'output_between_declined' => "mruby_set_code $first 'Nginx::Async.sleep 10; \"first\"'; mruby_set_code $second " \
                               "'Nginx::Async.sleep 50; #{SET_TEXT}; Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED'; " \
                               "mruby_set_code $third 'Nginx::Async::HTTP.sub_request \"/slow_check\"; \"third\"';",
  # the status is set before the wait: by the handler, by one before it that does
  # not wait, or by both
  'status_before' => "mruby_set_code $first 'Nginx.return Nginx::HTTP_FORBIDDEN; #{SUB_REQUEST}; \"first\"';",
  'earlier_status' => "#{SET_STATUS} #{after_sub_request('"first"')}",
  'both_before' => "#{SET_STATUS} mruby_set_code $first 'Nginx.return Nginx::HTTP_FORBIDDEN; #{SUB_REQUEST}; \"first\"';",
  # the first lets the request go to another location, where the second waits twice
  'sleeps_twice' => "mruby_set_code $first 'Nginx::Async.sleep 10; \"first\"'; " \
                    "mruby_set_code $second 'Nginx::Async.sleep 40; Nginx::Async.sleep 250; \"second\"';",
  'sleeps_once' => 'mruby_set_code $first \'Nginx::Async.sleep 10; "first"\';',
  'declined' => after_sub_request('Nginx.return Nginx::DECLINED'),
  'value' => after_sub_request('"first"'),
  'sleep_value' => after_sleep('"second"')
}.freeze

# A handler of a later phase that has written a part of its output when it waits.
def later(kind, wait)
  "mruby_#{kind}_handler_code 'Nginx.rputs \"partial\"; #{wait}; $resumed = $resumed.to_i + 1';"
end

PROXY = 'proxy_pass http://127.0.0.1:18371'.freeze
CACHE = "proxy_cache answers; proxy_cache_key $arg_key; proxy_cache_lock on; #{PROXY}/slow;".freeze
BODY_FILTER = 'mruby_output_body_filter_code \'f = Nginx::Filter.new; f.body = f.body + "!"\';'.freeze

# The fields of the response that the location makes.
ANSWERED_FIELDS = 'add_header X-Location 1; add_header Cache-Control max-age=60; charset utf-8;'.freeze

REAL_IP = 'set_real_ip_from 127.0.0.1; real_ip_header X-Client;'.freeze

# Where nginx is with the request then.
PLACES = {
  # an upstream that takes 500 ms to answer
  'upstream' => "#{PROXY}/slow;",
  'request_body' => "proxy_request_buffering off; proxy_http_version 1.1; #{PROXY}/slow;",
  # an upstream of which nginx has the header and a part of the body
  'parts' => "proxy_buffering off; #{PROXY}/parts;",
  'body_filter' => "#{BODY_FILTER} proxy_buffering off; #{PROXY}/parts;",
  # nginx passes nothing of the body on yet: the filter holds the header only
  'header_held' => "#{BODY_FILTER} #{PROXY}/parts;",
  # nginx has passed the header on without the body, which has not arrived yet
  'header_held_unbuffered' => "#{BODY_FILTER} proxy_buffering off; #{PROXY}/late;",
  # the page of the status is that of another location, which has no body filter
  'header_held_error_page' => "#{BODY_FILTER} error_page 403 500 /page; proxy_buffering off; #{PROXY}/late;",
  # the filter holds a header with more fields, of which nginx has changed one
  'fields_held' => "#{BODY_FILTER} proxy_cookie_path / /changed; #{PROXY}/fields;",
  'fields_held_unbuffered' => "#{BODY_FILTER} proxy_buffering off; #{PROXY}/fields;",
  'fields_held_error_page' => "#{BODY_FILTER} error_page 403 500 /page; #{PROXY}/fields;",
  # the location has a charset, and nginx changes the Location of the upstream
  'fields_held_charset' => "#{BODY_FILTER} charset utf-8; proxy_redirect /up /changed; #{PROXY}/charset;",
  # nginx asks the upstream for the body in parts of 5 bytes, which are shorter than the
  # page of a status. $slice_range is empty as long as the request has the status of the
  # handler of the server.
  'fields_held_slice' => "mruby_access_handler_code 'Nginx.return Nginx::OK'; #{BODY_FILTER} slice 5; " \
                         "proxy_set_header Range $slice_range; #{PROXY}/sliced;",
  # the filter holds the header while a thread reads the file of the body, which nginx
  # reads in one part or in several, or that of a response in the cache
  'file_held' => "#{BODY_FILTER} aio threads; alias static/file;",
  'file_held_large' => "#{BODY_FILTER} aio threads; alias static/large;",
  'file_held_error_page' => "#{BODY_FILTER} aio threads; error_page 403 500 /page; alias static/file;",
  'fields_held_cached' => "#{BODY_FILTER} aio threads; #{CACHE.sub('/slow', '/fast')}",
  # nginx runs a post_action before it closes the connection
  'upstream_post_action' => "post_action /after; #{PROXY}/slow;",
  'parts_post_action' => "proxy_buffering off; post_action /after; #{PROXY}/parts;",
  'body_filter_post_action' => "#{BODY_FILTER} proxy_buffering off; post_action /after; #{PROXY}/parts;",
  'answered_post_action' => 'post_action /after; return 200 "answered";',
  # what is left of the response waits in nginx, which sends 10 KB of 40 at once. An
  # HTTP/2 connection has a window of 64 KB for this and for the next response.
  'rate_post_action' => 'limit_rate 10k; post_action /after; mruby_content_handler_code \'Nginx.rputs "part" * 10_000\';',
  # the body of a client that sends the rest of it after the response
  'reading' => "#{PROXY}/fast;",
  'auth_request' => "auth_request /auth; #{PROXY}/fast;",
  'limit_req' => "limit_req zone=limited burst=5; #{PROXY}/fast;",
  'cache_lock' => CACHE,
  'access_sleep' => "#{later('access', 'Nginx::Async.sleep 350')} #{PROXY}/fast;",
  'access_sub_request' => "#{later('access', 'Nginx::Async::HTTP.sub_request "/slow_check"')} #{PROXY}/fast;",
  # a handler of a later phase without output, and one with it, after the wait
  'access_value' => "mruby_access_handler_code 'Nginx::Async.sleep 350; \"access\"'; #{PROXY}/fast;",
  'content_output' => 'mruby_content_handler_code \'Nginx::Async.sleep 350; Nginx.rputs "page"\';',
  'content_sleep' => later('content', 'Nginx::Async.sleep 350'),
  'content_sub_request' => later('content', 'Nginx::Async::HTTP.sub_request "/slow_check"'),
  # another location answers for the status, with handlers that wait
  'error_page' => "error_page 403 500 /page; #{PROXY}/slow;",
  # try_files leads the request to another location, with and without a handler that
  # writes text, which it can take back after a wait
  'other_location' => 'try_files /none @slow;',
  'other_location_text' => 'try_files /none @slow_text;',
  'other_location_declined' => 'try_files /none @slow_declined;',
  # the location has answered before the handler ends
  'answered' => 'return 200 "answered";',
  # the same, for longer than nginx waits for a client that reads nothing
  'answered_send_timeout' => 'send_timeout 50ms; return 200 "answered";',
  # with a status, and with fields that nginx and an earlier handler have set
  'answered_redirect' => 'return 301 http://localhost/moved;',
  'answered_file' => "#{ANSWERED_FIELDS} alias static/file;",
  'answered_file_large' => "#{ANSWERED_FIELDS} alias static/larger;",
  'answered_error_page' => "#{ANSWERED_FIELDS} error_page 403 500 /page; alias static/file;",
  # with a status that no error_page of the location is for
  'answered_error' => "#{ANSWERED_FIELDS} error_page 403 500 /page; return 404;",
  'answered_cached' => "#{ANSWERED_FIELDS} #{CACHE.sub('/slow', '/fast')}",
  # filters of nginx and of ngx_mruby have changed the response
  'answered_gzip' => 'gzip on; gzip_min_length 1; gzip_types *; error_page 403 500 /page; alias static/file;',
  'answered_body_filter' => "#{BODY_FILTER} mruby_output_header_filter_code " \
                            "'Nginx::Headers_out.new[\"X-Filtered\"] = \"1\"'; alias static/file;",
  # so it has, after a subrequest of auth_request that ends before that of the handler
  'answered_auth_request' => "auth_request /fast_auth; #{ANSWERED_FIELDS} alias static/file;",
  'answered_auth_request_upstream' => "auth_request /fast_auth; #{PROXY}/fast;",
  'answered_auth_request_satisfy' => 'satisfy any; deny all; auth_request /fast_auth; alias static/file;',
  'answered_auth_request_body_filter' => "auth_request /fast_auth; #{BODY_FILTER} alias static/file;",
  # so it has, for a client whose address nginx takes from a header of the request
  'answered_real_ip' => "#{REAL_IP} alias static/file;",
  'answered_real_ip_upstream' => "#{REAL_IP} #{PROXY}/fast;",
  # so it has, and nginx makes another subrequest for what follows
  'answered_addition' => 'add_after_body /slow_check; addition_types *; ' \
                         'mruby_content_handler_code \'Nginx.rputs "part" * 1_000\';'
}.freeze

# The mruby_set handler is in the location of a copy that the mirror module makes,
# and ends while the copy waits for its upstream, while nginx reads the body of that
# response for a cache, or when the location has answered.
COPIES = {
  'copy_upstream' => "#{PROXY}/slow;",
  'copy_parts' => "proxy_cache answers; proxy_cache_key $arg_key; proxy_cache_valid 200 1m; #{PROXY}/parts;",
  'copy_answered' => 'mruby_content_handler_code \'Nginx.rputs "answered"\';'
}.freeze

# The location of such a copy answers while the handler sleeps.
RETURNED_COPY = { 'copy_returned' => 'return 200 "answered";' }.freeze

# The mruby_set handler is in the location of a subrequest that the handler of such a
# copy waits for. A body filter there waits for the body of an upstream when the
# request itself has its response.
CHECKED_COPY = 'checked_copy'.freeze

# The mruby_set handler is in the location of a subrequest, which has answered when
# the handler ends: of an include of a page, which is not complete then, and of a
# request that waits for its upstream.
SUBREQUESTS = {
  'include' => 'ssi on; ssi_types *; ' \
               'return 200 \'<!--# include virtual="/%s" --><!--# include virtual="/slow_check" -->\';',
  'include_upstream' => "ssi on; ssi_types *; proxy_buffering off; #{PROXY}/include/%s;",
  'include_post_action' => "ssi on; ssi_types *; post_action /after; proxy_buffering off; #{PROXY}/include/%s;",
  'auth_answered' => "auth_request /%s; #{PROXY}/slow;",
  'auth_answered_post_action' => "auth_request /%s; #{PROXY}/slow;",
  'handler_answered' => "mruby_access_handler_code 'Nginx::Async::HTTP.sub_request \"/%s\"; " \
                        "Nginx.return Nginx::DECLINED'; #{PROXY}/slow;",
  # the response of the location has started, and the handler still waits for it
  'handler_waits' => "mruby_content_handler_code 'Nginx::Async::HTTP.sub_request \"/%s\"; " \
                     "Nginx.rputs Nginx::Async::HTTP.last_response.status';",
  # the same, for a subrequest with request headers of its own
  'handler_waits_headers' => "mruby_content_handler_code 'Nginx::Async::HTTP.sub_request \"/%s\"; " \
                             "Nginx.rputs Nginx::Async::HTTP.last_response.status';",
  # what the include has sent stands behind another include
  'include_behind' => 'ssi on; ssi_types *; ' \
                      'return 200 \'<!--# include virtual="/slow_check" --><!--# include virtual="/%s" -->end\';'
}.freeze
# what else is in the location, besides a content handler that answers at once
SUBREQUEST_LOCATIONS = {
  'auth_answered_post_action' => 'post_action /after; mruby_content_handler_code \'Nginx.rputs "answered"\';',
  'handler_waits' => PLACES['parts'],
  'handler_waits_headers' => "mruby_rewrite_handler_code 'Nginx::Request.new.headers_in[\"User-Agent\"] = \"check\"; " \
                             "Nginx.return Nginx::DECLINED'; #{PLACES['parts']}",
  'include_behind' => 'mruby_content_handler_code \'"no output"\';'
}.freeze

# The mruby_set handler is in the location that an error_page has led the request
# to, after an access handler of another location has refused it. The handler of the
# server runs again for a path, not for a name.
ERROR_PAGES = {
  'error_page_path' => 'error_page 403 /%s_page;',
  'error_page_named' => 'error_page 403 @%s_page;',
  'error_page_replaced' => 'error_page 403 = @%s_page;'
}.freeze

# The mruby_set handler is in the location of a post_action: the client has the response.
AFTER = 'after_response'.freeze

REFUSED = %w[upstream request_body reading auth_request limit_req cache_lock access_sleep access_sub_request
             content_sleep content_sub_request error_page].freeze
STARTED = %w[parts body_filter].freeze
FILES_HELD = %w[file_held file_held_large file_held_error_page fields_held_cached].freeze
POST_ACTIONS = %w[parts_post_action body_filter_post_action].freeze
ANSWERED = %w[answered answered_post_action].freeze
ANSWERED_BY = %w[answered_send_timeout answered_redirect answered_file answered_file_large answered_error_page
                 answered_cached answered_gzip answered_body_filter answered_auth_request answered_auth_request_upstream
                 answered_auth_request_satisfy answered_auth_request_body_filter answered_real_ip
                 answered_real_ip_upstream answered_error].freeze
HELD = %w[header_held header_held_unbuffered].freeze
FIELDS_HELD = %w[fields_held fields_held_unbuffered fields_held_error_page].freeze
EXCHANGES = {
  'status_and_fields' => FIELDS_HELD + %w[answered_file answered_cached],
  'status_and_location' => %w[fields_held_charset],
  'status' => REFUSED + STARTED + HELD + FIELDS_HELD + %w[fields_held_charset] + ANSWERED + COPIES.keys + [CHECKED_COPY] +
              %w[fields_held_slice header_held_error_page answered_addition auth_answered_post_action] + ANSWERED_BY,
  'raise' => REFUSED + STARTED + HELD + FIELDS_HELD + ANSWERED + COPIES.keys +
             %w[fields_held_slice header_held_error_page answered_addition auth_answered_post_action] + ANSWERED_BY,
  'close' => %w[upstream parts] + ANSWERED,
  'sleep_close' => %w[include include_post_action],
  'error' => %w[upstream upstream_post_action],
  'redirect' => %w[upstream fields_held fields_held_slice answered answered_redirect answered_file],
  'output' => REFUSED + STARTED + HELD + ANSWERED + COPIES.keys +
              %w[answered_addition auth_answered_post_action] + ANSWERED_BY,
  'output_ok' => %w[upstream],
  'output_status' => %w[upstream],
  'output_declined' => %w[upstream],
  'output_and_ok' => %w[upstream],
  'output_before' => %w[upstream content_sleep other_location answered],
  'output_between' => %w[upstream content_sleep],
  'earlier_output' => %w[upstream content_sleep answered],
  'later_output' => %w[upstream content_sleep answered],
  'later_output_ok' => %w[upstream],
  'later_output_waits' => %w[upstream],
  'later_output_declined' => %w[upstream],
  'output_and_one_declined' => %w[upstream],
  'one_output_declined' => %w[upstream],
  'held_output_declined' => %w[upstream content_output],
  'output_declined_held' => %w[upstream content_output],
  'output_between_declined' => %w[upstream],
  'output_before_declined' => %w[upstream access_value access_sleep content_output include_behind],
  'no_output' => %w[upstream auth_answered_post_action],
  'output_of_two' => %w[auth_answered_post_action],
  'no_output_of_two' => %w[auth_answered_post_action],
  'value_of_two' => %w[auth_answered_post_action],
  'both' => %w[upstream content_sub_request],
  'sleep_status' => REFUSED + STARTED + HELD + FIELDS_HELD + %w[fields_held_slice rate_post_action] + POST_ACTIONS + COPIES.keys + [CHECKED_COPY] +
                    %w[include include_upstream include_post_action auth_answered handler_answered handler_waits
                       handler_waits_headers],
  'sleep_raise' => REFUSED + STARTED + HELD + %w[include auth_answered handler_answered],
  'sleep_output' => %w[upstream limit_req access_sleep content_sub_request] + STARTED + COPIES.keys +
                    %w[include auth_answered handler_answered],
  'sleep_sub_request_status' => %w[include include_upstream auth_answered],
  'sleep_sub_request_value' => %w[include auth_answered answered_post_action],
  'sleep_earlier_status' => %w[include],
  'status_before' => %w[upstream content_sleep error_page_named error_page_replaced],
  'earlier_status' => %w[upstream content_sleep error_page_named error_page_replaced],
  'both_before' => %w[upstream content_sleep error_page_named error_page_replaced],
  'declined' => %w[upstream error_page_named error_page_replaced] + ANSWERED,
  'value' => %w[upstream other_location other_location_text request_body auth_request limit_req cache_lock
                header_held_unbuffered fields_held fields_held_slice earlier_error_page] + ANSWERED + ERROR_PAGES.keys + [CHECKED_COPY, AFTER] +
             ANSWERED_BY - %w[answered_send_timeout answered_file_large answered_error],
  'sleep_value' => %w[upstream limit_req cache_lock error_page_path] +
                   %w[include include_upstream auth_answered handler_answered handler_waits handler_waits_headers] + [AFTER],
  'sleeps_twice' => %w[other_location_declined],
  'fast_status' => FILES_HELD,
  'fast_raise' => FILES_HELD,
  'fast_redirect' => FILES_HELD,
  'fast_output' => FILES_HELD,
  'fast_value' => FILES_HELD,
  'status_of_two' => %w[upstream copy_upstream],
  'sleeps_once' => %w[copy_returned]
}.flat_map { |ending, places| places.map { |place| [ending, place] } }.freeze

locations = EXCHANGES.map do |ending, place|
  if (copy = COPIES[place] || RETURNED_COPY[place])
    name = "#{ending}_#{place}"
    <<~CONF
      location = /#{ending}/#{place} { mirror /#{name}; #{PROXY}/slow; }
      location = /#{name} { internal; #{ENDS[ending]} #{copy} }
    CONF
  elsif place == CHECKED_COPY
    name = "#{ending}_#{place}"
    <<~CONF
      location = /#{ending}/#{place} {
          mirror /#{name};
          mruby_content_handler_code 'Nginx::Async.sleep 50; Nginx.rputs "answered"';
      }
      location = /#{name} {
          internal;
          mruby_rewrite_handler_code 'Nginx::Async::HTTP.sub_request "/#{name}_check"; Nginx.return Nginx::DECLINED';
          #{PROXY}/fast;
      }
      location = /#{name}_check { #{ENDS[ending]} #{BODY_FILTER} proxy_buffering off; #{PROXY}/late; }
    CONF
  elsif place == AFTER
    name = "#{ending}_#{place}"
    <<~CONF
      location = /#{ending}/#{place} { post_action @#{name}; return 200 "answered"; }
      location @#{name} { #{ENDS[ending]} rewrite ^ /fast break; #{PROXY}; }
    CONF
  elsif SUBREQUESTS[place]
    name = "#{ending}_#{place}"
    <<~CONF
      location = /#{ending}/#{place} { #{format(SUBREQUESTS[place], name)} }
      location = /#{name} {
          #{ENDS[ending]}
          #{SUBREQUEST_LOCATIONS.fetch(place, 'mruby_content_handler_code \'Nginx.rputs "answered"\';')}
      }
    CONF
  elsif ERROR_PAGES[place]
    name = "#{ending}_#{place}"
    <<~CONF
      location = /#{ending}/#{place} {
          mruby_access_handler_code 'Nginx.return Nginx::HTTP_FORBIDDEN';
          #{format(ERROR_PAGES[place], name)}
      }
      location #{place == 'error_page_path' ? '= /' : '@'}#{name}_page {
          #{ENDS[ending]}
          rewrite ^ /slow break;
          #{PROXY};
      }
    CONF
  elsif place == 'earlier_error_page'
    # a location after that of the error_page refuses the request
    <<~CONF
      location = /#{ending}/#{place} { error_page 404 = @#{ending}_refused; return 404; }
      location @#{ending}_refused { #{SET_STATUS} try_files /none @#{ending}_slow; }
      location @#{ending}_slow { #{ENDS[ending]} rewrite ^ /slow break; #{PROXY}; }
    CONF
  else
    "location = /#{ending}/#{place} { #{ENDS[ending]} #{PLACES[place]} }\n"
  end
end

# One exchange: what the client gets for the request and for the next one.
def exchange(nginx, result, ending, place, connection)
  key = "#{ending}_#{place}_#{connection}"
  path = "/#{ending}/#{place}?key=#{key}"
  # the request before this one, for which limit_req does not wait, or that has
  # the lock of the cache, or whose response the cache has
  before = { 'limit_req' => "/limited?key=#{key}", 'cache_lock' => "/cached?key=#{key}",
             'fields_held_cached' => "/cached_fast?key=#{key}",
             'answered_cached' => "/cached_fast?key=#{key}" }[place]
  if before
    holder = Thread.new do
      sock = nginx.tcp(18370)
      Http1.new(sock).request('GET', before)
      sock.close
    end
    place == 'cache_lock' ? sleep(0.05) : holder.join
  end

  sock = nginx.tcp(18370)
  client = (connection == 'http2' ? Http2 : Http1).new(sock)
  headers = connection == 'close' ? "Connection: close\r\n" : ''
  headers += "Accept-Encoding: gzip\r\n" if place == 'answered_gzip'
  headers += "X-Client: 192.0.2.1\r\n" if place.start_with?('answered_real_ip')
  # the connection closes with what is left of the body
  body = %w[request_body reading].include?(place) ? ['first', "\r\n\r\nGET /next HTTP/1.1\r\nHost: b\r\n\r\n"] : nil
  parts = [client.request(body ? 'POST' : 'GET', path, headers, body)]
  result["#{key}_fields"] = client.fields.to_a.join(' | ') if place.start_with?('fields_held', 'answered') && connection != 'http2'
  parts << client.request('GET', '/next')
  sock.close
  holder&.join
  parts.join(', ')
end

private_nginx('set_ends_request', <<~CONF) do |nginx, result|
  http {
      default_type text/plain;
      proxy_cache_path cache keys_zone=answers:128k;
      limit_req_zone $arg_key zone=limited:128k rate=3r/s;
      log_format keyed '$request_uri $status $remote_addr $realip_remote_addr $proxy_host';
      access_log logs/keyed.log keyed;
      server {
          listen 127.0.0.1:18370;
          http2 on;
          root static;

          # the request goes on after a sleep of mruby_set when an earlier
          # handler has declined
          mruby_server_rewrite_handler_code 'Nginx.return Nginx::DECLINED';

          location = /check { mruby_content_handler_code 'Nginx::Async.sleep 100; Nginx.rputs "ok"'; }
          location = /fast_check { return 200 "ok"; }
          location = /slow_check { mruby_content_handler_code 'Nginx::Async.sleep 350; Nginx.rputs "ok"'; }
          location = /auth { internal; mruby_content_handler_code 'Nginx::Async.sleep 350; Nginx.return 204'; }
          location = /fast_auth { internal; return 204; }
          location = /page {
              mruby_rewrite_handler_code '#{SUB_REQUEST}; Nginx.return Nginx::DECLINED';
              mruby_access_handler_code 'Nginx::Async.sleep 10; Nginx.return Nginx::DECLINED';
              mruby_content_handler_code 'Nginx::Async.sleep 10; Nginx.rputs "page"';
          }
          location = /limited { limit_req zone=limited; #{PROXY}/fast; }
          location = /cached { #{CACHE} }
          location = /cached_fast { #{CACHE.sub('/slow', '/fast')} }
          location @slow { rewrite ^ /slow break; #{PROXY}; }
          location @slow_text { mruby_set_code $text '#{SET_TEXT}'; rewrite ^ /slow break; #{PROXY}; }
          location @slow_declined {
              mruby_set_code $text '#{SET_TEXT}; #{SUB_REQUEST}; Nginx.return Nginx::DECLINED';
              rewrite ^ /slow break;
              #{PROXY};
          }
          location = /next { return 200 "next"; }
          location = /after { internal; #{PROXY}/after; }
          location = /resumed { mruby_content_handler_code 'Nginx.rputs $resumed.to_i'; }

  #{locations.join.gsub(/^/, ' ' * 8)}
      }
  }
CONF
  static = File.join(nginx.dir, 'static')
  FileUtils.mkdir_p(static)
  File.write(File.join(static, 'file'), 'part' * 10)
  File.write(File.join(static, 'large'), 'part' * 10_000)
  File.write(File.join(static, 'larger'), 'part' * 50_000)
  exchanges = EXCHANGES.flat_map { |ending, place| %w[keep close http2].map { |c| [ending, place, c] } }
  # nginx has 64 connections
  exchanges.each_slice(12) do |slice|
    slice.to_h { |e| [e.join('_'), Thread.new { exchange(nginx, result, *e) }] }.each { |key, thread| result[key] = thread.value }
  end
  File.foreach(File.join(nginx.dir, 'logs', 'keyed.log')) do |line|
    key, status, *logged = line[/key=(.*)/, 1].to_s.split
    result["#{key}_logged"] = logged.join(' ') if key.to_s.include?('_answered_real_ip')
    result["#{key}_status"] = status if (STARTED + POST_ACTIONS + [AFTER]).any? { |place| key.to_s.include?("_#{place}_") }
  end
  result['resumed'] = Http1.new(nginx.tcp(18370)).request('GET', '/resumed')
  result['after'] = $after.size
  result['errors'] = nginx.logged(/nginx has no response for the status 200 /).size
  alerts = nginx.logged(/\[alert\] \d+#\d+: (?:\*\d+ )?(.*)/).map { |line| line[/\A[^,]*/] }.uniq
  result['alerts'] = alerts.join(' | ') unless alerts.empty?
end
