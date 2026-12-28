#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose handlers make a
# subrequest and do not wait for it, and sends requests to them. It runs with CRuby,
# like the other helpers in this directory, for test/t/cases/sub_request_not_waited.rb.
#
# Usage: ruby test/t/cases/_sub_request_not_waited.rb
#
# Ports: 18370, 18371 with TLS, and 18372 for an upstream.
#
# The script prints the lines that private_nginx describes, and
# - one line "delay NAME=VALUE" for each request whose subrequest nginx delays with
#   limit_req: VALUE is the status and the text of the response to it and to the next
#   request of the connection, with " closed" when nginx has closed the connection
#   within LIMIT;
# - one line "answer NAME=VALUE" for each request whose subrequest gets a large or slow
#   answer, with a VALUE as above;
# - one line "body NAME CLIENT=VALUE" for each request whose body does not come with
#   the header: NAME is that of BODIES, and CLIENT what the client does. VALUE is what
#   "delay" has, or "gone" when the client closes the connection itself. For a request
#   with TLS, the line starts with "tls";
# - "unread length" and "unread chunked", what Nginx::Request#body_json raises in a
#   post_action whose location reads the body, when the body of a request that has left a
#   subrequest has not come to its end;
# - "proxied", what "delay" has, for a request whose rewrite handler leaves a subrequest
#   and whose proxy_pass waits for the rest of the body, which does not come;
# - "key_update", the first line of the response to a request after a client with TLS 1.3
#   has sent a part of a body and asked for new keys without reading, until nginx cannot
#   write;
# - "ended", the names of the requests whose subrequest ran to its end;
# - "connections", the number of connections that nginx still has after all of these;
# - "next", the first line of the response to a request after them, and "alerts", the
#   number of alerts in the error log.

require_relative '_private_nginx'
require 'fiddle'
require 'io/nonblock'
require 'openssl'
require 'tmpdir'

LIMIT = 5 # seconds in which nginx closes the connection of a body that does not come

# The block runs inside a method written in C, so sub_request raises when it waits, and
# the code goes on while the subrequest still runs.
LEFT = lambda do |path|
  "begin; \"x\".gsub(/x/) { Nginx::Async::HTTP.sub_request \"/#{path}\"; \"y\" }; rescue FiberError; end; "
end
CONTENT = ->(code) { "mruby_content_handler_code '#{code}';" }
TEXT = 'Nginx.rputs "text"'.freeze
# adds the name of the request that made the subrequest to those that ended
ENDED = '$ended = ($ended || []) << Nginx::Request.new.unparsed_uri[1..-1]; '.freeze

DELAYS = {
  'text' => CONTENT[LEFT['limited'] + TEXT],
  # the handler waits as well
  'sleep' => CONTENT["#{LEFT['limited']}Nginx::Async.sleep 100; #{TEXT}"],
  # nginx delays the response itself
  'limit_rate' => "limit_rate 500; #{CONTENT["#{LEFT['limited']}Nginx.rputs \"text\" * 150"]}",
  # the subrequest has waited, or its upstream has answered, before nginx delays it
  'redirect' => CONTENT[LEFT['redirect'] + TEXT],
  'error_page' => CONTENT[LEFT['error_page'] + TEXT],
  # the copy of the mirror module runs in the background, and so do its subrequests
  'mirror' => "mirror /copy; #{CONTENT[TEXT]}",
  'mirror_wait' => "mirror /copy_wait; #{CONTENT[TEXT]}"
}.freeze

DECLINED = 'Nginx.return Nginx::DECLINED'.freeze
SERVICE = 'proxy_pass http://127.0.0.1:18370'.freeze

# Nobody gets the answer to the subrequest.
ANSWERS = {
  # larger than the memory that nginx has for the answer to a subrequest
  'large' => CONTENT[LEFT['large'] + TEXT],
  # larger than the buffers of proxy_pass, which has no file for it
  'without_file' => CONTENT[LEFT['without_file'] + TEXT],
  # in parts, while nginx delays the response itself
  'in_parts' => "limit_rate 500; #{CONTENT["#{LEFT['in_parts']}Nginx.rputs \"text\" * 150"]}",
  # the subrequest starts while nginx puts the response together from its parts
  'slices' => 'mirror /copy_later; if ($uri) { set $any 1; } slice 100; ' \
              "proxy_set_header Range $slice_range; #{SERVICE}/part;"
}.freeze

# The requests with a body, by the location of the subrequest or by how they end.
BODIES = {
  'service' => CONTENT[LEFT['service'] + TEXT],
  'slow_service' => CONTENT[LEFT['slow_service'] + TEXT],
  'late_service' => CONTENT[LEFT['late_service'] + TEXT],
  'slow' => CONTENT[LEFT['slow'] + TEXT],
  'status' => CONTENT["#{LEFT['slow_service']}Nginx.return 403"],
  # an error_page moves the subrequest to the location of a service that answers later
  'moved_service' => CONTENT[LEFT['moved_service'] + TEXT],
  'moved_content' => CONTENT[LEFT['moved_content'] + TEXT],
  'moved_rewrite' => CONTENT[LEFT['moved_rewrite'] + TEXT],
  'moved_and_waits' => CONTENT[LEFT['moved_and_waits'] + TEXT],
  # the subrequest starts in the location of the post_action
  'post_action' => "post_action /after; #{CONTENT[TEXT]}",
  # it runs on while the request goes there
  'to_return' => "mruby_rewrite_handler_code '#{LEFT['slower_service']}#{DECLINED}'; auth_request /allowed; " \
                 "post_action /return; #{CONTENT[TEXT]}",
  'to_named' => "mruby_rewrite_handler_code '#{LEFT['slower_service']}#{DECLINED}'; auth_request /allowed; " \
                "post_action @named; #{CONTENT[TEXT]}",
  'to_wait' => "post_action /allowed_403; #{CONTENT["#{LEFT['slower_service']}Nginx.return Nginx::ERROR"]}",
  '408_to_wait' => "post_action /allowed_403; #{CONTENT["#{LEFT['slower_service']}Nginx.return 408"]}",
  # the response comes from an upstream that does not get the body
  'upstream' => "mruby_rewrite_handler_code '#{LEFT['slower_service']}#{DECLINED}'; auth_request /allowed; " \
                'set $memcached_key key; memcached_pass 127.0.0.1:18372;',
  # nginx reads no body for the copy of the mirror module, whose handler makes the
  # subrequest
  'copy_leaves' => "mirror /copy_leaves; mirror_request_body off; #{CONTENT[TEXT]}",
  'copy_waits' => "mirror /copy_waits; mirror_request_body off; #{CONTENT[TEXT]}",
  # the rest of the body comes before the subrequest starts, and the copy runs longer
  # than nginx waits for a body
  'copy_sleeps' => "mirror /copy_sleeps; mirror_request_body off; lingering_timeout 600ms; #{CONTENT[TEXT]}"
}.freeze
TLS_BODIES = %w[slow_service moved_service status to_wait].freeze
# The upstream of these takes no POST.
GET = %w[upstream].freeze
# The clients of these do not wait for the response, or get none.
EARLY = %w[to_return to_named to_wait 408_to_wait].freeze

# What the clients of a request do (body).
CLIENTS = Hash.new(%w[closed reset stopped late]).merge(
  # nginx ends the subrequest when it cannot send the response
  'to_return' => %w[closed stopped],
  'to_named' => %w[closed stopped],
  'to_wait' => %w[closed reset stopped],
  '408_to_wait' => %w[closed reset stopped],
  'upstream' => %w[stopped late],
  'copy_waits' => %w[later late],
  'copy_sleeps' => %w[late]
).freeze

def location(path, directives)
  "location = /#{path} { #{directives} }"
end

FILTER = "mruby_output_header_filter_code '#{ENDED}';".freeze

LOCATIONS = [
  *DELAYS.map { |name, directives| location("delay_#{name}", directives) },
  *ANSWERS.map { |name, directives| location("answer_#{name}", directives) },
  *BODIES.flat_map { |name, directives| CLIENTS[name].map { |client| location("#{name}_#{client}", directives) } },
  location('limited', "limit_req zone=limited burst=50; #{CONTENT["#{ENDED}Nginx.rputs \"limited\""]}"),
  location('redirect', CONTENT['Nginx::Async.sleep 10; Nginx.redirect "/limited"']),
  location('error_page', "proxy_intercept_errors on; error_page 403 = /limited; #{SERVICE}/403;"),
  location('after', CONTENT["#{LEFT['slow_service']}Nginx::Async.sleep 10; Nginx.return 403"]),
  location('unread', "post_action /unread_after; #{CONTENT[LEFT['slow_service'] + TEXT]}"),
  location('unread_after', 'mruby_enable_read_request_body on; ' \
                           "#{CONTENT['begin; Nginx::Request.new.body_json("a"); rescue => e; $unread = e.message; end']}"),
  location('unread_message', CONTENT['Nginx.rputs $unread.to_s']),
  location('proxied', "mruby_rewrite_handler_code '#{LEFT['service']}#{DECLINED}'; #{SERVICE}/200;"),
  location('large', "#{FILTER} #{SERVICE}/large_200;"),
  location('without_file', "subrequest_output_buffer_size 1m; proxy_max_temp_file_size 0; #{FILTER} #{SERVICE}/large_200;"),
  location('in_parts', "proxy_buffering off; #{FILTER} #{SERVICE}/parts_200;"),
  location('return', 'return 200;'),
  'location @named { return 200; }',
  location('allowed', CONTENT['Nginx::Async.sleep 100; Nginx.return 204']),
  location('allowed_403', "auth_request /allowed; #{CONTENT['Nginx.return 403']}"),
  location('copy', CONTENT["#{LEFT['limited']}Nginx.rputs \"copy\""]),
  location('copy_leaves', CONTENT["#{LEFT['slower_service']}Nginx.rputs \"copy\""]),
  location('copy_later', CONTENT["Nginx::Async.sleep 30; #{LEFT['slow_service']}Nginx.rputs \"copy\""]),
  location('copy_waits', CONTENT["Nginx::Async::HTTP.sub_request \"/slower\"; #{ENDED}Nginx.rputs \"copy\""]),
  location('copy_sleeps', CONTENT["Nginx::Async.sleep 100; #{'Nginx::Async::HTTP.sub_request "/slower"; ' * 2}" \
                                  "#{ENDED}Nginx.rputs \"copy\""]),
  location('slower', "#{SERVICE}/slower_200;"),
  location('copy_wait', CONTENT['Nginx::Async::HTTP.sub_request "/limited"; Nginx.rputs "copy"']),
  location('service', "#{FILTER} #{SERVICE}/200;"),
  location('slow_service', "#{FILTER} #{SERVICE}/slow_200;"),
  location('late_service', "mruby_rewrite_handler_code 'Nginx::Async.sleep 50; #{DECLINED}'; #{FILTER} #{SERVICE}/200;"),
  location('moved_service', "proxy_intercept_errors on; error_page 403 = /slower_service; #{SERVICE}/403;"),
  location('moved_content', "error_page 403 = /slower_service; #{CONTENT['Nginx::Async.sleep 50; Nginx.return 403']}"),
  location('moved_rewrite', 'error_page 403 = /slower_service; ' \
                            "mruby_rewrite_handler_code 'Nginx::Async.sleep 50; Nginx.return 403'; #{CONTENT[TEXT]}"),
  location('moved_and_waits', "proxy_intercept_errors on; error_page 403 = /waits; #{SERVICE}/403;"),
  location('waits', "mruby_rewrite_handler_code 'Nginx::Async.sleep 400; #{DECLINED}'; #{FILTER} #{SERVICE}/slow_200;"),
  location('slower_service', "#{FILTER} #{SERVICE}/slower_200;"),
  # longer than the time in which nginx waits for the rest of a body
  location('slow', CONTENT["Nginx::Async.sleep 700; #{ENDED}"]),
  location('slower_200', CONTENT["Nginx::Async.sleep 500; #{TEXT}"]),
  location('200', CONTENT[TEXT]),
  location('slow_200', CONTENT["Nginx::Async.sleep 100; #{TEXT}"]),
  location('large_200', CONTENT['Nginx.rputs "text" * 100_000']),
  location('parts_200', "limit_rate 300; #{CONTENT['Nginx.rputs "text" * 100']}"),
  location('part', "mruby_access_handler_code 'Nginx::Async.sleep 30; #{DECLINED}'; alias response;"),
  location('403', CONTENT['Nginx.return 403']),
  location('next', CONTENT['Nginx.rputs "next"']),
  location('ended', CONTENT['Nginx.rputs $ended.sort.join(" ")']),
  location('connections', 'stub_status;')
].freeze

HOST = "Host: localhost\r\n".freeze
NEXT = "GET /next HTTP/1.1\r\n#{HOST}Connection: close\r\n\r\n".freeze

# The status and the text of each response in data.
def responses(data)
  data.split('HTTP/1.1 ').drop(1).map do |response|
    [response[0, 3], response.split("\r\n\r\n", 2)[1].to_s[/text|next/]].compact.join(' ')
  end.join(', ')
end

# What nginx sends after data until it closes the connection, and whether it did so in
# LIMIT.
def read(sock, data = ''.b)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
  while (left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)).positive?
    chunk = sock.read_nonblock(4096, exception: false)
    return "#{responses(data)} closed" if chunk.nil?

    chunk == :wait_readable ? IO.select([sock.to_io], nil, nil, left) : data << chunk
  end
  responses(data)
rescue Errno::ECONNRESET, OpenSSL::SSL::SSLError
  "#{responses(data)} reset"
end

def tls(tcp)
  context = OpenSSL::SSL::SSLContext.new
  context.verify_mode = OpenSSL::SSL::VERIFY_NONE
  OpenSSL::SSL::SSLSocket.new(tcp, context).tap(&:connect)
end

def with_next(nginx, name)
  sock = nginx.tcp(18370)
  sock.write("GET /#{name} HTTP/1.1\r\n#{HOST}\r\n#{NEXT}")
  read(sock)
ensure
  sock&.close
end

# The client sends the header and the first part of the body, reads the response (but not
# for EARLY), and then
# - closed: closes the connection;
# - later: closes the connection after a second;
# - reset: ends its side of the connection, and then resets it, so that nginx gets two
#   events;
# - stopped: sends nothing more;
# - late: sends the rest, and the next request.
def body(nginx, name, client, with_tls: false)
  tcp = nginx.tcp(with_tls ? 18371 : 18370)
  sock = with_tls ? tls(tcp) : tcp
  sock.write("#{GET.include?(name) ? 'GET' : 'POST'} /#{name}_#{client}#{'?tls' if with_tls} HTTP/1.1\r\n#{HOST}" \
             "Content-Length: 40\r\n\r\npart ")
  data = EARLY.include?(name) ? ''.b : sock.readpartial(4096)
  case client
  when 'closed' then return 'gone'
  when 'later'
    sleep 1
    return 'gone'
  when 'reset'
    tcp.close_write
    sleep 0.02
    tcp.setsockopt(Socket::Option.linger(true, 0))
    return 'gone'
  when 'late' then sock.write("#{'x' * 35}#{NEXT}")
  end
  read(sock, data)
rescue EOFError
  ' closed'
ensure
  tcp&.close
end

# Calls OpenSSL itself, with which the extension of Ruby is linked: its key updates are
# not in the API of Ruby.
def key_updates(nginx)
  lib = Fiddle.dlopen($LOADED_FEATURES.grep(%r{/openssl\.(so|bundle)\z}).first)
  call = lambda do |name, *args|
    types = args.map { |arg| arg.is_a?(Fiddle::Pointer) || arg.is_a?(String) ? Fiddle::TYPE_VOIDP : Fiddle::TYPE_LONG }
    returns = name.end_with?('_new', '_method') ? Fiddle::TYPE_VOIDP : Fiddle::TYPE_INT
    Fiddle::Function.new(lib[name], types, returns).call(*args)
  end
  tcp = nginx.tcp(18371)
  tcp.setsockopt(:SOCKET, :RCVBUF, 4096)
  tcp.setsockopt(:SOCKET, :SNDTIMEO, [1, 0].pack('l_2'))
  tcp.nonblock = false
  context = call['SSL_CTX_new', call['TLS_client_method']]
  call['SSL_CTX_ctrl', context, 123, 0x0304, 0] # SSL_CTRL_SET_MIN_PROTO_VERSION, TLS 1.3
  ssl = call['SSL_new', context]
  call['SSL_set_fd', ssl, tcp.fileno]
  raise 'SSL_connect failed' unless call['SSL_connect', ssl] == 1

  request = "POST /slow_stopped HTTP/1.1\r\n#{HOST}Content-Length: 40\r\n\r\npart "
  call['SSL_write', ssl, request, request.bytesize]
  sleep 0.1
  update, handshake = %w[SSL_key_update SSL_do_handshake].map { |name| lib[name] }
  update = Fiddle::Function.new(update, [Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
  handshake = Fiddle::Function.new(handshake, [Fiddle::TYPE_VOIDP], Fiddle::TYPE_INT)
  # more than the 4 KB of the listen directive and the buffer of the client have room for
  50_000.times { break unless update.call(ssl, 1) == 1 && handshake.call(ssl) == 1 }
ensure
  tcp&.close
end

# The upstream, which answers after the time in which nginx waits for the rest of a body.
def start_upstream
  server = TCPServer.new('127.0.0.1', 18372)
  Thread.new do
    loop do
      Thread.new(server.accept) do |sock|
        sock.readpartial(4096)
        sleep 0.5
        sock.write("VALUE key 0 4\r\ntext\r\nEND\r\n")
      rescue SystemCallError, EOFError
        nil
      ensure
        sock.close
      end
    end
  end
end

def certificate(dir)
  key = OpenSSL::PKey::EC.generate('prime256v1')
  cert = OpenSSL::X509::Certificate.new
  cert.version = 2
  cert.serial = 1
  cert.subject = cert.issuer = OpenSSL::X509::Name.new([%w[CN localhost]])
  cert.public_key = key
  cert.not_before = Time.now - 3600
  cert.not_after = Time.now + 86_400
  cert.sign(key, OpenSSL::Digest.new('SHA256'))
  File.write(File.join(dir, 'cert.pem'), cert.to_pem)
  File.write(File.join(dir, 'key.pem'), key.to_pem)
end

blocks = <<~CONF
  http {
      limit_req_zone $server_name zone=limited:1m rate=20r/s;
      keepalive_timeout 1s;
      lingering_timeout 300ms;
      client_body_timeout 500ms;
      server {
          listen 127.0.0.1:18370;
          listen 127.0.0.1:18371 ssl sndbuf=4k;
          ssl_certificate CERTIFICATES/cert.pem;
          ssl_certificate_key CERTIFICATES/key.pem;
          server_name localhost;
          #{LOCATIONS.join("\n")}
      }
  }
CONF

certificates = Dir.mktmpdir
certificate(certificates)
start_upstream
private_nginx('sub_request_not_waited', blocks.gsub('CERTIFICATES', certificates)) do |nginx, result|
  File.write(File.join(nginx.dir, 'response'), 'text' * 100)
  get = lambda do |path|
    nginx.exchange(nginx.tcp(18370), "GET #{path} HTTP/1.1\r\n#{HOST}Connection: close\r\n\r\n")
  end
  # nginx delays each request to the location after this one
  get['/limited']

  { 'delay' => DELAYS, 'answer' => ANSWERS }.each do |kind, requests|
    requests.keys.map do |name|
      Thread.new { result["#{kind} #{name}"] = with_next(nginx, "#{kind}_#{name}") }
    end.each(&:join)
  end
  # nginx has 64 connections, and a service takes two more for each request
  requests = BODIES.keys.map { |name| [name, false] } + TLS_BODIES.map { |name| [name, true] }
  requests.flat_map { |name, with_tls| CLIENTS[name].map { |client| [name, client, with_tls] } }.each_slice(8) do |some|
    some.map do |name, client, with_tls|
      Thread.new do
        result["#{'tls ' if with_tls}body #{name} #{client}"] = body(nginx, name, client, with_tls: with_tls)
      end
    end.each(&:join)
  end

  part = lambda do |path, header, data|
    sock = nginx.tcp(18370)
    sock.write("POST #{path} HTTP/1.1\r\n#{HOST}#{header}\r\n\r\n#{data}")
    read(sock).tap { sock.close }
  end
  { 'length' => ['Content-Length: 40', '{"a":'],
    'chunked' => ['Transfer-Encoding: chunked', "9\r\n{\"a\":"] }.each do |form, (header, data)|
    part['/unread', header, data]
    result["unread #{form}"] = get['/unread_message'].split("\r\n\r\n", 2)[1]
  end
  result['proxied'] = part['/proxied', 'Content-Length: 40', 'part ']

  # the slowest subrequests, and the time for which nginx keeps an idle connection
  sleep 2
  result['ended'] = get['/ended'].split("\r\n").last(3).find { |line| line.include?('slow') }
  result['connections'] = get['/connections'][/Active connections: (\d+)/, 1].to_i - 1
  key_updates(nginx)
  result['key_update'] = get['/next'].lines.first.to_s.chomp
  result['next'] = get['/next'].lines.first.chomp
  result['alerts'] = nginx.logged(/\[alert\]/).size
end
FileUtils.rm_rf(certificates)
