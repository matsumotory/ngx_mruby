#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) in front of an
# upstream that reports, byte for byte, the header lines that say how long the
# body of a request is, and the body. It runs with CRuby, like the other
# helpers in this directory, for test/t/cases/request_length_headers.rb.
#
# Usage: ruby test/t/cases/_request_length_headers.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# /change runs the hook script test/html/request_header_fields.rb, whose query
# names the changes of the request headers ("-NAME" deletes, "NAME:VALUE"
# assigns, "NAME:VALUE,VALUE" assigns an Array); /copy assigns every header of
# the client but Host to itself. The script prints one line "KEY=VALUE" for
# each request below, with the response of the upstream, and the lines that
# private_nginx describes.

require_relative '_private_nginx'

# Answers one request on each connection with "LINES|BODY": the lines that are
# named Content-Length or Transfer-Encoding, in any case and with "_" for "-",
# as they arrived, and the body that they announce, or what came of it within a
# second.
class LengthUpstream
  def initialize(port)
    @server = TCPServer.new('127.0.0.1', port)
    Thread.new { loop { Thread.new(@server.accept) { |sock| serve(sock) } } }
  end

  private

  def serve(sock)
    data = ''.b
    nil while !data.include?("\r\n\r\n") && fill(sock, data)
    head, data = data.split("\r\n\r\n", 2)
    lines = head.to_s.split("\r\n").drop(1).select { |l| l =~ /\A(?:content[-_]length|transfer[-_]encoding)\s*:/i }
    answer = "#{lines.join(', ')}|#{body(sock, data.to_s, lines)}"
    sock.write("HTTP/1.1 200 OK\r\nContent-Length: #{answer.bytesize}\r\nConnection: close\r\n\r\n#{answer}")
  rescue Errno::ECONNRESET, Errno::EPIPE
    nil
  ensure
    sock.close
  end

  def body(sock, data, lines)
    if lines.any? { |l| l =~ /\Atransfer-encoding:.*chunked/i }
      nil while !data.end_with?("0\r\n\r\n") && fill(sock, data)
      data = data.gsub(/\h+\r\n(.*?)\r\n/m, '\1').delete("\r\n")
    else
      length = lines.join("\n")[/^content-length:\s*(\d+)/i, 1].to_i
      nil while data.bytesize < length && fill(sock, data)
    end
    data
  end

  # nil at the end of the connection, or when nothing comes for a second
  def fill(sock, data)
    return nil unless IO.select([sock], nil, nil, 1)

    chunk = sock.readpartial(4096)
    data << chunk
  rescue EOFError
    nil
  end
end

BODY = "Content-Length: 5\r\n\r\nhello"
CHUNKED = "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

REQUESTS = {
  # every header of the client assigned again
  'copy_length' => ['/copy', BODY],
  'copy_chunked' => ['/copy', CHUNKED],
  'copy_chunked_unbuffered' => ['/copy_unbuffered', CHUNKED, "0\r\n\r\n"],
  'copy_none' => ['/copy', nil],
  # one name assigned, without a body and with one
  'length_none' => ['/change?Content-Length:3', nil],
  'length_body' => ['/change?Content-Length:3', BODY],
  'length_chunked' => ['/change?Content-Length:3', CHUNKED],
  'length_array' => ['/change?Content-Length:3,4', BODY],
  'encoding_none' => ['/change?Transfer-Encoding:chunked', nil],
  'encoding_body' => ['/change?Transfer-Encoding:chunked', BODY],
  # other spellings of the names
  'spelling_none' => ['/change?content-length:3&CONTENT_LENGTH:3&transfer_encoding:chunked&TRANSFER-ENCODING:chunked', nil],
  'spelling_body' => ['/change?content-length:3&CONTENT_LENGTH:3&transfer_encoding:chunked&TRANSFER-ENCODING:chunked', BODY],
  # after a delete
  'deleted_body' => ['/change?-Content-Length&Content-Length:3', BODY],
  'deleted_chunked' => ['/change?-Transfer-Encoding&Transfer-Encoding:chunked&Content-Length:3', CHUNKED],
  # in the location of a subrequest, which has no body
  'subrequest_none' => ['/subrequest?Content-Length:3', nil],
  'subrequest_body' => ['/subrequest?Content-Length:3&Transfer-Encoding:chunked', BODY],
  # what the script and nginx have afterwards
  'read_none' => ['/read?Content-Length:3&Transfer-Encoding:chunked', nil],
  'read_body' => ['/read?Content-Length:3&Transfer-Encoding:chunked', BODY],
  'read_nil' => ['/read_nil', BODY]
}.freeze

LengthUpstream.new(18371)
script = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html', 'request_header_fields.rb')
copy = <<~RUBY
  h = Nginx::Request.new.headers_in
  h.all.each { |name, value| h[name] = value unless name == "Host" }
  Nginx.return Nginx::DECLINED
RUBY
private_nginx('request_length_headers', <<~CONF) do |nginx, result|
  http {
      access_log off;
      server {
          listen 127.0.0.1:18370;
          proxy_http_version 1.1;
          proxy_set_header Connection close;

          location = /copy {
              mruby_rewrite_handler_code '#{copy}';
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /copy_unbuffered {
              mruby_rewrite_handler_code '#{copy}';
              proxy_request_buffering off;
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /change {
              mruby_rewrite_handler #{script};
              proxy_pass http://127.0.0.1:18371/;
          }
          location = /subrequest {
              mruby_rewrite_handler_code '
                Nginx::Async::HTTP.sub_request "/change", Nginx::Var.new.args
                Nginx.rputs Nginx::Async::HTTP.last_response.body
              ';
          }
          location = /read {
              mruby_rewrite_handler #{script};
              mruby_content_handler_code '
                h = Nginx::Request.new.headers_in
                v = Nginx::Var.new
                Nginx.rputs [h["Content-Length"], h["Transfer-Encoding"], v.content_length, v.http_content_length].inspect
              ';
          }
          location = /read_nil {
              mruby_content_handler_code '
                h = Nginx::Request.new.headers_in
                h["Content-Length"] = nil
                Nginx.rputs h["Content-Length"].inspect
              ';
          }
      }
  }
CONF
  REQUESTS.each do |key, (path, body, later)|
    request = "#{body ? 'POST' : 'GET'} #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n#{body || "\r\n"}"
    sock = nginx.tcp(18370)
    if later
      # nginx has a part of the body when it sends the header to the upstream
      sock.write(request.delete_suffix!(later))
      sleep 0.5
      request = later
    end
    result[key] = nginx.exchange(sock, request).split("\r\n\r\n", 2)[1].to_s.inspect
  end
end
