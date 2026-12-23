#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) whose handlers
# assign Transfer-Encoding with Nginx::Headers_out#[]=, and an upstream that
# sends a response without a length, and prints how each response is framed. It
# runs with CRuby, like the other helpers in this directory, for
# test/t/cases/response_transfer_encoding.rb.
#
# Usage: ruby test/t/cases/_response_transfer_encoding.rb
#
# Ports: 18370 for nginx and 18371 for the upstream.
#
# The script prints one line "KEY=LINES|BODY" for each request below, with the
# lines Content-Length, Transfer-Encoding and X-Copied of the response, sorted,
# and its body as it arrived, and the lines that private_nginx describes.

require_relative '_private_nginx'

upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  loop do
    sock = upstream.accept
    head = ''.b
    head << sock.readpartial(4096) until head.include?("\r\n\r\n")
    sock.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")
    sock.close
  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
    nil
  end
end

REQUESTS = {
  'output' => ['/output', '1.1'],
  'output_http10' => ['/output', '1.0'],
  'spelling' => ['/spelling', '1.1'],
  'array' => ['/array', '1.1'],
  'copied' => ['/copied', '1.1'],
  'phase' => ['/phase', '1.1'],
  'file' => ['/file', '1.1'],
  'unknown_length' => ['/unknown_length', '1.1'],
  'unknown_length_http10' => ['/unknown_length', '1.0'],
  'read' => ['/read', '1.1']
}.freeze

dir = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'private_nginx', 'response_transfer_encoding')
private_nginx('response_transfer_encoding', <<~CONF) do |nginx, result|
  http {
      access_log off;
      server {
          listen 127.0.0.1:18370;

          location = /output {
              mruby_content_handler_code '
                Nginx::Request.new.headers_out["Transfer-Encoding"] = "chunked"
                Nginx.rputs "hello"
              ';
          }
          location = /spelling {
              mruby_content_handler_code '
                Nginx.rputs "hello"
                h = Nginx::Request.new.headers_out
                h["transfer-encoding"] = "chunked"
                h["TRANSFER-ENCODING"] = "chunked"
              ';
          }
          location = /array {
              mruby_content_handler_code '
                Nginx::Request.new.headers_out["Transfer-Encoding"] = ["gzip", "chunked"]
                Nginx.rputs "hello"
              ';
          }
          # the headers of another response, given to this one
          location = /copied {
              mruby_content_handler_code '
                h = Nginx::Request.new.headers_out
                { "X-Copied" => "1", "Transfer-Encoding" => "chunked" }.each { |name, value| h[name] = value }
                Nginx.rputs "hello"
              ';
          }
          location = /phase {
              mruby_rewrite_handler_code '
                Nginx::Request.new.headers_out["Transfer-Encoding"] = "chunked"
                Nginx.return Nginx::DECLINED
              ';
              alias #{dir}/logs/file.txt;
          }
          location = /file {
              mruby_output_header_filter_code 'Nginx::Request.new.headers_out["Transfer-Encoding"] = "chunked"';
              alias #{dir}/logs/file.txt;
          }
          # nginx sends this one in chunks to a client of HTTP/1.1
          location = /unknown_length {
              mruby_output_header_filter_code 'Nginx::Request.new.headers_out["Transfer-Encoding"] = "identity"';
              proxy_pass http://127.0.0.1:18371;
          }
          location = /read {
              mruby_content_handler_code '
                h = Nginx::Request.new.headers_out
                h["Transfer-Encoding"] = "chunked"
                Nginx.rputs [h["Transfer-Encoding"], h.all.key?("Transfer-Encoding")].inspect
              ';
          }
      }
  }
CONF
  File.write(File.join(nginx.dir, 'logs', 'file.txt'), 'hello')
  REQUESTS.each do |key, (path, version)|
    raw = nginx.exchange(nginx.tcp(18370), "GET #{path} HTTP/#{version}\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    lines = head.to_s.split("\r\n").select { |l| l =~ /\A(?:content-length|transfer-encoding|x-copied):/i }
    result[key] = "#{lines.sort.join(', ')}|#{body}".inspect
  end
end
