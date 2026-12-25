#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with pages of an
# upstream that go through an output body filter and include a response of a
# second upstream, and both upstreams, and prints what the client gets. It runs
# with CRuby, like the other helpers in this directory, for
# test/t/cases/request_body_kept.rb.
#
# Usage: ruby test/t/cases/_request_body_kept.rb
#
# Ports: 18370 for nginx and 18371 for the upstreams.
#
# It prints one "key=value" line for each observation, and the lines that
# private_nginx describes:
#   LOCATION SIZE    the status and the body of the response to a POST with a
#                    body of SIZE bytes. The second upstream answers with the
#                    number of bytes that it got, or with "another body".
#                    LOCATION is ssi or addition, the module of nginx that
#                    makes the include. "without length" after it is for a first
#                    upstream that gives no Content-Length, for which the code of
#                    the body filter does not run.

require_relative '_private_nginx'

# nginx keeps the shorter body in memory and writes the longer one, which is
# above client_body_buffer_size, to a file.
SIZES = [1000, 200_000].freeze

def request_body(size)
  ('0123456789abcdef' * (size / 16 + 1))[0, size]
end

def answer(path, body)
  return body == request_body(body.bytesize) ? body.bytesize.to_s : 'another body' if path == '/received'

  path == '/ssi' ? 'the page [<!--# include virtual="/part" -->]' : 'the page'
end

upstream = TCPServer.new('127.0.0.1', 18371)
Thread.new do
  loop do
    sock = upstream.accept
    head = ''.b
    head << sock.readpartial(4096) until head.include?("\r\n\r\n")
    head, body = head.split("\r\n\r\n", 2)
    body << sock.readpartial(65_536) while body.bytesize < head[/^Content-Length: (\d+)/i, 1].to_i
    path, query = head.split(' ')[1].split('?', 2)
    text = answer(path, body)
    length = "Content-Length: #{text.bytesize}\r\n" unless query
    sock.write("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n#{length}\r\n#{text}")
  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
    nil
  ensure
    sock&.close
  end
end

private_nginx('request_body_kept', <<~'CONF') do |nginx, result|
  http {
      access_log off;

      server {
          listen 127.0.0.1:18370;

          location = /part {
              proxy_pass http://127.0.0.1:18371/received;
          }

          location = /ssi {
              ssi on;
              proxy_pass http://127.0.0.1:18371;
              mruby_output_body_filter_code 'f = Nginx::Filter.new; f.body = f.body + "!"';
          }
          location = /addition {
              add_after_body /part;
              proxy_pass http://127.0.0.1:18371;
              mruby_output_body_filter_code 'f = Nginx::Filter.new; f.body = f.body + "!"';
          }
      }
  }
CONF
  { 'ssi' => '/ssi', 'ssi without length' => '/ssi?1', 'addition' => '/addition',
    'addition without length' => '/addition?1' }.to_a.product(SIZES).each do |(location, path), size|
    raw = nginx.exchange(nginx.tcp(18370), "POST #{path} HTTP/1.0\r\nContent-Length: #{size}\r\n\r\n#{request_body(size)}")
    head, body = raw.split("\r\n\r\n", 2)
    result["#{location} #{size}"] = "#{head.to_s.split(' ')[1]} #{body.to_s.gsub(/\s*\r?\n/, ' ')}"
  end
end
