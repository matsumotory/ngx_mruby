#!/usr/bin/env ruby
# Starts a TLS origin on 18269 with the certificate certverify-good (a
# subjectAltName of 127.0.0.1) that test.sh generated into the html/ of the
# installed nginx, drives /read?limit=N of the test nginx
# (test/conf/conf.d/110-polarssl-ssl-read-limit.conf, port 18268) for each
# limit given on the command line, prints "<limit>=<answer>" for each, and
# stops the origin. The origin runs in a thread of this script, because the
# test nginx has one worker, which blocks in the handler while it reads.
#
# The origin answers any request with "HTTP/1.0 200 OK", a Content-Length
# header and a body of 20,000 digits ("0123456789" repeated), 20,042 bytes in
# all, and closes with a close_notify. OpenSSL sends it in two TLS records,
# since a record holds 16,384 bytes of data at most.
# test/t/cases/polarssl_ssl_read_limit.rb runs this file and checks the lines.

require 'socket'
require 'net/http'
require 'openssl'

LIMIT = 30 # seconds for the origin and the client to listen
CLIENT = 18268
ORIGIN = 18269
HTML = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
BODY = '0123456789' * 2000
RESPONSE = "HTTP/1.0 200 OK\r\nContent-Length: #{BODY.size}\r\n\r\n#{BODY}"

def port_open?(port)
  TCPSocket.new('127.0.0.1', port).close
  true
rescue StandardError
  false
end

def wait_port(port)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + LIMIT
  sleep 0.1 until port_open?(port) || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
  port_open?(port)
end

server = nil
begin
  crt = File.join(HTML, 'certverify-good.crt')
  key = File.join(HTML, 'certverify-good.key')
  unless File.exist?(crt) && File.exist?(key)
    puts "error=missing certificate #{crt}"
    exit 0
  end
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.cert = OpenSSL::X509::Certificate.new(File.read(crt))
  ctx.key = OpenSSL::PKey.read(File.read(key))
  server = TCPServer.new('127.0.0.1', ORIGIN)
  Thread.new do
    loop do
      raw = begin
              server.accept
            rescue StandardError
              break
            end
      # Each connection in its own thread, so that the TCP probe of wait_port
      # does not hold up the next connection.
      Thread.new(raw) do |sock|
        begin
          ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
          ssl.sync_close = true
          ssl.accept
          while (line = ssl.gets) && line != "\r\n"
          end
          ssl.write(RESPONSE)
          ssl.close
        rescue StandardError
          sock.close rescue nil
        end
      end
    end
  end
  [ORIGIN, CLIENT].each do |port|
    unless wait_port(port)
      puts "error=nothing listens on #{port}"
      exit 0
    end
  end
  ARGV.each do |limit|
    begin
      body = Net::HTTP.get(URI("http://127.0.0.1:#{CLIENT}/read?limit=#{limit}"))
      puts "#{limit}=#{body.to_s.strip}"
    rescue => e
      puts "#{limit}=error=#{e.class}: #{e.message}"
    end
  end
rescue => e
  puts "error=#{e.class}: #{e.message}"
ensure
  begin
    server&.close
  rescue StandardError
    nil
  end
end
