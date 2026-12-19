#!/usr/bin/env ruby
# Starts the TLS origin servers with different certificates, drives the mruby
# https client of the test nginx against them through the /cv/* locations of
# test/conf/conf.d/cert_verify.conf (port 18244), prints what each location
# returned, and stops the origins. The test nginx has one worker, so its own
# handler cannot connect back to itself while it blocks on the handshake; the
# origins are separate processes (or threads of this script) for that reason.
# test/t/cases/cert_verify.rb runs this file and checks the lines.
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed; its html/ holds the
# certificates that test.sh generated. The openssl s_server origins listen on
# 18245 (good: certverify-good, a subjectAltName of 127.0.0.1), 18246 (bad
# name: certverify-badname) and 18247 (self-signed: localhost.crt, which the
# client does not trust). Two more origins run in this script as TLS servers
# with the good certificate: 18249 reads the whole request (a large body
# included) and answers 200 with a graceful close, to drive the
# request-writing path; 18250 answers and then closes the TCP connection
# without a TLS close_notify (only a FIN), to drive the client's read of a
# server that does not send close_notify. 18250 answers a request for /short
# with a body shorter than its Content-Length, and anything else with a
# complete body.
#
# Prints one "key=value" line for each location, each value "code=<status>",
# "raise=<message>" or "error=<message>" when that one request failed. Each
# location is driven under its own rescue, so one failed connection does not
# hide the others and a missing fix shows per location how each connection
# behaved. A line "error=..." without a location key reports a failure of the
# setup before the requests run.

require 'socket'
require 'net/http'
require 'openssl'

LIMIT = 30 # seconds for each origin and for the client to listen
CLIENT = 18244
HTML = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
ORIGINS = { 18245 => 'certverify-good', 18246 => 'certverify-badname', 18247 => 'localhost' }.freeze
BIGPOST = 18249    # a TLS server of this script, graceful close
NOSHUTDOWN = 18250 # a TLS server of this script, closes without a close_notify
LOCATIONS = {
  'good' => '/cv/good',
  'selfsigned_verify' => '/cv/selfsigned_verify',
  'selfsigned_noverify' => '/cv/selfsigned_noverify',
  'badname' => '/cv/badname',
  'bigpost' => '/cv/bigpost',
  'badcafile' => '/cv/badcafile',
  'noshutdown' => '/cv/noshutdown',
  'truncated' => '/cv/truncated',
  'retry' => '/cv/retry',
  'after_handshake' => '/cv/after_handshake',
  'capath' => '/cv/capath',
  'capath_missing' => '/cv/capath_missing',
  'capath_notdir' => '/cv/capath_notdir',
  'fd_after_fail' => '/cv/fd_after_fail',
  'bytes_available' => '/cv/bytes_available',
}.freeze

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def port_open?(port)
  TCPSocket.new('127.0.0.1', port).close
  true
rescue StandardError
  false
end

def wait_port(port)
  deadline = now + LIMIT
  sleep 0.1 until port_open?(port) || now > deadline
  port_open?(port)
end

# True while the child is still running. A port that is open but whose s_server
# has exited would mean another process owns it, not the origin we started.
def pid_alive?(pid)
  Process.waitpid(pid, Process::WNOHANG).nil?
rescue Errno::ECHILD
  false
end

def tls_context(crt, key)
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.cert = OpenSSL::X509::Certificate.new(File.read(crt))
  ctx.key = OpenSSL::PKey.read(File.read(key))
  ctx
end

# Reads the request line and the headers, returns [request_line, content_length].
def read_request(ssl)
  request_line = ssl.gets.to_s
  content_length = 0
  while (line = ssl.gets) && line != "\r\n"
    content_length = line.split(':', 2)[1].to_i if line.downcase.start_with?('content-length:')
  end
  [request_line, content_length]
end

# A TLS server with the good certificate that reads the whole request (the body
# included) and answers 200 with a graceful close (a TLS close_notify), which
# delivers the response reliably. Drives the request-writing path.
def start_bigpost_responder(port, crt, key)
  ctx = tls_context(crt, key)
  server = TCPServer.new('127.0.0.1', port)
  Thread.new do
    loop do
      raw = begin
              server.accept
            rescue StandardError
              break
            end
      Thread.new(raw) do |sock|
        begin
          ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
          ssl.sync_close = true
          ssl.accept
          _, content_length = read_request(ssl)
          ssl.read(content_length) if content_length.positive?
          ssl.write("HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          ssl.close
        rescue StandardError
          sock.close rescue nil
        end
      end
    end
  end
  server
end

# A TLS server with the good certificate that answers, then shuts the write
# side of the TCP connection (a FIN) and reads until the client closes, so the
# connection ends without a TLS close_notify and no unread bytes remain to turn
# the close into an RST that would discard the answer. The client reads the
# answer because it sets SSL_OP_IGNORE_UNEXPECTED_EOF. A request for /short
# gets a body shorter than its Content-Length; anything else gets a complete
# body. Each connection is served in its own thread, so a bare TCP probe
# (wait_port) does not block the next request.
def start_noshutdown_responder(port, crt, key)
  ctx = tls_context(crt, key)
  server = TCPServer.new('127.0.0.1', port)
  Thread.new do
    loop do
      raw = begin
              server.accept
            rescue StandardError
              break
            end
      Thread.new(raw) do |sock|
        begin
          ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
          ssl.accept
          request_line, = read_request(ssl)
          response = if request_line.include?('/short')
                       "HTTP/1.0 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nshort"
                     else
                       "HTTP/1.0 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                     end
          ssl.write(response)
          ssl.flush
          sock.shutdown(Socket::SHUT_WR)
          sock.read rescue nil
          sock.close
        rescue StandardError
          sock.close rescue nil
        end
      end
    end
  end
  server
end

pids = {}
bigpost = nil
noshutdown = nil
begin
  good_crt = File.join(HTML, 'certverify-good.crt')
  good_key = File.join(HTML, 'certverify-good.key')

  ORIGINS.each do |port, cert|
    crt = File.join(HTML, "#{cert}.crt")
    key = File.join(HTML, "#{cert}.key")
    unless File.exist?(crt) && File.exist?(key)
      puts "error=missing certificate #{crt}"
      exit 0
    end
    pids[port] = Process.spawn('openssl', 's_server', '-accept', port.to_s,
                               '-cert', crt, '-key', key, '-www', '-quiet',
                               out: File::NULL, err: File::NULL)
  end

  pids.each_key do |port|
    unless wait_port(port)
      puts "error=origin on #{port} did not start"
      exit 0
    end
    unless pid_alive?(pids[port])
      puts "error=origin on #{port} exited right after start"
      exit 0
    end
  end

  unless File.exist?(good_crt) && File.exist?(good_key)
    puts "error=missing certificate #{good_crt}"
    exit 0
  end
  bigpost = start_bigpost_responder(BIGPOST, good_crt, good_key)
  noshutdown = start_noshutdown_responder(NOSHUTDOWN, good_crt, good_key)
  [BIGPOST, NOSHUTDOWN].each do |port|
    unless wait_port(port)
      puts "error=responder on #{port} did not start"
      exit 0
    end
  end

  unless wait_port(CLIENT)
    puts "error=client nginx on #{CLIENT} did not listen"
    exit 0
  end

  LOCATIONS.each do |key, path|
    begin
      body = Net::HTTP.get(URI("http://127.0.0.1:#{CLIENT}#{path}"))
      puts "#{key}=#{body.to_s.gsub(/\s+/, ' ').strip}"
    rescue => e
      puts "#{key}=error=#{e.class}: #{e.message}"
    end
  end
rescue => e
  puts "error=#{e.class}: #{e.message}"
ensure
  pids.each_value do |pid|
    begin
      Process.kill(:KILL, pid)
      Process.waitpid(pid)
    rescue StandardError
      nil
    end
  end
  [bigpost, noshutdown].each do |server|
    begin
      server&.close
    rescue StandardError
      nil
    end
  end
end
