#!/usr/bin/env ruby
# Starts the TLS origin servers with different certificates, drives the mruby
# https client of the test nginx against them through the /cv/* locations of
# test/conf/conf.d/cert_verify.conf (port 18244), prints what each location
# returned, and stops the origins. The test nginx has one worker, so its own
# handler cannot connect back to itself while it blocks on the handshake; the
# origins are separate processes for that reason.
# test/t/cases/cert_verify.rb runs this file and checks the lines.
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed; its html/ holds the
# certificates that test.sh generated. The openssl s_server origins listen on
# 18245 (good: certverify-good, a subjectAltName of 127.0.0.1), 18246 (bad
# name: certverify-badname) and 18247 (self-signed: localhost.crt, which the
# client does not trust).
#
# Prints one "key=value" line for each location, each value "code=<status>",
# "raise=<message>" or "error=<message>" when that one request failed. Each
# location is driven under its own rescue, so one failed connection does not
# hide the others. A line "error=..." without a location key reports a failure
# of the setup before the requests run.

require 'socket'
require 'net/http'

LIMIT = 30 # seconds for each origin and for the client to listen
CLIENT = 18244
HTML = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
ORIGINS = { 18245 => 'certverify-good', 18246 => 'certverify-badname', 18247 => 'localhost' }.freeze
LOCATIONS = {
  'good' => '/cv/good',
  'selfsigned_verify' => '/cv/selfsigned_verify',
  'selfsigned_noverify' => '/cv/selfsigned_noverify',
  'badname' => '/cv/badname',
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

pids = {}
begin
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
end
