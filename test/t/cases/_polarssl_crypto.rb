#!/usr/bin/env ruby
# Drives the PolarSSL crypto handlers of the test nginx
# (test/conf/conf.d/polarssl_crypto.conf, port 18248) and prints a "key=value"
# line for each result; test/t/cases/polarssl_crypto.rb checks the lines.
#
# NGINX_INSTALL_DIR names the nginx that test.sh installed; its html/ is the
# document root the handlers read from. This file generates a secp256k1 private
# key PEM there with openssl at run time, passes the /pc/selftest lines through
# unchanged (the case checks them against the known answers), and for the PEM
# key it compares the handler's compressed public point with the one openssl
# derives and asks openssl to verify the handler's signature over a fixed
# 32-byte hash. A line "error=..." reports a failure of the setup.

require 'net/http'
require 'uri'
require 'socket'
require 'tmpdir'

LIMIT = 30
CLIENT = 18248
HTML = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')
KEY = File.join(HTML, 'polarssl_ec.key')
HASH = ["01" * 32].pack('H*') # the 32 bytes the handlers sign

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

def get(path)
  Net::HTTP.get(URI("http://127.0.0.1:#{CLIENT}#{path}"))
end

begin
  ok = system('openssl', 'ecparam', '-genkey', '-name', 'secp256k1', '-noout',
              '-out', KEY, out: File::NULL, err: File::NULL)
  unless ok && File.exist?(KEY)
    puts 'error=openssl could not generate a secp256k1 key'
    exit 0
  end

  unless wait_port(CLIENT)
    puts "error=client nginx on #{CLIENT} did not listen"
    exit 0
  end

  # Pass the deterministic self-test lines through; the case holds the answers.
  get('/pc/selftest').each_line do |line|
    stripped = line.rstrip
    puts stripped unless stripped.empty?
  end

  # The argument-check results (host name, authmode, scheme, keyless EC).
  get('/pc/api_errors').each_line do |line|
    stripped = line.rstrip
    puts stripped unless stripped.empty?
  end

  # EC PEM load: the handler's compressed public point must equal openssl's.
  loaded = {}
  get('/pc/ec_pem').each_line do |line|
    k, v = line.strip.split('=', 2)
    loaded[k] = v if k
  end
  der = `openssl ec -in #{KEY} -pubout -conv_form compressed -outform DER 2>/dev/null`
  expected_pub = der.bytesize >= 33 ? der.byteslice(-33, 33).unpack1('H*').upcase : ''
  puts "ec_pem_pub=#{loaded['pub']}"
  puts "ec_pem_pub_expected=#{expected_pub}"
  puts "ec_pem_priv_len=#{loaded['priv'].to_s.length}"

  # EC sign: openssl verifies the handler's signature over the fixed hash.
  sig_hex = get('/pc/ec_sign').strip.split('=', 2)[1].to_s
  verify = false
  unless sig_hex.empty?
    Dir.mktmpdir do |dir|
      pub = File.join(dir, 'pub.pem')
      hashf = File.join(dir, 'hash.bin')
      sigf = File.join(dir, 'sig.der')
      system('openssl', 'ec', '-in', KEY, '-pubout', '-out', pub,
             out: File::NULL, err: File::NULL)
      File.binwrite(hashf, HASH)
      File.binwrite(sigf, [sig_hex].pack('H*'))
      verify = system('openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pub,
                      '-in', hashf, '-sigfile', sigf,
                      out: File::NULL, err: File::NULL) ? true : false
    end
  end
  puts "ec_sign_verify=#{verify}"
rescue => e
  puts "error=#{e.class}: #{e.message}"
ensure
  File.delete(KEY) if File.exist?(KEY)
end
