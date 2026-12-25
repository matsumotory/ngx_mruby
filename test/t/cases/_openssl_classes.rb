#!/usr/bin/env ruby
# Reads the certificate requests that ngx_mruby makes with the OpenSSL of CRuby,
# and prints a line for each: the entries of the subject with their ASN.1 types,
# the names of the subjectAltName, the version, and whether the signature is that
# of the key in the request. A request that cannot be read gives the exception
# and what the server sent.
#
# test/html/openssl_classes.rb makes them in the test nginx (port 18399). The
# one of "auto-cert-deploy" comes from test/html/openssl_auto_ssl.rb, the handler
# of the TLS handshake in an nginx that this file starts (port 18370). Its line
# also has whether the key in the request is the one that is stored with the
# certificate. "rescue" is the response after a handshake whose handler rescues an
# exception of the gem (port 18371), and "exit" how that nginx ended.
# test/t/cases/openssl_classes.rb checks the lines.

require 'net/http'
require 'openssl'
require_relative '_private_nginx'

HTML = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'html')

def subject_alt_names(csr)
  csr.attributes.select { |a| a.oid == 'extReq' }.flat_map { |a| a.value.value[0].value }.flat_map do |extension|
    oid, *, value = extension.value
    oid.value == 'subjectAltName' ? OpenSSL::ASN1.decode(value.value).value.map(&:value) : []
  end
end

def describe(body)
  der, modulus = body.split
  csr = OpenSSL::X509::Request.new([der].pack('H*'))
  line = [csr.subject.to_a.map { |entry| entry.join(':') }.join(','), subject_alt_names(csr).join(','),
          csr.version, csr.verify(csr.public_key)]
  line << (csr.public_key.n == modulus.to_i(16)) if modulus
  line.join(' ')
rescue StandardError => e
  "#{e.class} #{body[0, 60].inspect}"
end

def https(port)
  http = Net::HTTP.new('127.0.0.1', port)
  http.use_ssl = true
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE # the certificate of test.sh has no name
  http.get('/').body
rescue StandardError => e
  "#{e.class}: #{e.message}"
end

%w[subject subject-types subject-entries csr csr-names
   again-name again-request again-attribute values-of-name].each do |check|
  puts "#{check}=#{describe(Net::HTTP.get(URI("http://127.0.0.1:18399/?#{check}")))}"
end

blocks = <<~CONF
  http {
      access_log off;
      ssl_certificate #{HTML}/localhost.crt;
      ssl_certificate_key #{HTML}/localhost.key;

      server {
          listen 127.0.0.1:18370 ssl;
          mruby_ssl_handshake_handler #{HTML}/openssl_auto_ssl.rb;

          location / {
              mruby_content_handler_code 'Nginx.rputs $openssl_auto_ssl';
          }
      }

      server {
          listen 127.0.0.1:18371 ssl;
          mruby_ssl_handshake_handler_code '
            begin
              OpenSSL::X509::Certificate.new("text")
            rescue OpenSSL::X509::CertificateError => e
              $openssl_rescued = e.class
            end
          ';

          location / {
              mruby_content_handler_code 'Nginx.rputs $openssl_rescued.to_s';
          }
      }
  }
CONF

private_nginx('openssl_classes', blocks) do |_nginx, result|
  result['auto-cert-deploy'] = describe(https(18370))
  result['rescue'] = https(18371)
end
