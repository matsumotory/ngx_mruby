# The classes of OpenSSL of mrbgems/mruby-acme-client raise for a value that
# they cannot read, such as nil for a header that a request does not have, and
# an object of OpenSSL::Digest::SHA256 gives the same value each time. Tempfile
# of mrbgems/mruby-tempfile only writes to a file that it has made. Config:
# test/conf/conf.d/162-bundled-gems.conf (port 18399). Hook script:
# test/html/openssl_classes.rb.

t = SimpleTest.new "ngx_mruby test: the classes of OpenSSL and Tempfile (test/conf/conf.d/162-bundled-gems.conf)"

http = HttpRequest.new
worker = http.get(base(18399) + '/worker')['body']

{
  'certificate' => 'TypeError',
  'request' => 'TypeError',
  'key' => 'TypeError',
  'name' => 'TypeError',
  'certificate-text' => 'OpenSSL::X509::CertificateError',
  'request-text' => 'OpenSSL::X509::RequestError',
  'key-text' => 'OpenSSL::PKey::RSAError',
  'name-text' => 'OpenSSL::X509::NameError',
  'attribute-text' => 'OpenSSL::X509::AttributeError',
  # the DER of an ASN.1 INTEGER: 02, the length, and the bytes of the number
  'integer' => '020100 020105 020200ff 0201ff 0206010000000000',
  'digest' => 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  # the DER of a subjectAltName with the DNS name example.test
  'extension' => '30170603551d110410300e820c6578616d706c652e74657374',
  # an object that is made a second time
  'initialize' => 'OpenSSL::X509::Name OpenSSL::X509::Extension OpenSSL::X509::ExtensionFactory OpenSSL::PKey::PKey',
  # the version of a certificate request: the number is what the method returns
  'version' => '[0, "version must be >= 0!"]',
  # the file is a new one with its own text, and the other file is as it was, also after the GC
  'tempfile' => '[true, "text", "another file", true, false, 5]'
}.each do |check, value|
  t.assert('OpenSSL and Tempfile', check) do
    t.assert_equal value, http.get(base(18399) + '/?' + check)['body']
  end
end

t.assert('OpenSSL and Tempfile', 'the worker is the same after all checks') do
  t.assert_equal worker, http.get(base(18399) + '/worker')['body']
end

t.report
