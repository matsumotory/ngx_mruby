# The classes of OpenSSL of mrbgems/mruby-acme-client raise for a value that
# they cannot read, such as nil for a header that a request does not have, and
# an object of OpenSSL::Digest::SHA256 gives the same value each time. Tempfile
# of mrbgems/mruby-tempfile only writes to a file that it has made. Config:
# test/conf/conf.d/162-bundled-gems.conf (port 18399). Hook script:
# test/html/openssl_classes.rb. test/t/cases/_openssl_classes.rb reads the
# certificate requests with CRuby, and starts an nginx for TLS handshakes (ports
# 18370 and 18371), one with the hook script test/html/openssl_auto_ssl.rb.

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
  # and one that is made a second time by the Ruby code that its method runs: the key and the
  # extension are the ones that the method was called for
  'again-key' => 'true',
  'again-factory' => '30170603551d110410300e820c6578616d706c652e74657374',
  # the values of a Set are the ones that it had when its method was called
  'values-of-set' => '3106050005000500',
  'values-of-attribute' => '1',
  # the version of a certificate request: the number is what the method returns
  'version' => '[0, "version must be >= 0!"]',
  # entries of the Array of Name.new that are no Array of Strings and a type
  'name-entries' => 'TypeError TypeError TypeError TypeError TypeError',
  # the values of a Set that OpenSSL::X509::Attribute takes: an Array of objects of ASN1, a NULL among them
  'attribute-values' => 'OpenSSL::ASN1::ASN1Error OpenSSL::ASN1::ASN1Error OpenSSL::ASN1::ASN1Error ' \
                        'OpenSSL::ASN1::ASN1Error OpenSSL::ASN1::ASN1Error TypeError none',
  # a NUL byte in the name of an object identifier, in that of an extension and in its value
  'nul-bytes' => 'ArgumentError ArgumentError ArgumentError',
  # and a request that is signed with the name of a digest is the one that is signed with its object
  'objects' => '[24, [TypeError], 1]',
  # the DER that OpenSSL::ASN1 of CRuby gives for the same arguments
  'asn1-tags' => '800105 a003020105 6103020105 c20161 a003020105 a1053003020105',
  'asn1-arguments' => 'TypeError ' + 'OpenSSL::ASN1::ASN1Error ' * 5 + 'TypeError ' + 'OpenSSL::ASN1::ASN1Error ' * 2 + 'none',
  # the name that OpenSSL has for the type of an attribute
  'attribute-oid' => '["extReq", nil]',
  # the factory keeps the certificate that it was made with, and reads it for each extension
  'factory-variables' => 'true',
  'again-certificate' => '[false, true]',
  # the file is a new one with its own text, and the other file is as it was, also after the GC
  'tempfile' => '[true, "text", "another file", true, false, 5]'
}.each do |check, value|
  t.assert('OpenSSL and Tempfile', check) do
    t.assert_equal value, http.get(base(18399) + '/?' + check)['body']
  end
end

# The certificate requests, as the OpenSSL of CRuby reads them: the subject (12 is
# UTF8String and 19 PrintableString), the subjectAltName, the version, and
# whether the signature is right
requests = `ruby test/t/cases/_openssl_classes.rb`.split("\n")
[
  'subject=CN:example.test:12,O:Example:19  0 true',
  'subject-types=C:JP:19,CN:example.test:12  0 true',
  'subject-entries=CN:example.test:12,O:Example:19  0 true',
  'csr=CN:example.test:12  0 true',
  'csr-names=CN:example.test:12 example.test,www.example.test 0 true',
  # a name, a request and an attribute that the Ruby code of the method initializes again
  'again-name=CN:example.test:12  0 true',
  'again-request=CN:example.test:12  0 true',
  'again-attribute= example.test 0 true',
  # the entries of a name are the ones that its method was called with
  'values-of-name=CN:example.test:19  0 true',
  # and the key is the one that is stored with the certificate
  'auto-cert-deploy=CN:example.test:12  0 true true',
  # the handshake goes on after a rescue in its handler
  'rescue=OpenSSL::X509::CertificateError',
  'exit=exited 0'
].each_with_index do |line, i|
  t.assert('OpenSSL and Tempfile', line.split('=')[0]) do
    t.assert_equal line, requests[i]
  end
end

# OctetString, UTF8String, IA5String, BitString and ObjectId take a String, UTCTime
# and GeneralizedTime an Integer, and Set and Sequence an Array, whose Strings they
# take as DER
{
  '' => 'TypeError ' * 9,
  "X-Value: 1.2.3\r\n" => '0405312e322e33 0c05312e322e33 1605312e322e33 030600312e322e33 06022a03 ' + 'TypeError ' * 4,
  "X-Value: 1.2.3\r\nX-Value: 1.2.3\r\n" => 'TypeError ' * 7 + '310a312e322e33312e322e33 300a312e322e33312e322e33'
}.each do |headers, values|
  t.assert('OpenSSL and Tempfile', "asn1-values with #{headers.split("\n").size} headers") do
    status, response = tcp_client(18399, "GET /?asn1-values HTTP/1.0\r\n#{headers}\r\n")
    t.assert_equal ['EOF', values.strip], [status, response.split("\r\n\r\n", 2)[1]]
  end
end

t.assert('OpenSSL and Tempfile', 'the worker is the same after all checks') do
  t.assert_equal worker, http.get(base(18399) + '/worker')['body']
end

t.report
