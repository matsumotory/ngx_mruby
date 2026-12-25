# The hook script of test/conf/conf.d/162-bundled-gems.conf. The query names
# the check. The answer is the value, or the class of the exception.

# Tempfile with a name that another process takes before the file is opened
class TakenTempfile < Tempfile
  def make_tmpname(basename, tempdir, n = nil)
    @taken ||= [basename + "-taken", basename + "-taken", basename]
    @taken.shift || super
  end
end

r = Nginx::Request.new
x509 = OpenSSL::X509
hex = lambda { |der| der.unpack("H*")[0] }
# the class of the exception that the block raises
outcome = lambda { |&block|
  begin
    block.call
    "none"
  rescue StandardError => e
    e.class
  end
}
# the DER of a certificate request with the subject
request = lambda { |subject|
  key = OpenSSL::PKey::RSA.new(1024)
  csr = x509::Request.new
  csr.public_key = key
  csr.subject = subject
  csr.sign(key, OpenSSL::Digest::SHA256.new)
  hex.call(csr.to_der)
}
# an argument whose to_der initializes the object again
again = lambda { |object, der, *args|
  argument = Object.new
  argument.define_singleton_method(:to_der) do
    object.__send__(:initialize, *args)
    der
  end
  argument
}
value = begin
  case r.args
  # a header that the request does not have
  when "certificate"         then x509::Certificate.new(r.headers_in["X-Cert"])
  when "request"             then x509::Request.new(r.headers_in["X-Cert"])
  when "key"                 then OpenSSL::PKey::RSA.new(r.headers_in["X-Cert"])
  when "name"                then x509::Name.new(r.headers_in["X-Cert"])
  # text that is no DER, and the GC of the object that had it
  when "certificate-text"    then x509::Certificate.new("0\x05abc")
  when "request-text"        then x509::Request.new("0\x05abc")
  when "key-text"            then OpenSSL::PKey::RSA.new("0\x05abc")
  when "name-text"           then x509::Name.new("0\x05abc")
  when "attribute-text"      then x509::Attribute.new("0\x05abc")
  when "integer"
    [0, 5, 255, -1, 1 << 40].map { |n| OpenSSL::ASN1::Integer.new(n).to_der.unpack("H*")[0] }.join(" ")
  when "digest"
    $openssl_classes_digest ||= OpenSSL::Digest::SHA256.new
    3.times.map { $openssl_classes_digest.digest("abc").unpack("H*")[0] }.uniq.join(" ")
  # what OpenSSL made for an object is freed with it: LeakSanitizer reports the rest
  when "extension"
    hex.call(x509::ExtensionFactory.new.create_extension("subjectAltName", "DNS:example.test", false).to_der)
  when "initialize"
    [x509::Name.new, x509::Extension.new, x509::ExtensionFactory.new, OpenSSL::PKey::PKey.new].map { |object|
      object.__send__(:initialize)
      object.class
    }.join(" ")
  when "version"
    [0, -1].map { |n|
      begin
        x509::Request.new.__send__(:version=, n)
      rescue x509::RequestError => e
        e.message
      end
    }.inspect
  # names and certificate requests, which test/t/cases/_openssl_classes.rb reads
  when "subject"
    request.call(x509::Name.new([["CN", "example.test"], ["O", "Example", OpenSSL::ASN1::PRINTABLESTRING]]))
  when "subject-types"
    request.call(x509::Name.new([["C", "JP"], ["CN", "example.test"]], { "C" => OpenSSL::ASN1::PRINTABLESTRING }))
  when "subject-entries"
    name = x509::Name.new
    name.add_entry("CN", "example.test")
    name.add_entry("O", "Example", OpenSSL::ASN1::PRINTABLESTRING)
    request.call(name)
  when "csr"
    hex.call(Acme::Client::CertificateRequest.new(["example.test"]).to_der)
  when "csr-names"
    hex.call(Acme::Client::CertificateRequest.new(["example.test", "www.example.test"]).to_der)
  when "name-entries"
    [[nil], [5], ["CN"], [["CN", nil]], [["CN", "example.test", "type"]]].map { |entries| outcome.call { x509::Name.new(entries) } }.join(" ")
  # the value of a header, which is nil without the header and an Array for two
  when "asn1-values"
    [:OctetString, :UTF8String, :IA5String, :BitString, :ObjectId, :UTCTime, :GeneralizedTime, :Set, :Sequence].map { |type|
      begin
        hex.call(OpenSSL::ASN1.const_get(type).new(r.headers_in["X-Value"]).to_der)
      rescue StandardError => e
        e.class
      end
    }.join(" ")
  when "attribute-values"
    asn1 = OpenSSL::ASN1
    [nil, "text", 5, [nil], ["text"], [asn1::OctetString.new(nil)], [asn1::Null.new(nil), asn1::Boolean.new(true)]].map { |value|
      outcome.call { x509::Attribute.new("extReq", asn1::Set.new(value)) }
    }.join(" ")
  when "nul-bytes"
    factory = x509::ExtensionFactory.new
    [outcome.call { OpenSSL::ASN1::ObjectId.new("CN\0CN").to_der },
     outcome.call { factory.create_extension("subjectAltName\0CN", "DNS:example.test", false) },
     outcome.call { factory.create_extension("subjectAltName", "DNS:example.test\0,DNS:www.example.test", false) }].join(" ")
  # objects of another class, and objects of OpenSSL that dup made, which have nothing of OpenSSL
  when "objects"
    key = OpenSSL::PKey::RSA.new(1024)
    digest = OpenSSL::Digest::SHA256.new
    name = x509::Name.new
    csr = x509::Request.new
    text = "a text that is longer than the objects of OpenSSL are"
    calls = [
      lambda { csr.subject = nil },
      lambda { csr.subject = text },
      lambda { csr.subject = csr },
      lambda { csr.subject = name.dup },
      lambda { csr.public_key = nil },
      lambda { csr.public_key = name },
      lambda { csr.add_attribute(nil) },
      lambda { csr.add_attribute(name) },
      lambda { csr.sign(key, nil) },
      lambda { csr.sign(key, name) },
      lambda { csr.sign(key.dup, digest) },
      lambda { key.sign(nil, text) },
      lambda { key.sign(name, text) },
      lambda { key.sign(Digest::SHA256.new, text) },
      lambda { key.dup.private? },
      lambda { key.dup.to_pem },
      lambda { key.dup.n },
      lambda { key.n.dup.to_s(2) },
      lambda { OpenSSL::ASN1::Integer.new(key.n.dup).to_der },
      lambda { x509::ExtensionFactory.new(nil, nil, text) },
      lambda { x509::ExtensionFactory.new.dup.create_extension("subjectAltName", "DNS:example.test", false) },
      lambda { OpenSSL::PKey::RSA.new(1024, text) },
      # the name of a digest is for Request#sign alone
      lambda { key.sign("SHA256", text) },
      lambda { key.sign("nothing", text) }
    ].map { |call| outcome.call(&call) }
    csr.public_key = key
    signed = ["SHA256", digest].map { |md| csr.sign(key, md).to_der }
    [calls.size, calls.uniq, signed.uniq.size].inspect
  # an ASN.1 tag that takes the place of the one of the type (implicit) or goes around it (explicit)
  when "asn1-tags"
    asn1 = OpenSSL::ASN1
    five = asn1::Integer.new(5)
    [asn1::Integer.new(5, 0, :IMPLICIT),
     asn1::Integer.new(5, 0, :EXPLICIT),
     asn1::Integer.new(5, 1, :EXPLICIT, :APPLICATION),
     asn1::OctetString.new("a", 2, :IMPLICIT, :PRIVATE),
     asn1::Sequence.new([five], 0, :IMPLICIT),
     asn1::Sequence.new([five], 1, :EXPLICIT)].map { |object| hex.call(object.to_der) }.join(" ")
  when "asn1-arguments"
    asn1 = OpenSSL::ASN1
    [outcome.call { asn1::Integer.new(5, "text", :IMPLICIT) },
     outcome.call { asn1::Integer.new(5, 0, "IMPLICIT") },
     outcome.call { asn1::Integer.new(5, 0, :IMPLICIT, "PRIVATE") },
     outcome.call { asn1::Integer.new(5, 0, :OTHER).to_der },
     outcome.call { asn1::Integer.new(5, 0, :IMPLICIT, :OTHER).to_der },
     outcome.call { asn1::Integer.new(5, 31, :IMPLICIT).to_der },
     outcome.call { asn1::ASN1Data.new([], "text", :PRIVATE) },
     outcome.call { asn1::ASN1Data.new([], 0, "PRIVATE") },
     outcome.call { asn1::ASN1Data.new([], 32, :UNIVERSAL) },
     outcome.call { asn1::ASN1Data.new([], 0, :PRIVATE) }].join(" ")
  # Ruby code that a method runs, such as the to_der of its argument, initializes the object of the
  # method again: the method goes on with what the object has then
  when "again-name"
    asn1 = OpenSSL::ASN1
    entry = asn1::Sequence.new([asn1::ObjectId.new("CN"), asn1::UTF8String.new("example.test")])
    name = x509::Name.new
    name.__send__(:initialize, again.call(name, asn1::Sequence.new([asn1::Set.new([entry])]).to_der))
    request.call(name)
  when "again-key"
    key, other = 2.times.map { OpenSSL::PKey::RSA.new(1024) }
    key.__send__(:initialize, again.call(key, other.to_pem, 0))
    key.n && key.n.to_s(2) == other.n.to_s(2)
  when "again-request"
    key = OpenSSL::PKey::RSA.new(1024)
    csr = x509::Request.new
    key.define_singleton_method(:private?) do
      csr.__send__(:initialize)
      csr.public_key = key
      csr.subject = x509::Name.new([["CN", "example.test"]])
      true
    end
    hex.call(csr.sign(key, OpenSSL::Digest::SHA256.new).to_der)
  when "again-attribute"
    asn1 = OpenSSL::ASN1
    extension = x509::ExtensionFactory.new.create_extension("subjectAltName", "DNS:example.test", false)
    attribute = x509::Attribute.new("extReq", asn1::Set.new([]))
    argument = again.call(attribute, extension.to_der, "extReq", asn1::Set.new([]))
    attribute.value = asn1::Set.new([asn1::Sequence.new([argument])])
    key = OpenSSL::PKey::RSA.new(1024)
    csr = x509::Request.new
    csr.public_key = key
    csr.add_attribute(attribute)
    hex.call(csr.sign(key, OpenSSL::Digest::SHA256.new).to_der)
  when "again-factory"
    factory = x509::ExtensionFactory.new
    config = OpenSSL::Config.new
    config.define_singleton_method(:to_s) do
      factory.__send__(:initialize)
      ""
    end
    factory.instance_variable_set(:@config, config)
    hex.call(factory.create_extension("subjectAltName", "DNS:example.test", false).to_der)
  # the certificate of a factory is initialized again between two extensions, which name its issuer
  when "again-certificate"
    read = lambda { |file| File.open(Nginx::Var.new.files + "/../html/" + file) { |f| f.read } }
    identifier = lambda { |factory| hex.call(factory.create_extension("authorityKeyIdentifier", "issuer:always", false).to_der) }
    certificate = x509::Certificate.new(read.call("localhost.crt"))
    factory = x509::ExtensionFactory.new(certificate)
    first = identifier.call(factory)
    certificate.__send__(:initialize, read.call("dummy.crt"))
    second = identifier.call(factory)
    [first == second, second == identifier.call(x509::ExtensionFactory.new(x509::Certificate.new(read.call("dummy.crt"))))].inspect
  # Ruby code that a method runs lets go of the values that the method has not used yet
  when "values-of-set"
    asn1 = OpenSSL::ASN1
    argument = Object.new
    set = asn1::Set.new([argument, argument, argument])
    argument.define_singleton_method(:to_der) do
      set.instance_variable_set(:@value, nil)
      GC.start
      100.times { |i| [i] }
      "\x05\x00"
    end
    hex.call(set.to_der)
  when "values-of-attribute"
    asn1 = OpenSSL::ASN1
    argument = Object.new
    set = asn1::Set.new([asn1::Set.new([argument]), asn1::Boolean.new(true)])
    argument.define_singleton_method(:to_der) do
      set.instance_variable_set(:@value, nil)
      GC.start
      100.times { |i| [i] }
      "\x05\x00"
    end
    attribute = x509::Attribute.new("extReq", asn1::Set.new([]))
    attribute.value = set
    key = OpenSSL::PKey::RSA.new(1024)
    same = x509::Attribute.new("extReq", asn1::Set.new([asn1::Set.new([asn1::Null.new(nil)]), asn1::Boolean.new(true)]))
    [attribute, same].map { |a|
      csr = x509::Request.new
      csr.public_key = key
      csr.add_attribute(a)
      csr.sign(key, OpenSSL::Digest::SHA256.new).to_der
    }.uniq.size
  when "values-of-name"
    entries = [["CN", "example" + ".test"]]
    template = Object.new
    template.define_singleton_method(:[]) do |_|
      entries.pop.clear
      GC.start
      100.times { |i| i.to_s }
      OpenSSL::ASN1::PRINTABLESTRING
    end
    request.call(x509::Name.new(entries, template))
  when "attribute-oid"
    ["extReq", "1.2.3.4"].map { |oid| x509::Attribute.new(oid, OpenSSL::ASN1::Set.new([])).oid }.inspect
  when "factory-variables"
    certificate = x509::Certificate.new(File.open(Nginx::Var.new.files + "/../html/localhost.crt") { |f| f.read })
    factory = x509::ExtensionFactory.new(certificate)
    factory.instance_variable_get(:@issuer_certificate).equal?(certificate)
  when "tempfile"
    files = Nginx::Var.new.files
    path = files + "/openssl-classes"
    File.open(path + "-taken", "w") { |f| f.write("another file") }
    file = TakenTempfile.new(path)
    file.write("text")
    file.close
    result = [file.path == path, File.open(path) { |f| f.read }, File.open(path + "-taken") { |f| f.read }]
    file.delete
    file = nil
    GC.start
    result << File.exist?(path + "-taken") << File.exist?(path)
    File.delete(path + "-taken")
    names = 5.times.map { Tempfile.new("openssl-classes", files) }
    result << names.map { |f| f.path }.uniq.size
    result.inspect
  end
rescue StandardError => e
  e.class.to_s
end
GC.start
Nginx.rputs value.to_s
