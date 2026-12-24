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
