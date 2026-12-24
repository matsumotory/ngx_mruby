# The handler of the TLS handshake in the nginx of test/t/cases/_openssl_classes.rb.
# It gets a certificate as mrbgems/auto-ssl does, and keeps the certificate
# request and the modulus of the key that is stored with the certificate, or the
# class of the exception, for the content handler.

# Nginx::SSL::ACME::Client with a Hash in place of Redis, and an ACME server that
# has a valid authorization for the domain and gives the certificate that it was
# made with
class HashRedis
  def initialize(values)
    @values = values
  end

  def get(key)
    @values[key]
  end

  def set(key, value)
    @values[key] = value
  end
end

class ValidAcme
  attr_reader :csr

  def initialize(certificate)
    @certificate = certificate
  end

  # the challenge and the authorization are this object as well
  def fetch_authorization(uri)
    self
  end
  alias_method :http01, :itself
  alias_method :authorization, :itself

  def verify_status
    "valid"
  end

  def new_certificate(csr)
    @csr = csr
    Acme::Client::Certificate.new(@certificate, "", [], csr)
  end
end

class ValidAcmeClient < Nginx::SSL::ACME::Client
  attr_accessor :client
end

$openssl_auto_ssl = begin
  certificate = OpenSSL::X509::Certificate.new(File.open("../../html/localhost.crt") { |f| f.read })
  acme = ValidAcme.new(certificate)
  redis = HashRedis.new("example.test_token_value" => "token", "example.test_authorization_uri" => "http://127.0.0.1/authz")
  client = ValidAcmeClient.new("http://127.0.0.1/", "example.test", redis, true, ["example.test"])
  client.client = acme
  client.auto_cert_deploy
  raise "another certificate" if redis.get("example.test.crt") != certificate.to_pem
  key = OpenSSL::PKey::RSA.new(redis.get("example.test.key"))
  [acme.csr.to_der, key.n.to_s(2)].map { |bytes| bytes.unpack("H*")[0] }.join(" ")
rescue StandardError => e
  e.class.to_s
end
