# The content handler of test/conf/conf.d/112-signature.conf: carries out what
# the JSON object in the request body asks for and answers with JSON.
# Cases: test/t/cases/signature.rb.
#
# "path" or "keys" (base64) and "kid" make an Nginx::Signature::Keys. "do" is
# "keys" (its size and ids), "verify" (one signature) or "jwt" (a token, with
# the arguments of JWT.new in "rules" and the time in "now"). The bytes that
# are not text are in base64.

# A JWT whose clock the test sets, so that the seconds inside and outside of
# the leeway do not depend on how long a request takes.
class SignatureTestJWT < Nginx::Signature::JWT
  attr_writer :clock

  private

  def now
    @clock || super
  end
end

# The objects that "verify" and "jwt" use, by what they are made of. A
# configuration makes its Keys and its JWT once and verifies many tokens with
# them, so good and refused tokens go through one object here too. "keys" and
# "path" make their Keys for each request.
SIGNATURE_TEST_OBJECTS = {} unless Object.const_defined?(:SIGNATURE_TEST_OBJECTS)

kept = lambda do |name, &make|
  SIGNATURE_TEST_OBJECTS[name] || begin
    made = make.call
    SIGNATURE_TEST_OBJECTS.clear if SIGNATURE_TEST_OBJECTS.size >= 64
    SIGNATURE_TEST_OBJECTS[name] = made
  end
end
any = lambda { |value| value == [":any"] ? :any : value }
q = JSON.parse(Nginx::Request.new.body)
bytes = lambda { |name| q[name] && q[name].unpack1("m") }

new_keys = lambda { Nginx::Signature::Keys.new(bytes.call("keys"), kid: q["kid"]) }
keys_name = JSON.generate([q["keys"], q["kid"]])

answer = begin
  case q["do"]
  when "keys"
    keys = q["path"] ? Nginx::Signature::Keys.load(q["path"], kid: q["kid"]) : new_keys.call
    { "size" => keys.size, "kids" => keys.kids }
  when "verify"
    keys = kept.call(keys_name, &new_keys)
    { "result" => keys.verify(q["algorithm"], bytes.call("signature"), bytes.call("data"), q["key_id"]) }
  when "jwt"
    rules = q["rules"]
    tokens = kept.call(keys_name + JSON.generate(rules)) do
      options = {}
      options[:type] = rules["type"] if rules.key?("type")
      options[:leeway] = rules["leeway"] if rules.key?("leeway")
      options[:max_size] = rules["max_size"] if rules.key?("max_size")
      SignatureTestJWT.new(kept.call(keys_name, &new_keys),
                           algorithms: rules["algorithms"], issuer: any.call(rules["issuer"]),
                           audience: any.call(rules["audience"]), **options)
    end
    tokens.clock = q["now"]
    { "claims" => tokens.verify(bytes.call("token")) }
  end
rescue Nginx::Signature::Error => e
  { "error" => e.class.to_s, "reason" => e.reason.to_s, "message" => e.message }
rescue StandardError, NotImplementedError => e
  { "error" => e.class.to_s, "message" => e.message }
end
Nginx.rputs JSON.generate(answer)
