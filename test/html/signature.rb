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

# The keys of the last "jwt" by their text. A configuration makes its keys once
# and verifies many tokens with them, so good and refused tokens go through one
# object here too; parsing them for each token would also take most of the time
# of the case under valgrind.
SIGNATURE_TEST_KEYS = {} unless Object.const_defined?(:SIGNATURE_TEST_KEYS)

any = lambda { |value| value == [":any"] ? :any : value }
q = JSON.parse(Nginx::Request.new.body)
bytes = lambda { |name| q[name] && q[name].unpack1("m") }

answer = begin
  keys = if q["path"]
           Nginx::Signature::Keys.load(q["path"], kid: q["kid"])
         elsif q["do"] == "jwt" && !q["kid"]
           SIGNATURE_TEST_KEYS[q["keys"]] || begin
             made = Nginx::Signature::Keys.new(bytes.call("keys"))
             SIGNATURE_TEST_KEYS.clear
             SIGNATURE_TEST_KEYS[q["keys"]] = made
           end
         else
           Nginx::Signature::Keys.new(bytes.call("keys"), kid: q["kid"])
         end
  case q["do"]
  when "keys"
    { "size" => keys.size, "kids" => keys.kids }
  when "verify"
    { "result" => keys.verify(q["algorithm"], bytes.call("signature"), bytes.call("data"), q["key_id"]) }
  when "jwt"
    rules = q["rules"]
    options = {}
    options[:type] = rules["type"] if rules.key?("type")
    options[:leeway] = rules["leeway"] if rules.key?("leeway")
    options[:max_size] = rules["max_size"] if rules.key?("max_size")
    tokens = SignatureTestJWT.new(keys, algorithms: rules["algorithms"], issuer: any.call(rules["issuer"]),
                                        audience: any.call(rules["audience"]), **options)
    tokens.clock = q["now"]
    { "claims" => tokens.verify(bytes.call("token")) }
  end
rescue Nginx::Signature::Error => e
  { "error" => e.class.to_s, "reason" => e.reason.to_s, "message" => e.message }
rescue StandardError, NotImplementedError => e
  { "error" => e.class.to_s, "message" => e.message }
end
Nginx.rputs JSON.generate(answer)
