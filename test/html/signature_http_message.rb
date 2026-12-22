# The handler of test/conf/conf.d/119-signature-http-message.conf: verifies the
# signature of its request with the rules in the header X-Rules, a JSON object,
# and answers with JSON. Cases: test/t/cases/signature_http_message.rb.
#
# "keys", the path of a JWK Set, makes an Nginx::Signature::HTTPMessage, and
# "agents", an object from the URL of an agent to such a path, an
# Nginx::Signature::WebBotAuth. A path that starts with /_remote/ is a location,
# whose set an Nginx::Signature::RemoteKeys fetches. The other members are the
# arguments of new, and "now" the time.

# The clock is the one of the case, so that the seconds inside and outside of
# the times do not depend on how long a request takes.
class SignatureTestMessage < Nginx::Signature::HTTPMessage
  attr_writer :clock

  private

  def now
    @clock || super
  end
end

class SignatureTestAgents < Nginx::Signature::WebBotAuth
  attr_writer :clock

  private

  def now
    @clock || super
  end
end

# The objects by their rules: a configuration makes each once and verifies many
# requests with it.
SIGNATURE_TEST_RULES = {} unless Object.const_defined?(:SIGNATURE_TEST_RULES)

r = Nginx::Request.new
answer = begin
  text = r.headers_in["X-Rules"]
  q = JSON.parse(text)
  clock = q.delete("now")
  name = JSON.generate(q)
  rules = SIGNATURE_TEST_RULES[name]
  if rules.nil?
    load = lambda do |file|
      next Nginx::Signature::Keys.load(file) unless file.start_with?("/_remote/")

      Nginx::Signature::RemoteKeys.new(file, "signature_remote")
    end
    keys = q.delete("keys")
    agents = q.delete("agents")
    options = {}
    q.each { |key, value| options[key.to_sym] = value == ":any" ? :any : value }
    rules = if keys
              SignatureTestMessage.new(load.call(keys), **options)
            else
              made = {}
              agents.each { |url, file| made[url] = load.call(file) }
              SignatureTestAgents.new(made, **options)
            end
    SIGNATURE_TEST_RULES.clear if SIGNATURE_TEST_RULES.size >= 64
    SIGNATURE_TEST_RULES[name] = rules
  end
  rules.clock = clock
  s = rules.verify(r)
  { "label" => s.label, "keyid" => s.keyid, "algorithm" => s.algorithm, "created" => s.created, "expires" => s.expires,
    "nonce" => s.nonce, "tag" => s.tag, "components" => s.components, "agent" => s.agent }
rescue Nginx::Signature::Error => e
  { "error" => e.class.to_s, "reason" => e.reason.to_s, "message" => e.message }
rescue StandardError, NotImplementedError => e
  { "error" => e.class.to_s, "message" => e.message }
end

if r.store["signature_answered"] || ["/ended/", "/logged/", "/streamed/"].any? { |prefix| r.var.uri.start_with?(prefix) }
  # a log handler
  Nginx.log Nginx::LOG_NOTICE, "signature after the end: #{answer["error"] ? "#{answer["error"]}: #{answer["message"]}" : "ok"};"
else
  r.store["signature_answered"] = true
  Nginx.rputs JSON.generate(answer)
end
