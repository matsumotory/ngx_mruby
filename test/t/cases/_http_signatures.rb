# encoding: ascii-8bit
# Signs requests as RFC 9421 (HTTP Message Signatures) says, for
# test/t/cases/signature_http_message.rb and the scenario http_signature of
# test/perf/perf.rb, with the keys of _signature_tokens.rb.
#
# The caller writes the value of each covered component. So a signature that
# nginx accepts shows that ngx_mruby computed the same values.
module HttpSignatures
  # The names of RFC 9421, and what Key#sign calls the same algorithms.
  ALGORITHMS = { 'ed25519' => 'Ed25519', 'ecdsa-p256-sha256' => 'ES256', 'ecdsa-p384-sha384' => 'ES384',
                 'rsa-pss-sha512' => 'PS512', 'rsa-v1_5-sha256' => 'RS256' }.freeze

  module_function

  # The parameters of a signature. A Symbol is a token, nil leaves one out.
  def params(members)
    members.compact.map { |name, value| ";#{name}=#{value.is_a?(String) ? "\"#{value}\"" : value}" }.join
  end

  # The fields Signature-Input and Signature. components is an Array of the
  # identifier and the value of each component, for example
  # ['"@method"', 'GET']; members are the parameters, a Hash or the text.
  def sign(key, algorithm, components, members, label = 'sig1')
    line = "(#{components.map(&:first).join(' ')})#{members.is_a?(String) ? members : params(members)}"
    base = "#{components.map { |identifier, value| "#{identifier}: #{value}\n" }.join}\"@signature-params\": #{line}"
    { 'Signature-Input' => "#{label}=#{line}", 'Signature' => "#{label}=:#{[key.sign(ALGORITHMS[algorithm], base)].pack('m0')}:" }
  end

  # The fields of several signatures of one request.
  def join(*signatures)
    signatures.reduce { |a, b| a.merge(b) { |_, one, other| "#{one}, #{other}" } }
  end

  def content_digest(body, *names)
    names.map do |name|
      digest = Digest.const_get(name.delete('-').upcase).digest(body)
      "#{name}=:#{[digest].pack('m0')}:"
    end.join(', ')
  end
end
