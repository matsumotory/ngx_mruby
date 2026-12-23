# The sample of the guide "Tell signed agents apart"
# (docs/guides/signed-agents.md). Config:
# test/conf/conf.d/120-guide-signed-agents.conf (port 18282) with
# 121-guide-agent-directory.conf (18283), which stands in for the server of the
# agent. The rules themselves are tested in signature_http_message.rb.
#
# The limits and the count of refusals are for the address of the case, so the
# order of the tests matters. The openssl command makes every key and signature
# at run time.
require suite_path('test/t/cases/_signature_tokens.rb')
require suite_path('test/t/cases/_http_signatures.rb')

t = SimpleTest.new "ngx_mruby test: the sample of the guide on signed agents (test/conf/conf.d/120-guide-signed-agents.conf)"

AGENT = 'https://agent.example/.well-known/http-message-signatures-directory'
KEY = SignatureTokens::Key.new('Ed25519')
NEXT_KEY = SignatureTokens::Key.new('Ed25519')
UNSIGNED = [200, "results for a client without a good signature\n"].freeze
SIGNED = [200, "results for #{AGENT}\n"].freeze

# The key directory of the agent from now on, none without a key. nginx keeps the
# response of the one before for 10 seconds.
def agent_directory(*keys)
  file = html_path('guide_agent_directory')
  keys.empty? ? FileUtils.rm_f(file) : File.write(file, JSON.generate('keys' => keys.map(&:jwk)))
  File.delete(*Dir[File.join(ENV['NGINX_INSTALL_DIR'], 'agent_keys_cache', '*')])
  HttpRequest.new.get(base(18283) + '/_fetch_again')
end

# The fields that the agent adds to a request.
def agent_fields(key, keyid: key.thumbprint, agent: AGENT, label: 'sig1', covered: [])
  now = Time.now.to_i
  components = [['"@authority"', 'www.example.com'], ["\"signature-agent\";key=\"#{label}\"", "\"#{agent}\""]] + covered
  members = { 'created' => now, 'expires' => now + 300, 'keyid' => keyid, 'tag' => 'web-bot-auth' }
  HttpSignatures.sign(key, 'ed25519', components, members, label).merge('Signature-Agent' => "#{label}=\"#{agent}\"")
end

def search(fields = {})
  res = HttpVersions.request('1.1', 18282, '/search?q=nginx', headers: { 'Host' => 'www.example.com' }.merge(fields))
  [res.code, res.body]
end

t.assert('guide: signed agents', 'guide_signed_agents.request to 18282 gets guide_signed_agents.response') do
  # Without a directory, nothing is known about the signature.
  agent_directory
  t.assert_equal UNSIGNED, search(agent_fields(KEY))
  agent_directory(KEY)
  fields = agent_fields(KEY)
  request = File.read(html_path('guide_signed_agents.request'))
  { 'CREATED' => /created=(\d+)/, 'EXPIRES' => /expires=(\d+)/, 'THUMBPRINT' => /keyid="(.*?)"/ }.each do |name, pattern|
    request = request.sub(name, fields['Signature-Input'][pattern, 1])
  end
  request = request.sub('sig1=:SIGNATURE:', fields['Signature'])
  line, *lines = request.split("\n")
  res = HttpVersions.request('1.1', 18282, line.split(' ')[1], headers: lines.map { |field| field.split(': ', 2) }.to_h)
  t.assert_equal File.read(html_path('guide_signed_agents.response')), "HTTP/#{res.version} #{res.code} OK\n\n#{res.body}"
end

t.assert('guide: signed agents', 'a key that the agent adds is found, and a client gets 404 for the location of the keys') do
  t.assert_equal UNSIGNED, search(agent_fields(NEXT_KEY))
  agent_directory(KEY, NEXT_KEY)
  t.assert_equal SIGNED, search(agent_fields(NEXT_KEY))
  t.assert_equal SIGNED, search(agent_fields(KEY))
  t.assert_equal 404, HttpVersions.request('1.1', 18282, '/_agents/example').code
end

t.assert('guide: signed agents', 'the limits, and the ten bad signatures of an address that are verified') do
  t.assert_equal UNSIGNED, search(agent_fields(KEY, agent: 'https://other.example/keys'))
  # The burst of the limit is 5, and three requests have used some of it.
  t.assert_equal [[200, 503]], [Array.new(12) { search[0] }.uniq.sort]
  # a signed request is not one of the address
  t.assert_equal SIGNED, search(agent_fields(KEY))
  bad = agent_fields(KEY, keyid: NEXT_KEY.thumbprint)
  refused = 0
  refused += 1 while refused < 20 && search(bad)[0] == 403
  t.assert_equal 10, refused
  # Nothing is verified for the address any more.
  t.assert_not_equal SIGNED, search(agent_fields(KEY))
end

t.assert('guide: signed agents', 'a bad signature after one that is not verified is refused and counted, and a good one is found') do
  bad = agent_fields(KEY, keyid: NEXT_KEY.thumbprint)
  # an agent that is not in the list, a key that the agent does not have, and a
  # component that is not supported
  [agent_fields(KEY, agent: 'https://other.example/keys', label: 'first'),
   agent_fields(KEY, keyid: 'none', label: 'first'),
   agent_fields(KEY, label: 'first', covered: [['"@query-param";name="q"', 'nginx']])].each do |other|
    HttpRequest.new.get(base(18283) + '/_forget_refusals')
    t.assert_equal SIGNED, search(HttpSignatures.join(other, agent_fields(KEY)))
    refused = 0
    refused += 1 while refused < 20 && search(HttpSignatures.join(other, bad))[0] == 403
    t.assert_equal 10, refused
    t.assert_not_equal SIGNED, search(HttpSignatures.join(other, agent_fields(KEY)))
  end
end

t.report
