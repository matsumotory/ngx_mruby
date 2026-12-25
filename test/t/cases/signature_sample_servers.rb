# The samples of docs/guides/verify-tokens.md (113-guide-verify-tokens.conf and
# 116-guide-remote-keys.conf) and docs/guides/signed-agents.md
# (120-guide-signed-agents.conf) in an http block with two servers, the second
# one a copy of the first with another name (test/t/cases/_sample_servers.rb,
# ports 18358 and 18359).

t = SimpleTest.new "ngx_mruby test: two servers with the rules of a sample for tokens and signatures"

reader = 'user-1 may read the report'
agent = 'results for https://agent.example/.well-known/http-message-signatures-directory'
{
  'tokens' => [reader, '401', 'https://api.example.com has rules already'],
  'remote_tokens' => [reader, '401', 'https://api.example.com has rules already'],
  'agents' => [agent, '403', 'www.example.com has rules already'],
}.each do |sample, (accepted, refused, same)|
  servers = {}
  `ruby #{suite_path('test/t/cases/_sample_servers.rb')} #{sample}`.split("\n").each do |line|
    key, value = line.split('=', 2)
    servers[key] = value
  end
  puts servers.inspect if servers['error'] || servers['sanitizer']

  t.assert('sample servers', "#{sample}: a server and its copy with another name each accept what is made for them, and refuse the rest") do
    t.assert_equal [accepted, refused, accepted, refused].join(', '), servers['answers']
    t.assert_equal [nil, nil, 'exited 0'], servers.values_at('error', 'sanitizer', 'exit')
  end

  t.assert('sample servers', "#{sample}: nginx does not start with a copy that has the same name") do
    t.assert_equal same, servers['same']
  end
end

t.report
