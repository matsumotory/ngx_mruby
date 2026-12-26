# The records of Nginx::MCP::Pin when several workers read the same tools for the
# first time at the same time. Runs the mode "mcp_pin" of
# test/t/cases/_workers.rb: test/conf/workers/mcp_pin.conf (port 18180), and
# test/t/cases/_mcp_pin.rb, which sends the requests and answers for the
# servers. The records of one process are in mcp_checks.rb.

t = SimpleTest.new "ngx_mruby test: the records of the MCP tools across workers"

pin = workers_nginx('mcp_pin')
first = ->(key) { (pin[key] || []).first }

t.assert('mcp pin: workers', 'a tool that several workers record at the same time counts once towards max_size') do
  t.assert_nil first.call('error')
  servers = first.call('same_servers').to_i
  t.assert_true servers >= 1
  t.assert_equal "#{servers * 4}*200", first.call('same_lists')
  t.assert_true first.call('same_workers').to_i > 1, 'one worker answered every request'
  # every tool has a record: the max_size is that of the 30 of each server
  t.assert_equal "#{servers * 30}*200", first.call('same_calls')
end

t.assert('mcp pin: workers', 'two definitions that two workers read at the same time stop the tool') do
  servers = first.call('other_servers').to_i
  t.assert_true servers >= 1
  t.assert_equal "#{servers * 2}*200", first.call('other_lists')
  t.assert_equal "#{servers * 30}*403", first.call('other_calls')
end

t.assert('mcp pin: workers', 'a tool whose record has no room in one worker gets none for the definition that another reads') do
  servers = first.call('room_servers').to_i
  t.assert_true servers >= 1
  t.assert_equal "#{servers * 2}*200", first.call('room_lists')
  t.assert_equal "#{servers * 30}*403", first.call('room_calls')
end

t.assert('mcp pin: workers', 'nginx stops without another error or a leak') do
  t.assert_equal 'master exited 0; 4 of 4 workers ended', first.call('exit')
  # those of the tools without a record
  t.assert_equal first.call('room_lines'), first.call('error_lines')
  t.assert_nil first.call('sanitizer')
  (pin['valgrind'] || []).each { |v| t.assert_equal '0', v.split(':', 2)[1] }
end

t.report
