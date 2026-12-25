# A session whose code waited in Nginx::Stream::Async.sleep and that the
# directive pass then gives to another server: the result of the other
# server's code is the result of that server's session only. Config:
# test/conf/conf.d/stream/56-async-sleep-pass.conf (ports 18360-18368).
# tcp_client is in test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: pass after Nginx::Stream::Async.sleep"

# What the code of the servers logged while the block ran. The dump of the
# code of a server, which nginx also writes to error.log, is not at the
# "[notice]" of a line.
def pass_case_log
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  offset = File.size(path)
  yield
  lines = File.open(path) do |f|
    f.seek(offset)
    f.read.to_s.split("\n")
  end
  lines.select { |l| l.include?('[notice]') && l.include?('pass case: code of ') }.map do |l|
    l.split('pass case: code of ', 2)[1].split(' ran', 2)[0]
  end
end

[
  [18360, 18364, '', 'stream_status = ABORT of the server that got the connection ends its session'],
  [18361, 18365, 'passed to 18365', 'stream_status = OK of the server that got the connection goes on to its return'],
  [18363, 18367, 'passed to 18367', 'a server that got the connection and sets no result goes on to its return'],
].each do |port, passed_to, reply, name|
  t.assert('stream pass after a wait', name) do
    answer = nil
    ran = pass_case_log { answer = tcp_client(port) }
    t.assert_equal ['EOF', reply], answer
    t.assert_equal [port.to_s, passed_to.to_s], ran
  end

  # The nginx of test.sh is a single process, so an answer here means that
  # it is still there after the session above.
  t.assert('stream pass after a wait', "the next session is answered (after #{port})") do
    t.assert_equal ['EOF', 'passed to 18367'], tcp_client(18367)
  end
end

t.assert('stream pass after a wait', 'stream_status = OK of a server with proxy_pass: each code runs once, and the client gets the reply of the upstream') do
  answer = nil
  ran = pass_case_log { answer = tcp_client(18362) }
  t.assert_equal ['EOF', 'from 18368'], answer
  t.assert_equal %w[18362 18366 18368], ran
end

t.report
