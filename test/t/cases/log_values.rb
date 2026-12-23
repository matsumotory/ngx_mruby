t = SimpleTest.new "ngx_mruby test: values and code in the error log (test/conf/conf.d/147-log-values.conf)"

# The body of the response to a request, and the lines that nginx added to the
# log of the server.
def log_values(path)
  log = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'log_values.log')
  offset = File.exist?(log) ? File.size(log) : 0
  _, raw = tcp_client(18357, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  added = File.open(log) do |f|
    f.seek(offset)
    f.read.to_s
  end
  [raw.split("\r\n\r\n", 2)[1], added]
end

t.assert('error log', 'the level info has the names and the lengths of the values of a script') do
  body, log = log_values('/log_values')
  t.assert_equal "value-a-42|value-b-42\nsecond line|value-c-42\nsecond line", body
  t.assert_true log.include?('set variable key:log_values_a len:10,')
  t.assert_true log.include?('set variable key:log_values_b len:22,')
  t.assert_true log.include?('return value len:22,')
  %w[value-a value-b value-c second].each { |text| t.assert_equal [text, false], [text, log.include?(text)] }
end

t.assert('error log', 'the level info has the length of inline code') do
  body, log = log_values('/log_code')
  t.assert_equal 'content', body
  t.assert_true log.include?('hooked mruby inline access code: 23 bytes')
  ['rewrite', 'access', 'content', 'header filter', 'body filter', 'log'].each do |text|
    t.assert_equal [text, false], [text, log.include?("# #{text} code")]
  end
end

t.report
