# Nginx::Request#uri_args and #post_args, and Nginx::Utils.escape. Config:
# test/conf/conf.d/143-request-args.conf (port 18395).

t = SimpleTest.new "ngx_mruby test: arguments of a request (test/conf/conf.d/143-request-args.conf)"

# The query, or the body, and the names and values that the methods give
REQUEST_ARGS = {
  'a=1&b=2' => '[["a", "1"], ["b", "2"]]',
  'x&debug=1&z' => '[["x", ""], ["debug", "1"], ["z", ""]]',
  'x&role=admin' => '[["x", ""], ["role", "admin"]]',
  'x' => '[["x", ""]]',
  'x=' => '[["x", ""]]',
  '=1&a==2' => '[["", "1"], ["a", "=2"]]',
  '&&a=1&' => '[["a", "1"]]',
  'a=1&b&a=2' => '[["a", "2"], ["b", ""]]'
}.freeze

t.assert('request arguments', 'an argument without "=" does not move the names and values after it') do
  REQUEST_ARGS.each do |args, pairs|
    res = HttpRequest.new.get base(18395) + '/args?' + args
    t.assert_equal [200, pairs], [res.code, res['body']]
    res = HttpRequest.new.post base(18395) + '/args', args
    t.assert_equal [200, pairs], [res.code, res['body']]
  end
end

t.assert('request arguments', 'a handler that decides by an argument') do
  ['debug=1', 'x&debug=1&z', 'x&debug=1', 'debug=1&x'].each do |args|
    t.assert_equal 403, HttpRequest.new.get(base(18395) + '/guarded?' + args).code
  end
  res = HttpRequest.new.get base(18395) + '/guarded?x&debug=0'
  t.assert_equal [200, 'args=x&debug=0'], [res.code, res['body']]
end

t.assert('Nginx::Utils.escape', 'the escaped form of each byte') do
  escaped = (0..255).map do |byte|
    char = byte.chr
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~'.include?(char) ? char : '%%%02X' % byte
  end
  res = HttpRequest.new.get base(18395) + '/escape?bytes'
  t.assert_equal 200, res.code
  t.assert_equal [escaped.join, 'a%2Fb%2Fc', '12', 'a%20b', '', '', 'k%201=v%2F1&k2=2'], res['body'].split("\n")
end

t.assert('Nginx::Utils.escape', 'the time for a long String') do
  res = HttpRequest.new.get base(18395) + '/escape?long'
  t.assert_equal [200, 'less than a loop'], [res.code, res['body']]
end

t.assert('HttpRequest#escape', 'the same escaped form, and the time for a long String') do
  res = HttpRequest.new.get base(18395) + '/escape?http-request'
  t.assert_equal [200, 'true a%20b%2Bc less than a loop'], [res.code, res['body']]
end

t.assert('HttpRequest#escape', 'a value with many spaces') do
  res = HttpRequest.new.get base(18395) + '/escape?http-request-spaces'
  t.assert_equal [200, 'true 280005'], [res.code, res['body']]
end

t.report
