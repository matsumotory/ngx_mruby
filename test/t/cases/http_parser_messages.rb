# HTTP::URL and HTTP::Parser of mrbgems/mruby-http. The script
# test/html/http_parser_messages.rb has what each check does. Config:
# test/conf/conf.d/140-http-parser-messages.conf (port 18392).

t = SimpleTest.new "ngx_mruby test: HTTP::URL and HTTP::Parser (test/conf/conf.d/140-http-parser-messages.conf)"

HTTP_PARSER_VALUES = {
  'encode' => '[200011, "a%00b+c%FF~", true]',
  'decode' => '97 0 98 32 99 255 126 37 52',
  'first-request' => '["GET", "/a", "x=1", [["Host", "a"]], nil]',
  'upgrade-request' => '["/ws", "raw"]',
  'request-with-3' => '["GET", "/abcd3", [["Host", "a"]]]',
  'first-response' => '[[201, "ok"], [201, "ok"], [201, "ok"]]',
  'not-a-string' => '[["TypeError", "TypeError"], ["TypeError", "TypeError"], ["TypeError", "TypeError"]]',
  'part-of-a-string' => 'nothing raised',
  'request-then-response' => '[200, nil, "ok"]',
  'execute' => '[12, [nil]]',
  'execute-kept' => '[5, 200, "hello"]',
  'execute-first' => 'ArgumentError: no message to continue',
  'chunks' => '["abcdef", 6, true, 9000001, "ab"]',
  'many-chunks' => 'as fast after a large chunk',
}.freeze

HTTP_PARSER_VALUES.each do |check, value|
  t.assert('HTTP::URL and HTTP::Parser', check) do
    res = HttpRequest.new.get base(18392) + '/?' + check
    t.assert_equal 200, res.code
    t.assert_equal value, res['body']
  end
end

t.report
