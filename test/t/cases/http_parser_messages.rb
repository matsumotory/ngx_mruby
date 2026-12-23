# HTTP::URL and HTTP::Parser of mrbgems/mruby-http, which the default build of
# nginx does not take. The test build of build_config.rb has the gem, so that
# its mruby runs the checks of test/t/cases/_http_parser_messages.rb, each one
# in a process of its own.

t = SimpleTest.new "ngx_mruby test: HTTP::URL and HTTP::Parser"

HTTP_PARSER_VALUES = {
  'encode' => '[200011, "a%00b+c%FF~", true]',
  'decode' => '97 0 98 32 99 255 126 37 52',
}.freeze

HTTP_PARSER_VALUES.each do |check, value|
  t.assert('HTTP::URL and HTTP::Parser', check) do
    output = `mruby/build/test/bin/mruby #{suite_path('test/t/cases/_http_parser_messages.rb')} #{check} 2>&1`
    t.assert_equal [value, 0], [output.chomp, $?.exitstatus]
  end
end

t.report
