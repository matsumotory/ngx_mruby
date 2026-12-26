# env["rack.input"] of mrbgems/rack-based-api, and the StringIO of
# mrbgems/mruby-stringio that it reads the request body with.
# Config: test/conf/conf.d/71-rack-logger.conf (port 18157).
# Script: test/html/rack_input.rb, one line for each result, as inspect
# writes it.

t = SimpleTest.new "ngx_mruby test: rack.input and StringIO"

RACK_INPUT_BODY = "\xE3\x81\x82b\n\xE3\x81\x84c\nd"

def rack_input_lines(t, path)
  res = HttpRequest.new.post base(18157) + "/rack_input/#{path}", RACK_INPUT_BODY
  t.assert_equal 200, res.code
  res["body"].split("\n")
end

t.assert('rack.input - getc and a limit of gets take whole characters, and gets takes chomp', 'POST /rack_input/read') do
  t.assert_equal ['"\xE3\x81\x82"', '"b"', '"\xE3\x81\x84"', '"c\nd"', 'nil'], rack_input_lines(t, 'read')
end

t.assert('StringIO - open, puts, close, string= and the mode "w" do what they do in Ruby', 'POST /rack_input/stringio') do
  t.assert_equal ['"ab"', '"a"', '""', '"a\nb\n"', 'nil', 'TypeError'], rack_input_lines(t, 'stringio')
end

t.assert('rack.input - read and write raise for arguments that they cannot use', 'POST /rack_input/arguments') do
  t.assert_equal ['TypeError', 'TypeError', 'ArgumentError', '"\xE3\x81\x82b\n\xE3\x81\x84c\nd"'],
                 rack_input_lines(t, 'arguments?3')
end

t.report
