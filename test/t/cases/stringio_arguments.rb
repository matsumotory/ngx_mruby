# StringIO of mrbgems/mruby-stringio with a limit, a length and a position that
# come from the request, on env["rack.input"] and on an object of the script.
# Config: test/conf/conf.d/71-rack-logger.conf (port 18157).
# Script: test/html/stringio_arguments.rb, one line for each result, as inspect
# writes it.

t = SimpleTest.new "ngx_mruby test: arguments of StringIO"

def stringio_arguments_lines(t, path)
  res = HttpRequest.new.post base(18157) + "/stringio/#{path}", "abc\nde\nf"
  t.assert_equal 200, res.code
  res["body"].split("\n")
end

t.assert('StringIO - each and readlines take a limit', 'POST /stringio/lines?2') do
  t.assert_equal ['["ab", "c\n", "de", "\n", "f"]'] * 3, stringio_arguments_lines(t, 'lines?2')
end

t.assert('StringIO - each and readlines raise for the limit 0', 'POST /stringio/lines?0') do
  t.assert_equal ['ArgumentError'] * 3, stringio_arguments_lines(t, 'lines?0')
end

t.assert('StringIO - each and readlines raise for a limit that is too large', 'POST /stringio/lines?99999999999999999999') do
  t.assert_equal ['RangeError'] * 3, stringio_arguments_lines(t, 'lines?99999999999999999999')
end

t.assert('StringIO - gets raises for a limit that is not a number', 'POST /stringio/gets?2') do
  t.assert_equal ['"ab"', 'TypeError', 'TypeError', '"c\n"'], stringio_arguments_lines(t, 'gets?2')
end

t.assert('StringIO - read takes its own string as the buffer, and a position after the end', 'POST /stringio/read?4') do
  t.assert_equal ['["de\nf", "de\nf"]', '["", ""]'], stringio_arguments_lines(t, 'read?4')
end

t.assert('StringIO - eof? of a closed object, and reopen after the block of open', 'POST /stringio/closed') do
  t.assert_equal ['IOError', '"de"'], stringio_arguments_lines(t, 'closed')
end

t.report
