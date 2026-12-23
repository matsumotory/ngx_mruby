# Calls that take a large number do not count up to it: Time.gm and
# Time#utc_offset of a year far from now, and Array#* of an empty Array.
# Config: test/conf/conf.d/145-numbers.conf (port 18315), script:
# test/html/large_counts.rb.

t = SimpleTest.new "ngx_mruby test: calls with a large number"

status, raw = tcp_client(18315, "GET /large_counts HTTP/1.0\r\nHost: localhost\r\n\r\n")
lines = {}
raw.split("\r\n\r\n", 2)[1].to_s.split("\n").each do |line|
  name, value = line.split(':', 2)
  lines[name] = value
end

t.assert('large-counts', 'the connection') { t.assert_equal 'EOF', status }

{
  'gm' => ['Time.gm of the year 2147483647', '67767976232845323'],
  'gm_before' => ['Time.gm of the year -2147481748', '-67768040606889600'],
  'utc_offset' => ['Time#utc_offset at the end of the year 2147483647', '0'],
  'empty_array' => ['an empty Array 1000000000 times', '0'],
}.each do |name, (what, value)|
  t.assert('large-counts', what) do
    result, milliseconds = lines[name].to_s.split(',')
    t.assert_equal value, result
    # The call takes less than a millisecond. The limit leaves room for the
    # noise of a busy machine.
    t.assert_true milliseconds.to_i <= 200, "#{milliseconds} ms"
  end
end

t.assert('large-counts', 'Time.gm gives the seconds of the days before a date') do
  t.assert_equal '[]', lines['wrong']
end

t.report
