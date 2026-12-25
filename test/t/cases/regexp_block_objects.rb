# String#scan and #gsub with a block let go of the values of a match before the
# next one.
# Config: test/conf/conf.d/144-gc-wide-arrays.conf (port 18314), script:
# test/html/regexp_block_objects.rb.

t = SimpleTest.new "ngx_mruby test: the values of the matches of a regular expression"

status, raw = tcp_client(18314, "GET /regexp_blocks HTTP/1.0\r\nHost: localhost\r\n\r\n")
lines = raw.split("\r\n\r\n", 2)[1].to_s.split("\n").map { |line| line.split(':', 2) }

t.assert('regexp-block-objects', 'the connection and the methods') do
  t.assert_equal 'EOF', status
  t.assert_equal %w[scan scan_groups gsub gsub_groups gsub!], lines.map { |line| line[0] }
end

lines.each do |name, values|
  t.assert('regexp-block-objects', "the Strings that are alive after 100 and after 1000 matches of #{name}") do
    difference, matches = values.split(',').map { |n| n.to_i }
    t.assert_equal 1000, matches
    # There are 900 matches between the two counts.
    t.assert_true difference < 100, "#{difference} more"
  end
end

t.report
