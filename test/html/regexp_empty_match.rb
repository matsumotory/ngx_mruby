# The handler of /empty_match (test/conf/conf.d/112-regexp-block-match-data.conf).
# One line per check; test/t/cases/regexp_empty_match.rb has the expected
# lines.

lines = []
check = lambda do |name, &block|
  value = begin
    block.call.inspect
  rescue Exception => e
    "#{e.class}: #{e.message}"
  end
  lines << "#{name}: #{value}"
end

# A match of the empty text further on than where the search started. The next
# search starts after the character at the match.
check.call('scan, after a multibyte character') { 'あ12'.scan(/(?=(\d))/) }
check.call('scan, before each of three') { 'あbbb'.scan(/(?=b)/).size }
check.call('scan with a block') { r = []; 'あ12'.scan(/(?=\d)/) { r << $~.post_match }; r }
check.call('scan, a multibyte character after others') { 'xyあ'.scan(/(?=[^xy])/).size }
check.call('scan, a boundary') { 'あ,b,c'.scan(/(?<=,)/).size }
check.call('scan, each position') { ['あいう'.scan(//).size, 'abc'.scan(//).size, ''.scan(//).size] }
check.call('gsub, after a multibyte character') { 'あ12'.gsub(/(?=\d)/, '-') == 'あ-1-2' }
check.call('gsub, each position') { 'あい'.gsub(//, '-') == '-あ-い-' }

# A part of a longer String, cut inside of a character: the bytes that follow
# in the longer String are not part of it.
whole = 'a' * 40 + 'あ' + 'b' * 40
part = whole.byteslice(0, 41)
same = 'a' * 40 + whole.byteslice(40, 1)
check.call('a part, equal to its copy') { part == same }
check.call('a part, scan') { [part.scan(//).size, same.scan(//).size] }
check.call('a part, scan with a block') { n = 0; part.scan(//) { n += 1 }; n }
check.call('a part, gsub') { [part.gsub(//, '-').bytesize, same.gsub(//, '-').bytesize] }
check.call('a part, gsub with a block') { part.gsub(//) { '-' } == same.gsub(//) { '-' } }

Nginx.rputs lines.join("\n")
