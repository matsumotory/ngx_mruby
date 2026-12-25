# The handler of /match_data (test/conf/conf.d/112-regexp-block-match-data.conf).
# One line per check; test/t/cases/regexp_block_match_data.rb has the expected
# lines, which are the values that CRuby gives for the same code.

lines = []
check = lambda do |name, &block|
  # No match is left over from the check before.
  'x' =~ /no match/
  value = begin
    block.call.inspect
  rescue Exception => e
    "#{e.class}: #{e.message}"
  end
  lines << "#{name}: #{value}"
end

s = 'a1b2c3'
re = /([a-z])(\d)/
named = /(?<letter>[a-z])(?<digit>\d)/

# The groups of the match that the block is called for.
check.call('gsub, $~[n]') { s.gsub(re) { $~[2] + $~[1] } }
check.call('gsub, $~[0]') { s.gsub(re) { "<#{$~[0]}>" } }
check.call('gsub, $~[:name]') { s.gsub(named) { $~[:digit] + $~['letter'] } }
check.call('gsub, captures and to_a') { r = []; s.gsub(re) { r << $~.captures << $~.to_a; '' }; r }
check.call('gsub, named_captures') { r = []; s.gsub(named) { r << $~.named_captures['digit']; '' }; r }
check.call('gsub, last_match') { s.gsub(re) { Regexp.last_match[2] + Regexp.last_match[1] } }
check.call('gsub!, $~[n]') { t = s.dup; t.gsub!(re) { $~[2] + $~[1] }; t }
check.call('scan, $~[n]') { r = []; s.scan(re) { r << $~[2] + $~[1] }; r }
check.call('scan, $~[:name]') { r = []; s.scan(named) { r << $~[:digit] }; r }
check.call('scan, last_match') { r = []; s.scan(re) { |a, b| r << [a, b, Regexp.last_match.captures] }; r }
check.call('without a group') { r = []; 'abc'.gsub(/[a-z]/) { r << [$~[0], $~[1], $~.captures]; '' }; r }
check.call('a group of some matches') { r = []; 'ab1c'.gsub(/([a-z])|(\d)/) { r << $~.captures; '' }; r }
check.call('a lookbehind') { 'a1b2'.gsub(/(?<=[a-z])(\d)/) { "<#{$~[1]}>" } }
check.call('a multibyte string') { 'あ1い2'.gsub(/([あ-ん])(\d)/) { $~[2] + $~[1] } == '1あ2い' }
check.call('the default of a Hash') { s.gsub(re, Hash.new { $~[2] + $~[1] }) }

# Matches of the empty text.
check.call('gsub, empty matches') { r = []; ['axb'.gsub(/(x*)/) { r << [$~[1], $~.begin(0)]; '-' }, r] }
check.call('scan, empty matches') { r = []; 'axb'.scan(/(x*)/) { r << [$~[1], $~.begin(0)] }; r }
check.call('an empty match at the end, a block') { 'xab'.gsub(/(x)?/) { '-' }; $~.to_a }
check.call('an empty match at the end, a String') { 'xab'.gsub(/(x)?/, '-'); $~.to_a }

# A $~ that the block keeps: its groups and positions stay those of its match.
check.call('kept by gsub') { r = []; s.gsub(re) { r << $~; '' }; r.map { |m| [m[1], m[2], m.begin(0), m.pre_match, m.post_match] } }
check.call('kept by scan') { r = []; s.scan(re) { r << $~ }; r.map { |m| [m[1], m.offset(2), m.to_s] } }
check.call('kept, then other matches') { r = []; s.scan(re) { r << $~ }; 'z9' =~ re; [r.map { |m| m[1] }, $~[1]] }
check.call('kept across GC') { r = []; s.gsub(re) { r << $~; $~ = nil; GC.start; '' }; GC.start; r.map { |m| m[0] } }
check.call('kept from many matches') do
  r = []
  ('a1b2' * 50).gsub(re) { r << $~ if ($~.begin(0) % 50).zero?; $~[2] }
  r.map { |m| [m[1], m[2], m.begin(0)] }
end

# Blocks that match again, and blocks that end the method.
check.call('a gsub in the block') { 'a1b2'.gsub(re) { m = $~; m[1].gsub(/./) { $~[0].upcase } + m[2] } }
check.call('the same regexp in the block') { r = []; 'a1b2'.gsub(re) { r << $~; 'q7r8'.scan(re) { r << $~ }; '' }; r.map { |m| m[0] } }
check.call('a match in the block') { 'a1b2'.gsub(re) { m = $~; 'z9' =~ re; m[1] + $~[1] } }
check.call('an exception in the block') do
  r = []
  begin
    s.gsub(re) { r << $~[1]; raise 'stop' if $~[1] == 'b'; '' }
  rescue => e
    r << e.message << $~[1]
  end
  r
end
check.call('break') { r = s.scan(re) { break $~[1] if $~[2] == '2' }; [r, $~[1]] }

Nginx.rputs lines.join("\n")
