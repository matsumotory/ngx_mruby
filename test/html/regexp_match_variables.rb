# The handler of /match_variables (test/conf/conf.d/104-regexp-match-variables.conf).
# One line per check; test/t/cases/regexp_match_variables.rb has the expected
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

path = '/v1/chat?k=1'
re = %r{/(v\d)/(\w+)}

# Each variable after =~.
check.call('$~') { path =~ re; [$~[0], $~[1], $~[2], $~[3]] }
check.call('$&') { path =~ re; $& }
check.call('$`') { "ab#{path}" =~ re; $` }
check.call("$'") { path =~ re; $' }
check.call('$+') { path =~ re; $+ }
check.call('$1 $2 $3') { path =~ re; [$1, $2, $3] }
check.call('$9 $10 $11') { 'abcdefghijk' =~ /(.)(.)(.)(.)(.)(.)(.)(.)(.)(.)(.)/; [$9, $10, $11] }
check.call('a group that took no part') { 'a' =~ /(a)(b)?/; [$1, $2] }
check.call('an empty group') { 'ab' =~ /a()b/; [$1, $&] }
check.call('in a String') { path =~ re; "#{$1}-#{$2}" }
check.call('a byte string') { "a\x00b" =~ /a(.)b/; $1.bytes }

# The variables follow $~: a match that fails and an assignment reset them.
check.call('no match') { path =~ re; path =~ /zzz/; [$~, $&, $`, $', $+, $1] }
check.call('$~ = nil') { path =~ re; $~ = nil; [$&, $1] }
check.call('$~ = a match') { m = re.match(path); 'q' =~ /(q)/; $~ = m; [$&, $1] }

# The other ways to match.
check.call('Regexp#match') { re.match(path); $1 }
check.call('Regexp#match with a position') { /a(.)/.match('a1a2', 1); [$1, $`] }
check.call('Regexp#match with a block') { re.match(path) { |m| [m[1], $1] } }
check.call('String#match') { path.match(re); $2 }
check.call('Regexp#===') { re === path; $1 }
check.call('match? keeps them') { 'ab' =~ /(b)/; [/z/.match?('z'), 'z'.match?(/z/), $1] }
check.call('Regexp.last_match') { path =~ re; [Regexp.last_match[1], $1] }
check.call('String#[]') { path[re]; $1 }
check.call('String#index') { 'abc'.index(/(c)/); $1 }
check.call('a named group') { '2026-12' =~ /(?<year>\d+)-(?<month>\d+)/; [$~[:year], $1, $~['month'], $2] }
check.call('flags') { path =~ /(V1)/i; $1 }
check.call('an interpolated literal') { v = 'v1'; path =~ /(#{v})/; $1 }
check.call('a Regexp in a literal') { r = /v(\d)/; path =~ /#{r}/; $1 }

# Conditions, and case/when.
check.call('if') { if path =~ re then $2 end }
check.call('&&') { path =~ /(v)/ && path =~ /(\d)/ && $1 }
check.call('while') { s = 'a1b2'; r = []; while s =~ /([a-z])\d/; r << $1; s = $'; end; r }
check.call('case/when') { case path when /\A(zzz)/ then :first when /(chat)/ then $1 end }
check.call('case/when without a match') { case path when /(zzz)/ then :first else [$~, $1] end }
check.call('case/in') { case path; in /(v\d)/ then $1 end }

# Blocks, methods and eval.
check.call('a block reads them') { path =~ re; [0].map { $1 } }
check.call('a match in a block') { [0].each { path =~ re }; $1 }
check.call('a method') { o = Object.new; def o.first(s); s =~ /(.)/; $1; end; o.first('q') }
check.call('eval') { path =~ re; eval('$1') }

# String#sub, #gsub and #scan.
check.call('sub with a block') { path.sub(re) { "<#{$2}:#{$1}>" } }
check.call('sub, then $1') { path.sub(re, 'x'); [$&, $1] }
check.call('sub! with a block') { s = 'abc'; s.sub!(/(b)/) { $1 * 2 }; s }
check.call('gsub with a block') { 'abc'.gsub(/(b)/) { $1 + $& } }
check.call('gsub with $` and $\'') { 'abc'.gsub(/./) { "[#{$`}|#{$'}]" } }
check.call('gsub! with a block') { s = 'abc'; s.gsub!(/(b)/) { $1.upcase }; s }
check.call('a match in the block of gsub') { 'a1b2'.gsub(/[a-z]\d/) { |m| m =~ /(.)(.)/; $2 + $1 } }
check.call('gsub without a match') { 'zz' =~ /(z)/; 'ab'.gsub(/(\d)/, 'x'); [$~, $1] }
check.call('scan with a block') { r = []; 'abc'.scan(/(b)/) { r << $1 << $& }; r }

# The blocks of String#gsub and #scan with several matches: each call of the
# block reads the groups of its own match.
check.call('gsub, several matches') { 'a1b2'.gsub(/([a-z])(\d)/) { $2 + $1 } }
check.call('gsub!, several matches') { s = 'a1b2'; s.gsub!(/([a-z])(\d)/) { $2 + $1 }; s }
check.call('gsub, $& of each match') { 'a1b2'.gsub(/[a-z]\d/) { "<#{$&}>" } }
check.call('gsub, $+ of each match') { 'a1b2'.gsub(/([a-z])(\d)/) { $+ } }
check.call('gsub, $10 of each match') { 'abcdefghijklmnopqrst'.gsub(/(.)(.)(.)(.)(.)(.)(.)(.)(.)(.)/) { $10 } }
check.call('gsub with a lookbehind') { 'a1b2'.gsub(/(?<=[a-z])(\d)/) { "<#{$1}>" } }
check.call('gsub, a group of some matches') { r = []; 'ab1c'.gsub(/([a-z])|(\d)/) { r << [$1, $2]; '' }; r }
check.call('gsub, empty matches') { 'ab'.gsub(/(x*)/) { "[#{$1}|#{$&}]" } }
check.call('gsub, named groups') { '2026-12 2027-01'.gsub(/(?<year>\d+)-(?<month>\d+)/) { "#{$2}/#{$1}" } }
check.call('gsub, a multibyte string') { 'あ1い2'.gsub(/([あ-ん])(\d)/) { $2 + $1 } == '1あ2い' }
check.call('gsub, the positions in $~') do
  'a1b2'.gsub(/(?<=[a-z])(?<digit>\d)/) { m = $~; "<#{m.string.byteslice(m.begin(:digit), m.end(:digit) - m.begin(:digit))}>" }
end
check.call('scan, several matches') { r = []; 'a1b2'.scan(/([a-z])(\d)/) { r << [$&, $1, $2, $+, $`, $'] }; r }
check.call('a new String at each read') { 'ab' =~ /(b)/; $1 << 'X'; $1 }

# The constants.
check.call('constants') { [re.class == Regexp, re.match(path).class == MatchData] }

Nginx.rputs lines.join("\n")
