
# Constant
assert("OnigRegexp::CONSTANT") do
  assert_equal 1, OnigRegexp::IGNORECASE
  assert_equal 2, OnigRegexp::EXTENDED
  assert_equal 4, OnigRegexp::MULTILINE
end


# Class method
assert('OnigRgexp.compile', '15.2.15.6.2') do
  assert_equal OnigRegexp.compile('.*'), OnigRegexp.compile('.*')
end

assert('OnigRegexp.escape', '15.2.15.6.2') do
  escaping_chars = "\n\t\r\f #$()*+-.?[\\]^{|}"
  assert_equal '\n\t\r\f\\ \#\$\(\)\*\+\-\.\?\[\\\\\]\^\{\|\}', OnigRegexp.escape(escaping_chars)
  assert_equal 'cute\nmruby\tcute', OnigRegexp.escape("cute\nmruby\tcute")
end

assert('OnigRegexp.last_match', '15.2.15.6.3') do
  OnigRegexp.new('.*') =~ 'ginka'
  assert_equal 'ginka', OnigRegexp.last_match[0]

  OnigRegexp.new('zzz') =~ 'ginka'
  assert_nil OnigRegexp.last_match
end

assert('OnigRegexp.quote', '15.2.15.6.4') do
  assert_equal '\n', OnigRegexp.quote("\n")
end

# Instance method
assert('OnigRegexp#initialize', '15.2.15.7.1') do
  assert_equal OnigRegexp, OnigRegexp.new(".*").class
  assert_equal OnigRegexp, OnigRegexp.new(".*", OnigRegexp::MULTILINE).class
end

assert('OnigRegexp#initialize_copy', '15.2.15.7.2') do
  r1 = OnigRegexp.new(".*")
  r2 = r1.dup
  assert_equal r1, r2
  assert_equal 'kawa', r2.match('kawa')[0]
end

assert("OnigRegexp#==", '15.2.15.7.3') do
  reg1 = reg2 = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")
  reg3 = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")
  reg4 = OnigRegexp.new("(https://[^/]+)[-a-zA-Z0-9./]+")

  assert_true(reg1 == reg2 && reg1 == reg3 && !(reg1 == reg4))

  assert_false(OnigRegexp.new("a") == "a")
end

assert("OnigRegexp#===", '15.2.15.7.4') do
  reg = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")
  assert_true reg === "http://example.com"
  assert_false reg === "htt://example.com"

  assert_false /a/ === Object.new
end

assert('OnigRegexp#=~', '15.2.15.7.5') do
  assert_equal(0) { OnigRegexp.new('.*') =~ 'akari' }
  assert_equal(nil) { OnigRegexp.new('t') =~ 'akari' }
end

assert("OnigRegexp#casefold?", '15.2.15.7.6') do
  assert_false OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+", OnigRegexp::MULTILINE).casefold?
  assert_true OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+", OnigRegexp::IGNORECASE | OnigRegexp::EXTENDED).casefold?
  assert_true OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+", OnigRegexp::MULTILINE | OnigRegexp::IGNORECASE).casefold?
  assert_false OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+").casefold?
  assert_true OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+", true).casefold?
end

assert("OnigRegexp#match", '15.2.15.7.7') do
  reg = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")
  assert_false reg.match("http://masamitsu-murase.12345/hoge.html").nil?
  assert_nil reg.match("http:///masamitsu-murase.12345/hoge.html")

  reg = OnigRegexp.new('def')
  assert_equal "def", reg.match('abcdef', 3)[0]
  assert_nil reg.match('abcdef', -1)
  assert_nil reg.match('abcdef', 4)
  assert_nil reg.match(nil, 3)
end

assert("OnigRegexp#source", '15.2.15.7.8') do
  str = "(https?://[^/]+)[-a-zA-Z0-9./]+"
  reg = OnigRegexp.new(str)

  assert_equal str, reg.source
end

assert("OnigRegexp#named_captures") do
  reg = OnigRegexp.new("(?<a>a)(?<b>b)(?<a>a)")
  expect = {"a" => [1,3], "b" => [2]}
  assert_equal expect, reg.named_captures

  reg = OnigRegexp.new("(.)(.)")
  assert_equal({}, reg.named_captures)
end


assert("OnigRegexp#names") do
  reg = OnigRegexp.new("(?<a>a)(?<b>b)(?<c>c)")
  assert_equal %w[a b c], reg.names

  reg = OnigRegexp.new("(.)(.)")
  assert_equal [], reg.names
end

if OnigRegexp.const_defined? :ASCII_RANGE
  assert('OnigRegexp#options (no options)') do
    assert_equal OnigRegexp::ASCII_RANGE | OnigRegexp::POSIX_BRACKET_ALL_RANGE | OnigRegexp::WORD_BOUND_ALL_RANGE, OnigRegexp.new(".*").options
  end

  assert('OnigRegexp#options (multiline)') do
    assert_equal OnigRegexp::MULTILINE | OnigRegexp::ASCII_RANGE | OnigRegexp::POSIX_BRACKET_ALL_RANGE | OnigRegexp::WORD_BOUND_ALL_RANGE, OnigRegexp.new(".*", OnigRegexp::MULTILINE).options
  end
end

assert("OnigRegexp#inspect") do
  reg = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")

  assert_equal '/(https?:\/\/[^\/]+)[-a-zA-Z0-9.\/]+/', reg.inspect
  assert_equal '/abc\nd\te/mi', OnigRegexp.new("abc\nd\te", OnigRegexp::MULTILINE | OnigRegexp::IGNORECASE).inspect
  assert_equal '/abc/min', OnigRegexp.new("abc", OnigRegexp::MULTILINE | OnigRegexp::IGNORECASE, "none").inspect
  assert_equal "/\\\\\\+\\//", /\\\+\//.inspect
end

assert("OnigRegexp#to_s") do
  assert_equal '(?-mix:ab+c)', OnigRegexp.new("ab+c").to_s
  assert_equal '(?-mix:ab+c)', /ab+c/.to_s
  assert_equal '(?mx-i:ab+c)', OnigRegexp.new("ab+c", OnigRegexp::MULTILINE | OnigRegexp::EXTENDED).to_s
  assert_equal '(?mi-x:ab+c)', /ab+c/im.to_s
  assert_equal '(?mi-x:ab+c)', /ab+c/imn.to_s
  assert_equal "(?-mix:\\\\\\+)", /\\\+/.to_s
end

assert("OnigRegexp#to_s (composition)") do
  re1 = OnigRegexp.new("ab+c")
  re2 = OnigRegexp.new("xy#{re1}z")
  assert_equal '(?-mix:xy(?-mix:ab+c)z)', re2.to_s

  re3 = OnigRegexp.new("ab.+c", OnigRegexp::MULTILINE)
  re4 = OnigRegexp.new("xy#{re3}z", OnigRegexp::IGNORECASE)
  assert_equal '(?i-mx:xy(?m-ix:ab.+c)z)', re4.to_s

  re5 = /\\\+/
  re6 = /xy#{re5}z/
  assert_equal "(?-mix:xy(?-mix:\\\\\\+)z)", re6.to_s
end

# Extended patterns.
assert("OnigRegexp#match (no flags)") do
  [
    [ ".*", "abcd\nefg", "abcd" ],
    [ "^a.", "abcd\naefg", "ab" ],
    [ "^a.", "bacd\naefg", "ae" ],
    [ ".$", "bacd\naefg", "d" ],
    [ "bc", :abc, "bc"],
    [ "bj", "obj", "bj"],
  ].each do |reg, str, result|
    m = OnigRegexp.new(reg).match(str)
    assert_equal result, m[0] if assert_false m.nil?
  end

  assert_raise(TypeError) { /a/.match(Object.new) }
end

assert("OnigRegexp#match (multiline)") do
  patterns = [
    [ OnigRegexp.new(".*", OnigRegexp::MULTILINE), "abcd\nefg", "abcd\nefg" ]
  ]

  patterns.each{ |reg, str, result| assert_equal result, reg.match(str)[0] }
end

assert("OnigRegexp#match (ignorecase)") do
  [
    [ "aBcD", "00AbcDef", "AbcD" ],
    [ "0x[a-f]+", "00XaBCdefG", "0XaBCdef" ],
    [ "0x[^c-f]+", "00XaBCdefG", "0XaB" ]
  ].each do |reg, str, result|
    m = OnigRegexp.new(reg, OnigRegexp::IGNORECASE|OnigRegexp::EXTENDED).match(str)
    assert_equal result, m[0] if assert_false m.nil?
  end
end

assert("OnigRegexp#match (none encoding)") do
  assert_equal 2, /\x82/n =~ "あ"
end

assert("OnigRegexp#match (with block)") do
  reg = OnigRegexp.new("(https?://[^/]+)[-a-zA-Z0-9./]+")
  reg.match("http://masamitsu-murase.12345/hoge.html") do |m|
    assert_true m.is_a?(OnigMatchData)
    assert_equal "http://masamitsu-murase.12345/hoge.html", m[0]
  end
end

assert('OnigRegexp.version') do
  assert_kind_of String, OnigRegexp.version
end

def onig_match_data_example
  OnigRegexp.new('(\w+)(\w)').match('+aaabb-')
end

def onig_mismatch_data_example
  OnigRegexp.new('abc').match('z')
end

assert('OnigMatchData.new') do
  assert_raise(NoMethodError) { OnigMatchData.new('aaa', 'i') }
end

assert('OnigMatchData#[]', '15.2.16.3.1') do
  m = onig_match_data_example
  assert_equal 'aaabb', m[0]
  assert_equal 'aaab', m[1]
  assert_equal 'b', m[2]
  assert_nil m[3]

  m = OnigRegexp.new('(?<name>\w\w)').match('aba')
  assert_raise(TypeError) { m[[]] }
  assert_raise(IndexError) { m['nam'] }
  assert_equal 'ab', m[:name]
  assert_equal 'ab', m['name']
  assert_equal 'ab', m[1]

  m = OnigRegexp.new('(\w) (\w) (\w) (\w)').match('a b c d')
  assert_equal %w(a b c d), m[1..-1]
end

assert('OnigMatchData#begin', '15.2.16.3.2') do
  m = onig_match_data_example
  assert_equal 1, m.begin(0)
  assert_equal 1, m.begin(1)
  assert_raise(IndexError) { m.begin 3 }
end

assert('OnigMatchData#captures', '15.2.16.3.3') do
  m = onig_match_data_example
  assert_equal ['aaab', 'b'], m.captures

  m = OnigRegexp.new('(\w+)(\d)?').match('+aaabb-')
  assert_equal ['aaabb', nil], m.captures
end

assert('OnigMatchData#end', '15.2.16.3.4') do
  m = onig_match_data_example
  assert_equal 6, m.end(0)
  assert_equal 5, m.end(1)
  assert_raise(IndexError) { m.end 3 }
end

assert('OnigMatchData#initialize_copy', '15.2.16.3.5') do
  m = onig_match_data_example
  c = m.dup
  assert_equal m.to_a, c.to_a
end

assert('OnigMatchData#length', '15.2.16.3.6') do
  assert_equal 3, onig_match_data_example.length
end

assert('OnigMatchData#offset', '15.2.16.3.7') do
  assert_equal [1, 6], onig_match_data_example.offset(0)
  assert_equal [1, 5], onig_match_data_example.offset(1)
end

assert('OnigMatchData#post_match', '15.2.16.3.8') do
  assert_equal '-', onig_match_data_example.post_match
end

assert('OnigMatchData#pre_match', '15.2.16.3.9') do
  assert_equal '+', onig_match_data_example.pre_match
end

assert('OnigMatchData#size', '15.2.16.3.10') do
  assert_equal 3, onig_match_data_example.length
end

assert('OnigMatchData#string', '15.2.16.3.11') do
  assert_equal '+aaabb-', onig_match_data_example.string
end

assert('OnigMatchData#to_a', '15.2.16.3.12') do
  assert_equal ['aaabb', 'aaab', 'b'], onig_match_data_example.to_a
end

assert('OnigMatchData#to_s', '15.2.16.3.13') do
  assert_equal 'aaabb', onig_match_data_example.to_s
end

assert('OnigMatchData#regexp') do
  assert_equal '(\w+)(\w)', onig_match_data_example.regexp.source
end

assert('OnigMatchData#named_captures') do
  # Skip if mruby-array-ext gem is not available
  skip unless Array.respond_to?(:to_h)

  m = OnigRegexp.new("(?<a>.)(?<b>.)").match("01")
  assert_equal({"a" => "0", "b" => "1"}, m.named_captures)

  m = OnigRegexp.new("(?<a>.)(?<b>.)?").match("0")
  assert_equal({"a" => "0", "b" => nil}, m.named_captures)

  m = OnigRegexp.new("(?<a>.)(?<a>.)").match("01")
  assert_equal({"a" => "1"}, m.named_captures)

  m = OnigRegexp.new("(?<a>.)(?<b>.)").match("01")
  assert_equal({a: "0", b: "1"}, m.named_captures(symbolize_names: true))
end

assert('OnigMatchData#names') do
  reg = OnigRegexp.new("(?<a>a)(?<b>b)(?<c>c)")
  m = reg.match("abc")
  assert_equal %w[a b c], m.names
end

assert('Invalid regexp') do
  assert_raise(RegexpError) { OnigRegexp.new '[aio' }
end

assert('Invalid argument') do
  assert_raise(ArgumentError) { "".sub(//) }
  assert_raise(ArgumentError) { "".onig_regexp_sub(OnigRegexp.new('')) }
end

assert('a String that ends inside of a character') do
  assert_equal "X", "\xf0".gsub(/[^a]/, "X")
  assert_equal "aX", "a\xf0".sub(/[^a]/, "X")
end

assert('String#onig_regexp_gsub') do
  test_str = 'hello mruby'
  assert_equal 'h*ll* mr*by', test_str.onig_regexp_gsub(OnigRegexp.new('[aeiou]'), '*')
  assert_equal 'h<e>ll<o> mr<u>by', test_str.onig_regexp_gsub(OnigRegexp.new('([aeiou])'), '<\1>')
  assert_equal 'h e l l o  m r u b y ', test_str.onig_regexp_gsub(OnigRegexp.new('\w')) { |v| v + ' ' }
  assert_equal 'h{e}ll{o} mr{u}by', test_str.onig_regexp_gsub(OnigRegexp.new('(?<hoge>[aeiou])'), '{\k<hoge>}')
  assert_equal '.h.e.l.l.o. .m.r.u.b.y.', test_str.onig_regexp_gsub(OnigRegexp.new(''), '.')
  assert_equal " hello\n mruby", "hello\nmruby".onig_regexp_gsub(OnigRegexp.new('^'), ' ')
  assert_equal "he<l><><l><>o mruby", test_str.onig_regexp_gsub(OnigRegexp.new('(l)'), '<\1><\2>')
end

assert('String#onig_regexp_gsub with hash') do
  assert_equal('azc', 'abc'.gsub(/b/, "b" => "z"))
  assert_equal('ac', 'abc'.gsub(/b/, {}))
  assert_equal('a1c', 'abc'.gsub(/b/, "b" => 1))
  assert_equal('aBc', 'abc'.gsub(/b/, Hash.new {|h, k| k.upcase }))
  assert_equal('a[\&]c', 'abc'.gsub(/b/, "b" => '[\&]'))
  assert_equal('aBcaBc', 'abcabc'.gsub(/b/, Hash.new {|h, k| h[k] = k.upcase }))
  assert_equal('aBcDEf', 'abcdef'.gsub(/de|b/, "b" => "B", "de" => "DE"))
  assert_equal("X\u3042Y\u3044X", "a\u3042b\u3044a".gsub(/[ab]/, "a" => "X", "b" => "Y"))
  assert_equal("\u3042Y", "\u3042b".sub(/b/, "b" => "Y"))
end

assert('String#onig_regexp_scan') do
  test_str = 'mruby world'
  assert_equal ['mruby', 'world'], test_str.onig_regexp_scan(OnigRegexp.new('\w+'))
  assert_equal ['mru', 'by ', 'wor'], test_str.onig_regexp_scan(OnigRegexp.new('...'))
  assert_equal [['mru'], ['by '], ['wor']], test_str.onig_regexp_scan(OnigRegexp.new('(...)'))
  assert_equal [['mr', 'ub'], ['y ', 'wo']], test_str.onig_regexp_scan(OnigRegexp.new('(..)(..)'))

  result = []
  assert_equal test_str, test_str.onig_regexp_scan(OnigRegexp.new('\w+')) { |v| result << "<<#{v}>>" }
  assert_equal ['<<mruby>>', '<<world>>'], result

  result = ''
  assert_equal test_str, test_str.onig_regexp_scan(OnigRegexp.new('(.)(.)')) { |x, y| result += y; result += x }
  assert_equal 'rmbu yowlr', result

  assert_equal [""] * (test_str.length + 1), test_str.onig_regexp_scan(OnigRegexp.new(''))
  assert_equal [""], "".onig_regexp_scan(OnigRegexp.new(''))
end

assert('String#onig_regexp_sub') do
  test_str = 'hello mruby'
  assert_equal 'h*llo mruby', test_str.onig_regexp_sub(OnigRegexp.new('[aeiou]'), '*')
  assert_equal 'h<e>llo mruby', test_str.onig_regexp_sub(OnigRegexp.new('([aeiou])'), '<\1>')
  assert_equal 'h ello mruby', test_str.onig_regexp_sub(OnigRegexp.new('\w')) { |v| v + ' ' }
  assert_equal 'h{e}llo mruby', test_str.onig_regexp_sub(OnigRegexp.new('(?<hoge>[aeiou])'), '{\k<hoge>}')
  assert_equal "heOlo mruby", test_str.onig_regexp_sub(OnigRegexp.new("l"), "O") { "X" }
end

assert('String#onig_regexp_sub with hash') do
  assert_equal('azc', 'abc'.sub(/b/, "b" => "z"))
  assert_equal('ac', 'abc'.sub(/b/, {}))
  assert_equal('a1c', 'abc'.sub(/b/, "b" => 1))
  assert_equal('aBc', 'abc'.sub(/b/, Hash.new {|h, k| k.upcase }))
  assert_equal('a[\&]c', 'abc'.sub(/b/, "b" => '[\&]'))
  assert_equal('aBcabc', 'abcabc'.sub(/b/, Hash.new {|h, k| h[k] = k.upcase }))
  assert_equal('aBcdef', 'abcdef'.sub(/de|b/, "b" => "B", "de" => "DE"))
end

assert('String#onig_regexp_split') do
  test_str = 'cute mruby cute'
  assert_equal ['cute', 'mruby', 'cute'], test_str.onig_regexp_split
  assert_equal ['cute', 'mruby', 'cute'], test_str.onig_regexp_split(OnigRegexp.new(' '))

  prev_splitter = $;
  $; = OnigRegexp.new ' \w'
  assert_equal ['cute', 'ruby', 'ute'], test_str.onig_regexp_split
  assert_equal ['cute', 'ruby', 'ute'], test_str.onig_regexp_split(nil)
  assert_equal ['cute', 'ruby cute'], test_str.onig_regexp_split(nil, 2)
  $; = 't'
  assert_equal ['cu', 'e mruby cu', 'e'], test_str.onig_regexp_split
  assert_equal ['cu', 'e mruby cu', 'e'], test_str.onig_regexp_split(nil)
  assert_equal ['cu', 'e mruby cute'], test_str.onig_regexp_split(nil, 2)
  $; = nil
  assert_equal ['cute', 'mruby', 'cute'], test_str.onig_regexp_split
  assert_equal ['cute', 'mruby', 'cute'], test_str.onig_regexp_split(nil)
  assert_equal ['cute', 'mruby cute'], test_str.onig_regexp_split(nil, 2)
  $; = 1
  assert_raise(TypeError) { "".onig_regexp_split }
  $; = prev_splitter

  assert_equal ['h', 'e', 'l', 'l', 'o'], 'hello'.onig_regexp_split(OnigRegexp.new(''))
  assert_equal ["h", "e", "l", "l", "o", ""], 'hello'.onig_regexp_split(OnigRegexp.new(''), -1)
  assert_equal ["h", "", "i", "", "!", "", ""], "hi!".onig_regexp_split(OnigRegexp.new('()'), -1)
  assert_equal ["h", "el", "lo"], "hello".onig_regexp_split(OnigRegexp.new('(el)|(xx)'))

  assert_equal ['あ', 'い', 'う', 'え', 'お'], 'あいうえお'.onig_regexp_split('')
  assert_equal ['あ', 'い', 'う', 'え', 'お', ''], 'あいうえお'.onig_regexp_split('', -1)
  assert_equal ['あいうえお'], 'あいうえお'.onig_regexp_split('', 1)
  assert_equal ['あ', 'いうえお'], 'あいうえお'.onig_regexp_split('', 2)
  assert_equal ['あ', 'い', 'うえお'], 'あいうえお'.onig_regexp_split('', 3)

  assert_equal ['あ', 'い', 'う', 'え', 'お'], 'あいうえお'.onig_regexp_split(OnigRegexp.new(''))
  assert_equal ['あ', 'い', 'う', 'え', 'お', ''], 'あいうえお'.onig_regexp_split(OnigRegexp.new(''), -1)
  assert_equal ['あいうえお'], 'あいうえお'.onig_regexp_split(OnigRegexp.new(''), 1)
  assert_equal ['あ', 'いうえお'], 'あいうえお'.onig_regexp_split(OnigRegexp.new(''), 2)
  assert_equal ['あ', 'い', 'うえお'], 'あいうえお'.onig_regexp_split(OnigRegexp.new(''), 3)

  assert_equal ['h', 'e', 'llo'], 'hello'.onig_regexp_split(OnigRegexp.new(''), 3)
  assert_equal ['h', 'i', 'd', 'a', 'd'], 'hi dad'.onig_regexp_split(OnigRegexp.new('\s*'))

  test_str = '1, 2, 3, 4, 5,, 6'
  assert_equal ['1', '2', '3', '4', '5', '', '6'], test_str.onig_regexp_split(OnigRegexp.new(',\s*'))

  test_str = '1,,2,3,,4,,'
  assert_equal ['1', '', '2', '3', '', '4'], test_str.onig_regexp_split(OnigRegexp.new(','))
  assert_equal ['1', '', '2', '3,,4,,'], test_str.onig_regexp_split(OnigRegexp.new(','), 4)
  assert_equal ['1', '', '2', '3', '', '4', '', ''], test_str.onig_regexp_split(OnigRegexp.new(','), -4)

  assert_equal [], ''.onig_regexp_split(OnigRegexp.new(','), -1)

  assert_equal ["こ", "に", "ち", "わ"], "こ,に,ち,わ".onig_regexp_split(",")
  assert_raise(TypeError) { "".onig_regexp_split(1) }

  # A Regexp literal can resolve to another Regexp implementation (e.g. mruby
  # core mruby-regexp) when it is built alongside this gem. split must still
  # accept it instead of trying to coerce it into a String.
  assert_equal ['JP', 'US', ' UK'], 'JP,US, UK'.onig_regexp_split(/,/)
  assert_equal [], ''.onig_regexp_split(/,/)
  if Regexp != OnigRegexp
    assert_equal ['JP', 'US', ' UK'], 'JP,US, UK'.onig_regexp_split(Regexp.new(','))
  end
end

assert('String#onig_regexp_match') do
  reg = OnigRegexp.new('d(e)f')
  assert_equal ['def', 'e'], 'abcdef'.match(reg).to_a
  assert_nil 'abcdef'.match(reg, 4)
  match_data = nil
  'abcdef'.match(reg) do |m|
    match_data = m
  end
  assert_equal ['def', 'e'], match_data.to_a
end

assert('String#index') do
  assert_equal 0, 'abc'.index('a')
  assert_nil 'abc'.index('d')
  assert_equal 3, 'abcabc'.index('a', 1)
  assert_equal 1, "hello".index(?e)

  assert_equal 0, 'abcabc'.index(/a/)
  assert_nil 'abc'.index(/d/)
  assert_equal 3, 'abcabc'.index(/a/, 1)
  assert_equal 4, "hello".index(/[aeiou]/, -3)
  assert_equal 3, "regexpindex".index(/e.*x/, 2)
end

prev_regexp = Regexp

Regexp = OnigRegexp

# global variables
assert('$~') do
  m = onig_match_data_example
  assert_equal m[0], $~[0]

  onig_mismatch_data_example
  assert_nil $~
end

assert('$&') do
  m = onig_match_data_example
  assert_equal m[0], $&

  onig_mismatch_data_example
  assert_nil $&
end

assert('$`') do
  m = onig_match_data_example
  assert_equal m.pre_match, $`

  onig_mismatch_data_example
  assert_nil $`
end

assert('$\'') do
  m = onig_match_data_example
  assert_equal m.post_match, $'

  onig_mismatch_data_example
  assert_nil $'
end

assert('$+') do
  m = onig_match_data_example
  assert_equal m[-1], $+

  onig_mismatch_data_example
  assert_nil $+
end

assert('$1 to $9') do
  onig_match_data_example
  assert_equal 'aaab', $1
  assert_equal 'b', $2
  assert_nil $3
  assert_nil $4
  assert_nil $5
  assert_nil $6
  assert_nil $7
  assert_nil $8
  assert_nil $9

  onig_mismatch_data_example
  assert_nil $1
  assert_nil $2
  assert_nil $3
  assert_nil $4
  assert_nil $5
  assert_nil $6
  assert_nil $7
  assert_nil $8
  assert_nil $9
end

# A split with no match leaves the global match data holding a region whose
# beg[0] and end[0] are ONIG_REGION_NOTPOS (-1). There is no text before or
# after a match that did not happen, so post_match and pre_match are nil.
assert('MatchData#post_match and #pre_match for a split that did not match') do
  assert_equal ['abc'], 'abc'.split(/z/)
  m = $~
  assert_true m != nil
  assert_nil m.post_match
  assert_nil m.pre_match

  long = 'a' * 64
  assert_equal [long], long.split(/z/)
  m = $~
  assert_nil m.post_match
  assert_nil m.pre_match
end

# sub and gsub bound a numbered (\1) and a named (\k<name>) backref in the
# replacement string to the subject. The replacement here is "<" + the group
# + ">", so the result is three bytes longer than the subject.
assert('OnigRegexp#sub and #gsub bound a backref to the subject') do
  s = 'a' * 60 + "\xF0"
  assert_equal s.bytesize + 3, s.sub(/(?=([^a]+))/, '<\1>').bytesize
  assert_equal s.bytesize + 3, s.sub(/(?=(?<g>[^a]+))/, '<\k<g>>').bytesize
  assert_equal s.bytesize + 3, s.gsub(/(?=([^a]+))/, '<\1>').bytesize
end

assert('default OnigRegexp.set_global_variables?') do
  assert_true OnigRegexp.set_global_variables?
end

assert('change set_global_variables') do
  m = onig_match_data_example
  assert_equal m[0], $~[0]

  OnigRegexp.set_global_variables = false
  assert_false OnigRegexp.set_global_variables?

  # global variables must be cleared when OnigRegexp.set_global_variables gets change
  assert_nil $~

  onig_match_data_example
  assert_nil $~

  OnigRegexp.set_global_variables = true
end

assert('OnigRegexp#match?') do
  assert_false OnigRegexp.new('^[123]+$').match?('abc')
  assert_false OnigRegexp.new('^[123]+$').match?(:abc)
  assert_true OnigRegexp.new('^[123]+$').match?('321')
  assert_true OnigRegexp.new('webp').match?('text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8')
  assert_true(/webp/.match?('text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8'))

  reg = OnigRegexp.new('def')
  assert_true reg.match?('abcdef', 3)
  assert_false reg.match?('abcdef', -1)
  assert_false reg.match?('abcdef', 4)
  assert_false reg.match?(nil, 3)
end

assert('String#match?') do
  assert_equal false, 'abc'.onig_regexp_match?(OnigRegexp.new('^[123]+$'))
  assert_equal true, '321'.onig_regexp_match?(OnigRegexp.new('^[123]+$'))
  assert_true 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8'.onig_regexp_match?(OnigRegexp.new('webp'))
end

assert('String#match and String#match? with a String') do
  assert_equal ['b1', '1'], 'ab1'.match('b(\d)').to_a
  assert_equal '2', '1-2'.match('\d', 1)[0]
  assert_equal 2, 'ab1'.match('\d') { |m| m.begin(0) }
  assert_nil 'ab1'.match('c')
  assert_true 'ab1'.match?('b\d')
  assert_false 'ab1'.match?('a', 1)
  assert_raise(RegexpError) { 'ab1'.match('(') }
  assert_raise(RegexpError) { 'ab1'.match?('(') }
  assert_raise(TypeError) { 'ab1'.match?(1) }
end

assert('String#[]=') do
  string = 'abc'
  string[OnigRegexp.new('.')] = 'A'
  assert_equal 'Abc', string
  string[OnigRegexp.new('.(.)'), 1] = 'B'
  assert_equal 'ABc', string
  string[OnigRegexp.new('(?<a>.)(?<b>.)(?<c>.)'), 'c'] = 'C'
  assert_equal 'ABC', string

  assert_raise(ArgumentError) do
    string[OnigRegexp.new('.'), 0, :extra] = 'x'
  end
end

assert('String#slice!') do
  string = 'abc'
  assert_equal 'a', string.slice!(OnigRegexp.new('.'))
  assert_equal 'bc', string
end

assert 'raises RegexpError' do
  assert_raise(RegexpError) { OnigRegexp.new('*') }
end

Regexp = Object

assert('OnigRegexp not default') do
  $~ = nil
  onig_match_data_example
  assert_nil $~
end

Regexp = prev_regexp

# When another implementation owns the Regexp constant (e.g. mruby core
# mruby-regexp), an OnigRegexp argument must still be accepted by these
# methods instead of falling through to the non-regexp code path. Use a
# distinct narrow class to stand in for the foreign Regexp.
foreign_regexp = Class.new
prev_regexp = Regexp
Regexp = foreign_regexp

assert('String regexp methods accept OnigRegexp when Regexp is foreign') do
  assert_not_equal OnigRegexp, Regexp

  assert_equal 'o ', 'hello world'[OnigRegexp.new('o.')]
  assert_equal 6, 'hello world'.index(OnigRegexp.new('world'))

  string = 'abc'
  string[OnigRegexp.new('.')] = 'A'
  assert_equal 'Abc', string

  string = 'hello'
  assert_equal 'el', string.slice!(OnigRegexp.new('el'))
  assert_equal 'hlo', string
end

Regexp = prev_regexp
