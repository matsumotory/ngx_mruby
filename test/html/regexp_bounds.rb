# Hook script of test/conf/conf.d/141-regexp-bounds.conf (port 18393), for
# test/t/cases/regexp_bounds.rb. The query names one check, whose value the
# response has.

# The test build of mruby runs the GC for each object that it makes, which
# would take most of the time of the checks that make many.
def regexp_without_gc
  GC.disable
  yield
ensure
  GC.enable
end

def regexp_raised
  yield.inspect
rescue => e
  e.class.to_s
end

# Runs the block with another limit of the steps of a search
def regexp_limited(limit)
  before = Regexp.step_limit
  Regexp.step_limit = limit
  yield
ensure
  Regexp.step_limit = before
end

value =
  case Nginx::Request.new.args
  when 'split-raises'
    # an Array has at most 131072 elements
    regexp_without_gc { regexp_raised { ('a,' * 131_073).split(/,/) } }
  when 'match'
    'user/alice' =~ %r{\Auser/(\w+)\z}
    [$1, $~ && $~[1], Regexp.last_match && Regexp.last_match[1], Regexp.set_global_variables?].inspect
  when 'no-match'
    [$~, $1, Regexp.last_match].inspect
  when 'split'
    parts = 'a1b2c'.split(/(\d)/)
    [parts, $~.class, Regexp.last_match].inspect
  when 'compiled'
    # an expression with a value of the request in it, as /\A#{value}\z/
    found = regexp_without_gc { (1..6000).count { |n| "v#{n}" =~ /\A#{"v#{n}"}\z/ } }
    kept = Regexp.instance_variable_get(:@memo)
    [found, kept.size <= 4096, kept.size > 1000, 'v6000' =~ /\A#{'v6000'}\z/, Regexp.compile('same').equal?(Regexp.compile('same'))].inspect
  when 'compiled-long'
    regexp_without_gc { 200.times { |n| /\A#{'x' * 20_000}#{n}\z/ =~ 'x' } }
    kept = Regexp.instance_variable_get(:@memo)
    (kept.keys.map(&:bytesize).reduce(0, :+) <= 1_048_576).inspect
  when 'truncated-character'
    # a character of 4 bytes whose last 3 are not in the String
    [regexp_raised { "aaa\xF0".sub(/[^a]+/, 'x') },
     regexp_raised { "aaa\xF0".sub(/[^a]+/) { |m| "<#{m.bytesize}>" } },
     regexp_raised { "aaa\xF0".gsub(/[^a]+/, 'x') },
     regexp_raised { "aaa\xF0"[/[^a]+/].bytesize },
     regexp_raised { "aaa\xF0" =~ /[^a]+/ && [$~.end(0), $~.post_match] },
     regexp_raised { "ab\xF0".split(/[^a-b]+/, 2) },
     regexp_raised { "ab\xF0".scan(/[^a-b]+/).map(&:bytesize) }].join(' ')
  when 'last-character'
    # A class, and an anchor after it, at the end of the same String
    text = 'a' * 40 + "\xF0"
    [/[^a]\z/, /[^a]$/, /[^a]\Z/, /(?:[^a]|b)+\z/, /[^a](?<=[^a])\z/].map do |regexp|
      regexp_raised { text =~ regexp }
    end.join(' ')
  when 'string-pattern'
    # String#match and #match? take a String as the source of an expression
    text = 'order-42'
    [regexp_raised { text.match('(\w+)-(\d+)').to_a },
     regexp_raised { text.match('\d', 7)[0] },
     regexp_raised { text.match('(\d+)') { |m| [m.begin(0), m[1]] } },
     regexp_raised { text.match('\d+') && [$~[0], $~.pre_match] },
     regexp_raised { text.match('\d\s') },
     regexp_raised { text.match('(') },
     regexp_raised { text.match?('-\d+\z') },
     regexp_raised { text.match?('r', 5) },
     regexp_raised { text.match?('.42') },
     regexp_raised { text.match?('(') },
     regexp_raised { text.match?(42) }].join("\n")
  when 'hash-replacement'
    # Each key is the text of the match. The Strings of a build with
    # MRB_UTF8_STRING count characters, and the positions of a match are bytes.
    table = Hash.new { |_, key| "<#{key.bytesize}>" }
    table['a'] = '1'
    table['b'] = '2'
    [regexp_raised { "a\u3042b\u3044a".gsub(/./, table) }, regexp_raised { "\u3042\u3044b".sub(/b/, table)[-1] },
     regexp_raised { "\u3042b".gsub(/z*/, table).delete("\u3042b") }].join(' ')
  when 'nul'
    [regexp_raised { "a\0b,c\0".split(/,/).map(&:bytes) }, regexp_raised { "a\0b".split('').size }].join(' ')
  when 'truncated-pattern'
    # The bytes after the end of a part of a String are not a part of the
    # expression.
    whole = 'a' * 40 + "\xF0\x90\x8D\x88" + 'b' * 40
    part = whole.byteslice(0, 41)
    [part, Regexp.escape(part)].map do |source|
      regexp_raised { Regexp.new(source) =~ whole }
    end.join(' ')
  when 'group-name'
    # The name of a group, which is a part of a longer String, and names that
    # are longer than the one of the group
    name = 'n' * 40
    match = /a(?<#{name}>b)/.match('ab')
    part = "#{name}-x".split(/-/).first
    [regexp_raised { match[part] }, regexp_raised { match.begin(part) }, regexp_raised { match.offset(part) },
     regexp_raised { match[name + '-x'] }, regexp_raised { match[name + "\0"] }].join(' ')
  when 'options'
    # The options of an expression as a String, which is a part of a longer one:
    # "n" is none, and "ixm" is after its end
    options = "#{'n' * 40}-ixm".split(/-/).first
    [Regexp.new('b', options), Regexp.new('b', options + 'i')].map { |regexp| regexp.options & 7 }.join(' ')
  when 'source'
    # Expressions whose source is a part of a longer String, also one with a
    # NUL in it: the text of each, and another expression with it inside
    name = 'a' * 40
    ["(?i:#{name})", "(?i)#{name}", "(?i:#{name}\0b)"].map do |source|
      [')', ':', '-i)'].map do |after|
        regexp = Regexp.new("#{source}#{after}"[0, source.size])
        text = source.sub(/\A\(\?i[:)]/, '').delete(')').upcase
        [regexp.to_s, regexp.inspect, regexp == Regexp.new(source), "x#{text}" =~ /\Ax#{regexp}\z/, 'xzz' =~ /x#{regexp}/,
         'xzz' =~ Regexp.new("y|#{[regexp, /b/].map(&:to_s).join('|')}")].inspect.gsub(name, 'A')
      end.uniq.join("\n")
    end.join("\n")
  when 'inside'
    # Expressions with an escaped slash, with white space that the option x
    # leaves out, and with an escaped character that is no letter: where each
    # matches its text, also inside another expression, and its own text
    extended = Regexp::EXTENDED
    [["\\Aa\\/b\\z", 0, 'a/b'], ['[\\/]a/', 0, '/a/'], ["a\tb\r\n c", extended, 'abc'], ["a # /\n b", extended, 'ab'],
     ["(?x: a\n b)", 0, 'ab'], ["a\\\nb\\ c", extended, "a\nb c"], ["a\n\tb", 0, "a\n\tb"], ["\\\u3042\\\\", 0, "\u3042\\"]].map do |source, options, text|
      regexp = Regexp.new(source, options)
      texts = [regexp.to_s, regexp.inspect].map { |string| string.gsub("\u3042", 'U') }
      [regexp =~ text, /#{regexp}/ =~ text, "-#{text}" =~ /-(?:zz|#{regexp})/, *texts].inspect
    end.join("\n")
  when 'incomplete-character'
    # Texts with the first bytes of a character of 3 bytes, without the others,
    # and expressions with that character that do not look at the case
    texts = ["\xE3a", "x\xE3", "x\xE3\x81", "\xE3\x81b", "\xE3\x81\x82", "\xE3\xE3\x81\x82"]
    ["\u3042|b", "(\u3042*?.)\\1|\u3042", "(?:\u3042|x)\\z"].map do |source|
      regexp = Regexp.new(source, Regexp::IGNORECASE)
      texts.map { |text| regexp_raised { regexp =~ text } }.join(' ')
    end.join("\n")
  when 'over-the-limit'
    # Each start of the search goes through the rest of the spaces and back, 4
    # million steps for the whole search.
    spaces = ' ' * 2000 + 'x'
    checks = {
      'Regexp#match' => -> { /\s+$/.match(spaces) },
      'Regexp#match?' => -> { /\s+$/.match?(spaces) },
      'Regexp#=~' => -> { /\s+$/ =~ spaces },
      'Regexp#===' => -> { /\s+$/ === spaces },
      'String#match' => -> { spaces.match(/\s+$/) },
      'String#match?' => -> { spaces.match?(/\s+$/) },
      'String#=~' => -> { spaces =~ /\s+$/ },
      'String#=~ with a String' => -> { spaces =~ '\s+$' },
      'String#[]' => -> { spaces[/\s+$/] },
      'String#index' => -> { spaces.index(/\s+$/) },
      'String#sub' => -> { spaces.sub(/\s+$/, '') },
      'String#gsub' => -> { spaces.gsub(/\s+$/, '') },
      'String#scan' => -> { spaces.scan(/\s+$/) },
      'String#split' => -> { spaces.split(/\s+$/) }
    }
    regexp_limited(1000) { checks.map { |name, check| "#{name}: #{regexp_raised(&check)}" }.join("\n") }
  when 'one-limit-for-a-call'
    # Each match goes through 400 spaces with 160000 steps, and the call has 40
    # of them.
    text = (' ' * 400 + "x \n") * 40
    regexp_limited(1000) do
      ["gsub: #{regexp_raised { text.gsub(/\s+$/, '') }}", "scan: #{regexp_raised { text.scan(/\s+$/) }}",
       "split: #{regexp_raised { text.split(/\s+$/) }}", "sub: #{regexp_raised { text.sub(/\s+$/, '').size }}"].join("\n")
    end
  when 'other-loops'
    # Searches that go back a few times only: ".*" up to the end of the line, a
    # group that takes all of a run, a comparison with a group, and bytes that
    # are no characters.
    searches = { 'any' => [/x.*y/, "y\n" + 'x' * 4000],
                 'atomic' => [/(?>\s+)y/, ' ' * 4000 + 'x'],
                 'group' => [/(a+)\1b/, 'a' * 4000],
                 'behind' => [/(?<=a..)\w/, "\x80" * 8000],
                 'nested' => [/\A(a+)+\z/, 'a' * 40 + 'b'] }
    regexp_limited(1000) { searches.map { |name, (re, text)| "#{name}: #{regexp_raised { re =~ text }}" }.join("\n") }
  when 'ways-down-the-stack'
    # Searches with few alternatives, which look for the beginning of a group,
    # of a call or of a round of a loop on the stack of the matcher, and
    # comparisons of all the bytes of a group.
    searches = { 'call' => [/(?<p>\((?:[^()]|\g<p>)*\))/, '(' * 2000 + ')' * 2000],
                 'look-ahead in a call' => [/\A(?=(?<p>(?=a)a\g<p>|b))[xz]/, 'a' * 3000 + 'b!z'],
                 'atomic group in a call' => [/\A(?<p>(?>a\g<p>|b))z/, 'a' * 3000 + 'b!z'],
                 'loop with an empty round' => [/(?:(?<!a)a*b?)*[cx]/, 'a' * 4000 + '!x'],
                 'group' => [/\A(a*)\1[cd]/, 'a' * 4000 + '!cd'],
                 'group without case' => [/\A(a*)\1[cd]/i, 'a' * 4000 + '!cd'] }
    regexp_limited(1000) { searches.map { |name, (re, text)| "#{name}: #{regexp_raised { re =~ text }}" }.join("\n") }
  when 'calls-and-groups-within-the-limit'
    # Parentheses in 50 levels, and groups that differ at their first byte
    nested = ('(' * 50 + 'a' + ')' * 50) * 40
    regexp_limited(1000) do
      [regexp_raised { nested.scan(/(?<p>\((?:[^()]|\g<p>)*\))/).size },
       regexp_raised { 'abcdefghij' + 'x' * 2000 =~ /(.+)\1/ }].join(' ')
    end
  when 'within-the-limit'
    # a long String that takes a few steps for each character
    text = 'name = value; ' * 20_000
    regexp_without_gc do
      [text.scan(/(\w+)\s*=\s*(\w+)/).size, text.gsub(/\s+/, '').size, text =~ /=\s*(nothing|none)/, text.split(/;\s*/).size].inspect
    end
  when 'step-limit'
    spaces = ' ' * 300 + 'x'
    values = [regexp_limited(1000) { regexp_raised { spaces =~ /\s+$/ } },
              regexp_limited(0) { regexp_raised { spaces =~ /\s+$/ } },
              regexp_raised { Regexp.step_limit = -1 },
              regexp_raised { Regexp.step_limit = 'x' },
              Regexp.step_limit]
    Regexp.step_limit = 5
    values << Regexp.step_limit
    Regexp.step_limit = nil
    (values << Regexp.step_limit).inspect
  end
Nginx.rputs value
