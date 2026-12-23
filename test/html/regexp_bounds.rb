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
  when 'nul'
    [regexp_raised { "a\0b,c\0".split(/,/).map(&:bytes) }, regexp_raised { "a\0b".split('').size }].join(' ')
  when 'truncated-pattern'
    # The bytes after the end of a part of a String are not a part of the
    # expression.
    whole = 'a' * 40 + "\xF0\x90\x8D\x88" + 'b' * 40
    [whole[0, 41], Regexp.escape(whole[0, 41])].map do |source|
      regexp_raised { Regexp.new(source) =~ whole }
    end.join(' ')
  end
Nginx.rputs value
