# The bundled mruby in a build whose build_config.rb defines MRB_UTF8_STRING:
# String#size, #[] and #index count characters. The two builds of
# build_config.rb do not define it, so this case builds an mruby of its own
# (test/mruby_utf8_string.rb) beside the test nginx, and runs it.

t = SimpleTest.new 'ngx_mruby test: mruby with MRB_UTF8_STRING'

mruby_dir = "#{ENV['NGINX_INSTALL_DIR']}/mruby_utf8_string"
mruby = "#{mruby_dir}/utf8_string/bin/mruby"

# When the build fails, the case fails too, and does not run the mruby of an
# earlier run.
File.delete(mruby) if File.exist?(mruby)

# mrbc of a build with AddressSanitizer ends without freeing everything. The
# links that rake makes to the commands of a build stay out of mruby/bin.
build_env = "ASAN_OPTIONS=detect_leaks=0 INSTALL_DIR=#{mruby_dir}/bin MRUBY_BUILD_DIR=#{mruby_dir}"
build_log = `cd mruby && #{build_env} MRUBY_CONFIG=../test/mruby_utf8_string.rb rake -r ../mrbgems/v2-build.rb 2>&1`
puts build_log unless File.exist?(mruby)

mruby_with_utf8 = lambda do |script|
  path = "#{mruby_dir}/utf8_string.rb"
  File.open(path, 'w') { |f| f.write script }
  out = `#{mruby} #{path} 2>&1`
  out.split("\n")
end

# U+3042, U+3044, U+3046 and U+3048 have three bytes each.
letters = <<'RUBY'
a = "\xe3\x81\x82"
i = "\xe3\x81\x84"
u = "\xe3\x81\x86"
e = "\xe3\x81\x88"
RUBY

# What the mruby of 2.7.22 prints in such a build
t.assert('mruby with MRB_UTF8_STRING', 'the characters of a String') do
  out = mruby_with_utf8.call(letters + <<'RUBY')
s = "x#{a}#{i}"
p [s.size, s.bytesize, s[1] == a, s.index(i), s.chars.size, s.reverse[2]]
# a whole character, and bytes that are none: 0xff, a character without its
# last byte, and a byte of a character alone
p ['', 'x', a, "\xff", "x\xe3\x81", "\x81"].map { |v| v.valid_encoding? }
p ["\0#{a} ".strip.size, format('%s%', a).size, a.inspect == "\"#{a}\""]
RUBY
  t.assert_equal [
    '[3, 7, true, 2, 3, "x"]',
    '[true, true, true, false, false, false]',
    '[2, 2, true]'
  ], out
end

# As the mruby of 2.7.22 in such a build. The other methods that remove white
# space stand beside #strip and #rstrip.
t.assert('mruby with MRB_UTF8_STRING', 'white space around multibyte characters') do
  out = mruby_with_utf8.call(letters + <<'RUBY')
p ["#{a} ".strip == a, " \t#{a}#{i}\r\n".strip == a + i, "\0#{a} \0".strip == "\0" + a, a.strip == a]
p ["#{a} ".rstrip == a, " #{a}#{i}\0 \n".rstrip == " #{a}#{i}", "\0#{a} ".rstrip == "\0" + a, a.rstrip == a]
p [" #{a} ".lstrip == a + ' ', "#{a} ".strip! == a, "#{a} ".rstrip! == a, " #{a}".lstrip! == a]
# more bytes than a String holds in itself, and nothing but white space
p ["#{a * 100}#{' ' * 100}".strip == a * 100, "#{a * 100}#{' ' * 100}".rstrip == a * 100]
p [" \t\n".strip, " \0".rstrip, ''.strip, ''.rstrip, ' x '.strip, ' x '.rstrip]
s = " #{a} "
p [s.strip.size, s.rstrip.size, s == " #{a} "]
RUBY
  t.assert_equal [
    '[true, true, true, true]',
    '[true, true, true, true]',
    '[true, true, true, true]',
    '[true, true]',
    '["", "", "", "", "x", " x"]',
    '[1, 2, true]'
  ], out
end

# As the mruby of 2.7.22 in such a build
t.assert('mruby with MRB_UTF8_STRING', 'String#insert at the index of a character') do
  out = mruby_with_utf8.call(letters + <<'RUBY')
s = a + i + u
p [s.dup.insert(0, e) == e + a + i + u, s.dup.insert(1, e) == a + e + i + u, s.dup.insert(3, e) == a + i + u + e]
p [s.dup.insert(-1, e) == a + i + u + e, s.dup.insert(-2, e) == a + i + e + u, s.dup.insert(-4, e) == e + a + i + u]
p [s.insert(1, 'x').equal?(s), s == a + 'x' + i + u, s.size]
t = a * 100
t.insert(50, t)
p [t == a * 200, 'abcd'.insert(3, 'X'), 'abcd'.insert(-3, 'X'), ''.insert(0, 'X')]
[4, -5].each do |n|
  begin
    p((a + i + u).insert(n, 'x'))
  rescue IndexError => error
    puts error.message
  end
end
begin
  a.freeze.insert(1, 'x')
rescue FrozenError
  p a.size
end
RUBY
  t.assert_equal [
    '[true, true, true]',
    '[true, true, true]',
    '[true, true, 4]',
    '[true, "abcXd", "abXcd", "X"]',
    'index 4 out of string',
    'index -4 out of string',
    '1'
  ], out
end

# As in Ruby. The mruby of 2.7.22 took the length of the pattern in characters
# for bytes in such a build, and lost a part of the String.
t.assert('mruby with MRB_UTF8_STRING', 'String#gsub with a String as the pattern') do
  out = mruby_with_utf8.call(letters + <<'RUBY')
s = a + i + u + i
p [s.gsub(i, 'x') == "#{a}x#{u}x", s.gsub(i, e) == a + e + u + e, s.gsub(e, 'x') == s, s.gsub(i + u, '') == a + i]
p [s.gsub(i) { |m| "<#{m}>" } == "#{a}<#{i}>#{u}<#{i}>", s.gsub(u, '[\\`|\\&|\\\']') == "#{a}#{i}[#{a}#{i}|#{u}|#{i}]#{i}"]
p [s.gsub('', '-') == "-#{a}-#{i}-#{u}-#{i}-", s.gsub('') { '-' } == "-#{a}-#{i}-#{u}-#{i}-", ''.gsub('', '-')]
# a pattern of one byte before many characters
p ["a#{s}".gsub('a', 'b') == "b#{s}", "#{s}a#{s}".gsub('a', '') == s + s]
p ['a-b-c'.gsub('-', '_'), 'abc'.gsub('', '-'), 'aaa'.gsub('aa', 'b'), 'abc'.gsub('b') { |m| m.upcase }]
b = s.dup
p [b.gsub!(i, 'x').equal?(b), b == "#{a}x#{u}x", b.gsub!(i, 'x')]
p [s.gsub(i).to_a == [i, i], s.gsub(i, 'x') { 'y' } == "#{a}x#{u}x"]
[[], ['a', 'b', 'c']].each do |args|
  begin
    s.gsub(*args)
  rescue ArgumentError => error
    puts error.class
  end
end
# bytes that are no character
p ["\xff#{a}\xe3".gsub(a, 'x') == "\xffx\xe3", "\xff#{a}".gsub('', '-') == "-\xff-#{a}-"]
RUBY
  t.assert_equal [
    '[true, true, true, true]',
    '[true, true]',
    '[true, true, "-"]',
    '[true, true]',
    '["a_b_c", "-a-b-c-", "ba", "aBc"]',
    '[true, true, nil]',
    '[true, true]',
    'ArgumentError',
    'ArgumentError',
    '[true, true]'
  ], out
end

# As in Ruby. The mruby of 2.7.22 took the position of the match and the length
# of the pattern in characters for bytes in such a build, and split characters.
t.assert('mruby with MRB_UTF8_STRING', 'String#sub with a String as the pattern') do
  out = mruby_with_utf8.call(letters + <<'RUBY')
s = a + i + u + i
p [s.sub(i, 'x') == "#{a}x#{u}#{i}", s.sub(a, e) == e + i + u + i, s.sub(e, 'x') == s, s.sub(i + u + i, '') == a]
p [s.sub(i) { |m| "<#{m}>" } == "#{a}<#{i}>#{u}#{i}", s.sub(u, '[\\`|\\&|\\\']') == "#{a}#{i}[#{a}#{i}|#{u}|#{i}]#{i}"]
p [s.sub('', '-') == "-#{s}", s.sub('') { '-' } == "-#{s}", ''.sub('', '-'), s.sub(i, 'x') { 'y' } == "#{a}x#{u}#{i}"]
# a pattern of one byte before, between and behind multibyte characters
p ["a#{s}".sub('a', 'b') == "b#{s}", "#{s}a#{s}".sub('a', '') == s + s, "#{s}a".sub('a', 'b') == "#{s}b"]
p ['a-b-c'.sub('-', '_'), 'abc'.sub('c', ''), 'abc'.sub('b') { |m| m.upcase }, 'abc'.sub('b') { 1 }]
b = s.dup
p [b.sub!(i, 'x').equal?(b), b == "#{a}x#{u}#{i}", b.sub!(i) { 'y' } == "#{a}x#{u}y", b.sub!(i, 'x')]
# without a match, the result is another String
p [s.sub(e, 'x').equal?(s), s == a + i + u + i]
[[], ['a', 'b', 'c']].each do |args|
  begin
    s.sub(*args)
  rescue ArgumentError => error
    puts error.class
  end
end
# bytes that are no character
p ["\xff#{a}\xe3".sub(a, 'x') == "\xffx\xe3"]
RUBY
  t.assert_equal [
    '[true, true, true, true]',
    '[true, true]',
    '[true, true, "-", true]',
    '[true, true, true]',
    '["a_b-c", "ab", "aBc", "a1c"]',
    '[true, true, true, nil]',
    '[false, true]',
    'ArgumentError',
    'ArgumentError',
    '[true]'
  ], out
end

# What the String methods with a regular expression give, and how their time
# and memory grow with the length of the text (test/t/cases/_regexp_utf8.rb)
regexp_out = `#{mruby} test/t/cases/_regexp_utf8.rb 2>&1`.split("\n")

t.assert('mruby with MRB_UTF8_STRING', 'the parts of a String around a match') do
  t.assert_equal [
    '[true, true, 20, 20, "-"]',
    '[true, true, 1, 1, "-"]',
    '[true, true, 0, 0, "-"]',
    '[20, 20, 1]',
    '[20, 20, 1]',
    'true'
  ], regexp_out[0, 6]
end

t.assert('mruby with MRB_UTF8_STRING', 'String#sub and #gsub with a Hash') do
  t.assert_equal '["a+a", true, "-a"]', regexp_out[6]
end

t.assert('mruby with MRB_UTF8_STRING', 'a String and its parts change on their own') do
  t.assert_equal ['[true, true, true, false]', '[true, true]', '[20, 1]'], regexp_out[7, 3]
end

t.assert('mruby with MRB_UTF8_STRING', 'the name of a group from a part of a String') do
  t.assert_equal '["b", 1, 2, [1, 2]]', regexp_out[10]
end

t.assert('mruby with MRB_UTF8_STRING', 'the options of an expression from a part of a String') do
  t.assert_equal '[0, 1]', regexp_out[11]
end

t.assert('mruby with MRB_UTF8_STRING', 'an expression whose source is a part of a String') do
  t.assert_equal ['[true, true, true, 0, nil]'] * 2, regexp_out[12, 2]
end

t.assert('mruby with MRB_UTF8_STRING', 'the time and the memory of a method with many matches') do
  lines = regexp_out[14..-1] || []
  t.assert_equal 22, lines.size
  t.assert_equal([], lines.reject { |line| line.end_with?(': in proportion"') })
end

t.report
