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

# U+3042 and U+3044 have three bytes each.
script = <<'RUBY'
a = "\xe3\x81\x82"
s = "x#{a}\xe3\x81\x84"
p [s.size, s.bytesize, s[1] == a, s.index("\xe3\x81\x84"), s.chars.size, s.reverse[2]]
# a whole character, and bytes that are none: 0xff, a character without its
# last byte, and a byte of a character alone
p ['', 'x', a, "\xff", "x\xe3\x81", "\x81"].map { |v| v.valid_encoding? }
p ["\0#{a} ".strip.size, format('%s%', a).size, a.inspect == "\"#{a}\""]
RUBY

# What the mruby of 2.7.22 prints in such a build
t.assert('mruby with MRB_UTF8_STRING', 'the characters of a String') do
  path = "#{mruby_dir}/utf8_string.rb"
  File.open(path, 'w') { |f| f.write script }
  out = `#{mruby} #{path} 2>&1`
  puts build_log unless File.exist?(mruby)
  t.assert_equal [
    '[3, 7, true, 2, 3, "x"]',
    '[true, true, true, false, false, false]',
    '[2, 2, true]'
  ], out.split("\n")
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
