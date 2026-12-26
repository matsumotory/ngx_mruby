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

t.report
