# The bundled mruby in a build with MRB_UTF8_STRING, which a build that takes
# mruby-encoding has: String#size, #[] and #index count characters. The build of
# build_config.rb does not define it, so this case builds an mruby of its own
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
build_log = `cd mruby && #{build_env} MRUBY_CONFIG=../test/mruby_utf8_string.rb rake 2>&1`

# What the String methods with a regular expression give, and how their time
# and memory grow with the length of the text (test/t/cases/_regexp_utf8.rb)
regexp_out = `#{mruby} #{suite_path('test/t/cases/_regexp_utf8.rb')} 2>&1`.split("\n")
puts build_log unless File.exist?(mruby)

# The String methods of mruby itself count characters as Ruby does.
script = suite_path('test/t/cases/_string_utf8.rb')
t.assert('mruby with MRB_UTF8_STRING', 'the String methods that mruby has count characters') do
  want = `#{RbConfig.ruby} -Ku #{script} 2>&1`.split("\n")
  t.assert_equal 22, want.size
  t.assert_equal want, `#{mruby} #{script} 2>&1`.split("\n")
end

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

t.assert('mruby with MRB_UTF8_STRING', 'String#byteindex with a regular expression') do
  t.assert_equal '[4, 4, true, 4, nil, 4, nil, nil, IndexError]', regexp_out[14]
end

t.assert('mruby with MRB_UTF8_STRING', 'the time and the memory of a method with many matches') do
  lines = regexp_out[15..-1] || []
  t.assert_equal 22, lines.size
  t.assert_equal([], lines.reject { |line| line.end_with?(': in proportion"') })
end

t.report
