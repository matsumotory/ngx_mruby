# The bundled mruby in a build that does not name mrbgems/mruby3-compat, whose
# scripts get the behavior of mruby itself (mrbgems/mruby3-compat/README.md).
# The two builds of build_config.rb have that gem, so this case builds an mruby
# of its own (test/mruby_without_compat.rb) beside the test nginx, and runs it.

t = SimpleTest.new 'ngx_mruby test: mruby without mruby3-compat'

mruby_dir = "#{ENV['NGINX_INSTALL_DIR']}/mruby_without_compat"
mruby = "#{mruby_dir}/without_compat/bin/mruby"

# When the build fails, the case fails too, and does not run the mruby of an
# earlier run.
File.delete(mruby) if File.exist?(mruby)

# mrbc of a build with AddressSanitizer ends without freeing everything.
build_log = `cd mruby && ASAN_OPTIONS=detect_leaks=0 MRUBY_BUILD_DIR=#{mruby_dir} MRUBY_CONFIG=../test/mruby_without_compat.rb rake 2>&1`

# An exception goes through a `begin` whose `ensure` has no statement, and the
# code after it does not run. The core of mruby alone has p and no puts.
script = <<'RUBY'
def in_method
  raise 'method'
ensure
end

def in_begin
  begin
    raise 'begin'
  ensure
    # only a comment
  end
  'went on'
end

def in_value
  x = (begin; raise 'value'; ensure; end)
  "went on with #{x.inspect}"
end

def in_block
  [1].each { begin; raise 'block'; ensure; end }
  'went on'
end

def no_exception
  [1, (begin; 2; ensure; end), 3].inspect
end

[:in_method, :in_begin, :in_value, :in_block, :no_exception].each do |name|
  result = begin
    __send__(name)
  rescue => e
    "raised #{e.message}"
  end
  p "#{name}: #{result}"
end
RUBY

t.assert('mruby without mruby3-compat', 'an exception in a begin with an empty ensure') do
  path = "#{mruby_dir}/ensure.rb"
  File.open(path, 'w') { |f| f.write script }
  out = `#{mruby} #{path} 2>&1`
  puts build_log unless File.exist?(mruby)
  t.assert_equal [
    'in_method: raised method',
    'in_begin: raised begin',
    'in_value: raised value',
    'in_block: raised block',
    'no_exception: [1, 2, 3]'
  ].map { |line| line.inspect }, out.split("\n")
end

t.report
