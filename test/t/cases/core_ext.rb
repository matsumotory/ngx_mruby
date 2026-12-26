t = SimpleTest.new "ngx_mruby test: core methods that give what Ruby gives (test/conf/conf.d/105-core-ext.conf)"

CORE_EXT_PORT = 18237

# The lines of test/html/core_ext.rb, with the values that CRuby gives for the
# same code.
CORE_EXT_LINES = [
  'fill, a Range past the end of []: [0, 0, 0, 0, 0]',
  'fill, a Range behind the end: [1, nil, 0, 0]',
  'fill, a Range with a block: [1, 10, 20, 30]',
  'empty ensure, in a method: RuntimeError: boom',
  'empty ensure, in a block: "inner"',
  'message of a class with to_s: "from to_s"',
  'message of a raised exception: ["from to_s", "from to_s"]',
  'message without to_s: ["given", "StandardError"]',
  'Array.new with a block: [0, 2, 4]',
  'Array.new, a negative size: ArgumentError: negative array size',
  'Array.new, a negative size and a block: ArgumentError: negative array size',
  'index with a block: 1',
  'index with an argument: 0',
  'delete with a block, found: 5',
  'delete with a block, not found: [:none, 5]',
  'Array.new, a Float size and a block: [0, 1]',
  'Array.new, a Float size above -1 and a block: []',
  'Array.new, an error of the size, the same with a block: [true, true, true, true, true]',
  'Array.new, a size too large: the block does not run: [ArgumentError, "array size too big", 0]',
  'index with a block, a subclass: 2',
  'Array.new with a block, a subclass: [0, 1]',
  'delete with a block, a subclass: [5, [1]]',
  'helpers are not public: [:no_method, :no_method, :no_method]',
  '5000 symbols kept: 5000',
].freeze

t.assert('core methods', 'each check, with the values of CRuby') do
  res = HttpRequest.new.get base(CORE_EXT_PORT) + '/core'
  t.assert_equal 200, res.code
  t.assert_equal CORE_EXT_LINES, res['body'].split("\n")
end

t.assert('core methods', 'the blocks of Array.new, index and delete wait for a timer') do
  res = HttpRequest.new.get base(CORE_EXT_PORT) + '/async'
  t.assert_equal [200, '[[0, 1], 1, :none]'], [res.code, res['body']]
end

t.assert('core methods', 'the blocks of Array.new, index and delete wait for a subrequest') do
  { 'new' => '["part 1"]', 'index' => '0', 'delete' => '"part 1"' }.each do |part, body|
    res = HttpRequest.new.get base(CORE_EXT_PORT) + "/async?part=#{part}"
    t.assert_equal [200, body], [res.code, res['body']]
  end
end

# The fifth value is false when the name of an instance variable of the C code
# was freed. The last value is false when the symbols were not freed: the mruby build has
# a higher limit than test.sh sets (remove mruby/build and build again).
t.assert('core methods', 'the names of the C code stay after the symbols that nothing keeps are freed') do
  2.times do |i|
    res = HttpRequest.new.get base(CORE_EXT_PORT) + "/symbols?q=#{i}", nil, { 'X-Check' => "c#{i}" }
    t.assert_equal [200, "[\"c#{i}\", \"#{i}\", 200, \"part 2\", true, true]"], [res.code, res['body']]
    t.assert_equal '127.0.0.1', res['x-host']
  end
end

# test.sh sets the limit of the build that it tests, so the default of
# build_config.rb is read from the file (test/t/cases/_build_defines.rb).
t.assert('core methods', 'the limit of symbols of build_config.rb: 65536 unless NGX_MRUBY_SYMBOL_MAX gives another one') do
  defines = lambda { |env| `#{env} ruby #{suite_path('test/t/cases/_build_defines.rb')} build_config.rb`.split("\n") }
  t.assert_equal ['MRB_SYMBOL_MAX=65536'], defines.call('env -u NGX_MRUBY_SYMBOL_MAX')
  t.assert_equal ['MRB_SYMBOL_MAX=65536'], defines.call('NGX_MRUBY_SYMBOL_MAX=')
  t.assert_equal ['MRB_SYMBOL_MAX=8192'], defines.call('NGX_MRUBY_SYMBOL_MAX=8192')
  t.assert_equal ['ArgumentError'], defines.call('NGX_MRUBY_SYMBOL_MAX=many')
end

t.report
