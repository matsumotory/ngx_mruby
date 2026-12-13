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
  'Array.new with an Array and a block: [1, 2]',
  'Array.new, a negative size: ArgumentError: negative array size',
  'Array.new, a negative size and a block: ArgumentError: negative array size',
  'index with a block: 1',
  'index with an argument: 0',
  'delete with a block, found: 5',
  'delete with a block, not found: [:none, 5]',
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

t.assert('core methods', 'the names of the C code stay after the symbols that nothing keeps are freed') do
  2.times do |i|
    res = HttpRequest.new.get base(CORE_EXT_PORT) + "/symbols?q=#{i}", nil, { 'X-Check' => "c#{i}" }
    t.assert_equal [200, "[\"c#{i}\", \"#{i}\", 200, \"part 2\"]"], [res.code, res['body']]
    t.assert_equal '127.0.0.1', res['x-host']
  end
end

t.report
