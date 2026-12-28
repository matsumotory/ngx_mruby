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
  'Array#concat: [[1, 2, 3, 4], [1], [1, 2]]',
  'Array#concat, an argument that is no Array: [1]',
  'Array#concat, 20 arguments: 21',
  'String#concat: ["abc", "a", "abc"]',
  'Hash#merge, #merge! and #update without an argument: [{"a" => 1}, false, true, true, {"a" => 1}, {"a" => 1}, {"a" => 1}]',
  'Hash#merge, keywords: [{a: 1, b: 2}, {a: 1, b: 2}, {a: 1}]',
  'Hash#merge, 20 arguments: 20',
  'Array#fill, a start behind the end: [[1, 2], [], [1, 2], [1, 2], [1, 2]]',
  'Array#fill, a start behind the end and a length: [[1, 2], [1, 2], [1, nil, nil], [1, nil, 0]]',
  'Array#fill, a start in the Array: [[1, 0, 0], [1, 2, 0], [1, 0, 3], [1, 2, 3], [1, 0, 0, 0]]',
  'Array#fill, a frozen Array: :frozen',
  'flatten(nil): [[1, 2, 3], [1, 2, 3], [1, 2, 3], [1, 2, [3]], [1, 2, 3], nil]',
  'flatten(nil) from super: [1, 2, 3]',
  'File.expand_path(path, nil): ["/b", "/a/c", true]',
  'File.expand_path(nil): :type_error',
  'Set#join(nil): ["12", "1-2", "12", ""]',
  'Proc#parameters: [[[:req, :a], [:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]], [[:key, :x], [:key, :y], [:key, :z]], [[:key, :a], [:block, :b]], [[:keyrest, :k], [:block, :b]], [[:block, :b]], [[:req, :a], [:req, :b]]]',
  'Method#parameters: [[[:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]], [[:req, :a], [:opt, :b], [:rest, :c], [:req, :d], [:key, :e]], [[:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]]]',
  'UnboundMethod#parameters: [[[:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]], [[:req, :a], [:opt, :b], [:rest, :c], [:req, :d], [:key, :e]], [[:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]]]',
  'a Hash whose [] calls fetch: [1, nil, 2, 2, {"a" => 1, "B" => 2}, {"a" => [1, 3], "B" => 2}, 2]',
  'a Hash with a [] as the argument: [{"Host" => ["c", "a"]}, true, true]',
  'an Array with a [] of its own: ["A", ["a", "b"], "b", "a", ["b", "a"], ["a", "b"], ["a1", "b1"]]',
  'a [] of a module and of an object: [[:aref, [1, 2]], [:aref, [3]], [:aref, [4]], [:aref, 1]]',
  'a [] from alias and define_method: [[:other, 1, [1]], [:defined, 1, [1]]]',
  'a [] of a class with a method_added of its own: [[:[]], :aref, [1]]',
  'a [] that is defined in Array again: [:aref, [4, 5], [1, 2], 5]',
  'the hooks of all classes and objects: [[["CoreExtHooked", :a], ["CoreExtHooked", :[]], ["Array", :c]], [1]]',
  'the Method of a []: [-2, [[:req, :key], [:opt, :other]], [5, 1], [[:req, :key], [:opt, :other]]]',
  'a [] called by its name: [1, 1, [1]]',
  'helpers are not public: [:no_method, :no_method, :no_method]',
  '5000 symbols kept: 5000',
].freeze

t.assert('core methods', 'each check, with the values of CRuby') do
  res = HttpRequest.new.get base(CORE_EXT_PORT) + '/core'
  t.assert_equal 200, res.code
  t.assert_equal CORE_EXT_LINES, res['body'].split("\n")
end

# test/html/core_ext_aref.rb writes a line for each method that differs, and
# then the number of the methods that it called.
t.assert('core methods', 'no method of Array, Hash and String calls the [] of a subclass') do
  res = HttpRequest.new.get base(CORE_EXT_PORT) + '/aref'
  lines = res['body'].split("\n")
  t.assert_equal 200, res.code
  t.assert_equal [], lines[0..-2]
  t.assert_true lines.last.to_i > 300
end

# A hook or a [] that a script gives its name with `alias`, with the values of
# CRuby. Each code runs in a process of its own, as it changes every class.
[
  ['method_added', <<-'RUBY', ['[["AliasA", :a], ["AliasA", :[]], ["AliasH", :b], ["AliasS", :c]]', '[1, 2]']],
    class Module; def log_name(n); $log << [to_s, n] if $log; end; alias method_added log_name; end
    $log = []
    class AliasA < Array; def a; end; def [](i); :x; end; end
    class AliasH < Hash; def b; end; end
    class AliasS < String; def c; end; end
    p $log, AliasA.new([1, 2]).map { |x| x }
  RUBY
  ['singleton_method_added', <<-'RUBY', ['[["AliasB", :e], ["Array", :b], ["Array", :[]], ["Hash", :c], ["String", :d]]', '[1]']],
    $log = []
    class Object; def log_name(n); $log << [is_a?(Module) ? to_s : self.class.to_s, n]; end; alias singleton_method_added log_name; end
    class AliasB < Array; def self.e; end; end
    a = [1]; def a.b; end; def a.[](i); :x; end
    h = {}; def h.c; end
    s = "x".dup; def s.d; end
    p $log, a.map { |x| x }
  RUBY
  ['method_added of a subclass', <<-'RUBY', ['[:a, :[]]', '[1]']],
    $log = []
    class AliasC < Array
      class << self; def log_name(n); $log << n; end; alias method_added log_name; end
      def a; end
      def [](i); :x; end
    end
    p $log, AliasC.new([1]).map { |x| x }
  RUBY
  ['[]', <<-'RUBY', ['"at2 0"', '"at2 5"', '[1, 2]']]
    class AliasD < Array; def at2(i = 0); "#{__method__} #{i}"; end; alias [] at2; alias to_s []; end
    d = AliasD.new([1, 2])
    p "#{d}", d[5], d.map { |x| x }
  RUBY
].each do |name, code, expected|
  t.assert('core methods', "an alias as #{name}") do
    t.assert_equal expected, `./mruby/build/test/bin/mruby -e '#{code}' 2>&1`.split("\n")
  end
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
