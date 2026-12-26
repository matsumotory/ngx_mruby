# The handler of /core (test/conf/conf.d/105-core-ext.conf). One line per
# check; test/t/cases/core_ext.rb has the expected lines, which are the values
# that CRuby gives for the same code.

lines = []
check = lambda do |name, &block|
  value = begin
    block.call.inspect
  rescue Exception => e
    "#{e.class}: #{e.message}"
  end
  lines << "#{name}: #{value}"
end

# Array#fill with a Range that reaches past the end (mruby/mruby d26567b5af,
# applied to mruby/).
check.call('fill, a Range past the end of []') { [].fill(0, 0..4) }
check.call('fill, a Range behind the end') { [1].fill(0, 2..3) }
check.call('fill, a Range with a block') { [1, 2].fill(1..3) { |i| i * 10 } }

# An exception raised in a begin with an empty ensure goes on (mruby/mruby
# 5935ee7950, applied to mruby/).
def core_ext_empty_ensure
  x = (begin; raise 'boom'; ensure; end)
  [:reached, x]
end
check.call('empty ensure, in a method') { core_ext_empty_ensure }
check.call('empty ensure, in a block') do
  begin
    begin; raise 'inner'; ensure; end
    :reached
  rescue => e
    e.message
  end
end

# Exception#message returns what to_s returns (mrbgems/core-ext).
class CoreExtToS < StandardError
  def to_s
    'from to_s'
  end
end
check.call('message of a class with to_s') { CoreExtToS.new('given').message }
check.call('message of a raised exception') do
  begin
    raise CoreExtToS
  rescue => e
    [e.message, e.to_s]
  end
end
check.call('message without to_s') { [RuntimeError.new('given').message, StandardError.new.message] }

# Array.new, index and delete (mrbgems/core-ext).
check.call('Array.new with a block') { Array.new(3) { |i| i * 2 } }
check.call('Array.new, a negative size') { Array.new(-1) }
check.call('Array.new, a negative size and a block') { Array.new(-1) { 0 } }
check.call('index with a block') { [3, 4].index { |x| x == 4 } }
check.call('index with an argument') { [3, 4].index(3) }
check.call('delete with a block, found') { [3, 5, 5].delete(5) { :none } }
check.call('delete with a block, not found') { [3].delete(5) { |x| [:none, x] } }

# The size of Array.new with a block is converted as without one: a Float is
# truncated, and a size that is NaN, Infinity or too large raises the same
# error, before the block runs.
check.call('Array.new, a Float size and a block') { Array.new(2.7) { |i| i } }
check.call('Array.new, a Float size above -1 and a block') { Array.new(-0.5) { 0 } }
check.call('Array.new, an error of the size, the same with a block') do
  [Float::NAN, Float::INFINITY, 1e30, 2**62, 'x'].map do |size|
    errors = [nil, nil]
    begin
      Array.new(size)
    rescue => e
      errors[0] = [e.class, e.message]
    end
    begin
      Array.new(size) { 0 }
    rescue => e
      errors[1] = [e.class, e.message]
    end
    !errors[0].nil? && errors[0] == errors[1]
  end
end
check.call('Array.new, a size too large: the block does not run') do
  calls = 0
  begin
    Array.new(2**62) { calls += 1 }
  rescue => e
    [e.class, e.message, calls]
  end
end

# A subclass of Array that overrides [], []=, size or include? does not
# change what Array.new, index and delete with a block return.
class CoreExtAref < Array
  def [](_i)
    :over
  end

  def size
    1
  end
end

class CoreExtAset < Array
  def []=(i, v)
    super(i, v.to_s)
  end
end

class CoreExtInclude < Array
  def include?(_x)
    false
  end
end
check.call('index with a block, a subclass') { CoreExtAref.new([5, 6, 7]).index { |x| x == 7 } }
check.call('Array.new with a block, a subclass') { CoreExtAset.new(2) { |i| i } }
check.call('delete with a block, a subclass') do
  a = CoreExtInclude.new([1, 5])
  [a.delete(5) { :none }, a]
end

# The numbers of arguments, and nil for an argument that is left out
# (mrbgems/core-ext/src/arguments.c).
check.call('Array#concat') { [[1].concat([2], [3, 4], []), [1].concat, [1].concat([2])] }
check.call('Array#concat, an argument that is no Array') do
  a = [1]
  begin
    a.concat([2], 3)
  rescue TypeError
    a
  end
end
check.call('Array#concat, 20 arguments') { [0].concat(*Array.new(20) { |i| [i] }).size }
check.call('String#concat') { ['a'.dup.concat('b', 'c'), 'a'.dup.concat, 'a'.dup.concat(98, 'c')] }
check.call('Hash#merge, #merge! and #update without an argument') do
  h = { 'a' => 1 }
  [h.merge, h.merge.equal?(h), h.merge!.equal?(h), h.update.equal?(h), h.merge(*[]), h.merge { 2 }, h.update { 2 }]
end
check.call('Hash#merge, keywords') { [{ :a => 1 }.merge(b: 2), { :a => 1 }.update(b: 2), { :a => 1 }.merge(**{})] }
check.call('Hash#merge, 20 arguments') { {}.merge(*Array.new(20) { |i| { i => i } }).size }
check.call('Array#fill, a start behind the end') do
  [[1, 2].fill(0, 5), [].fill(0, 1), [1, 2].fill(0, 5, nil), [1, 2].fill(0, 2), [1, 2].fill(5) { 0 }]
end
check.call('Array#fill, a start behind the end and a length') do
  [[1, 2].fill(0, 5, -1), [1, 2].fill(5, -1) { 0 }, [1].fill(0, 3, 0), [1].fill(0, 2, 1)]
end
check.call('Array#fill, a start in the Array') do
  [[1, 2, 3].fill(0, 1), [1, 2, 3].fill(0, -1), [1, 2, 3].fill(0, 1, 1), [1, 2, 3].fill(0, 1, -1), [1, 2].fill(0, 1, 3)]
end
check.call('Array#fill, a frozen Array') do
  begin
    [1].freeze.fill(0, 5)
  rescue FrozenError
    :frozen
  end
end
check.call('flatten(nil)') do
  a = [1, [2, [3]]]
  [a.flatten(nil), a.flatten(*[nil]), a.flatten, a.flatten(1), a.dup.flatten!(nil), [1].flatten!(nil)]
end
class CoreExtFlatten < Array
  def flatten(level = nil)
    super(level)
  end
end
check.call('flatten(nil) from super') { CoreExtFlatten.new([1, [2, [3]]]).flatten }
check.call('File.expand_path(path, nil)') do
  [File.expand_path('/a/../b', nil), File.expand_path('c', '/a'), File.expand_path('c', nil) == File.expand_path('c')]
end
check.call('File.expand_path(nil)') do
  begin
    File.expand_path(nil, nil)
  rescue TypeError
    :type_error
  end
end
check.call('Set#join(nil)') { [Set.new([1, 2]).join(nil), Set.new([1, 2]).join('-'), Set.new([1, 2]).join, Set.new.join(nil)] }

# The names of the keywords (mrbgems/core-ext/src/parameters.c). mruby has the
# type :key also for a keyword without a default, where CRuby has :keyreq.
class CoreExtParameters
  def m(e: 0, f: 1, **g, &h); end

  def n(a, b = 1, *c, d, e: 0); end
  alias o m
end
check.call('Proc#parameters') do
  [lambda { |a, e: 0, f: 1, **g, &h| }, proc { |x: 0, y: 1, z: 2| }, lambda { |a: 0, &b| }, lambda { |**k, &b| }, lambda { |&b| },
   lambda { |a, b| }].map { |f| f.parameters }
end
check.call('Method#parameters') { [:m, :n, :o].map { |name| CoreExtParameters.new.method(name).parameters } }
check.call('UnboundMethod#parameters') { [:m, :n, :o].map { |name| CoreExtParameters.instance_method(name).parameters } }

# The methods of Array, Hash and String do not call a [] that a script defines
# (mrbgems/core-ext/src/aref.c); test/html/core_ext_aref.rb calls them all.
class CoreExtIgnoreCase < Hash
  def [](key)
    fetch(key.downcase) { nil }
  end
end
check.call('a Hash whose [] calls fetch') do
  h = CoreExtIgnoreCase.new
  h['a'] = 1
  h['B'] = 2
  [h['A'], h['B'], h.fetch('B'), h.dig('B'), h.transform_values { |v| v }, h.merge('a' => 3) { |_, o, n| [o, n] },
   h.to_proc.call('B')]
end
class CoreExtLower < Hash
  def [](key)
    super(key.to_s.downcase)
  end
end
check.call('a Hash with a [] as the argument') do
  h = CoreExtLower.new
  h['Host'] = 'a'
  [{ 'Host' => 'c' }.merge(h) { |_, o, n| [o, n] }, { 'Host' => 'a' } <= h, h >= { 'Host' => 'a' }]
end
class CoreExtUpper < Array
  def [](i)
    super.upcase
  end
end
check.call('an Array with a [] of its own') do
  a = CoreExtUpper.new(%w[a b])
  [a[0], a.map { |x| x }, a.fetch(1), a.dig(0), a.reverse_each.to_a, a.sort_by { |x| x }, a.map! { |x| x + '1' }.to_a]
end
module CoreExtArefModule
  def [](_key)
    :aref
  end
end
class CoreExtIncluded < Array
  include CoreExtArefModule
end
class CoreExtPrepended < Hash
  prepend CoreExtArefModule
end
check.call('a [] of a module and of an object') do
  a = [1, 2]
  def a.[](_i)
    :aref
  end
  b = [3]
  b.extend(CoreExtArefModule)
  h = CoreExtPrepended.new
  h[:a] = 1
  c = CoreExtIncluded.new([4])
  [[a[0], a.map { |x| x }], [b[0], b.map { |x| x }], [c[0], c.map { |x| x }], [h[:a], h.dig(:a)]]
end
class CoreExtAlias < Array
  def other(_i)
    :other
  end
  alias [] other
end
class CoreExtDefineMethod < Array
  define_method(:[]) { |_i| :defined }
end
check.call('a [] from alias and define_method') do
  [CoreExtAlias, CoreExtDefineMethod].map do |c|
    a = c.new([1])
    [a[0], a.fetch(0), a.map { |x| x }]
  end
end
class CoreExtMethodAdded < Array
  def self.names
    @names ||= []
  end

  def self.method_added(name)
    names << name
  end

  def [](i)
    find { |x| x == i } && :aref
  end
end
check.call('a [] of a class with a method_added of its own') do
  a = CoreExtMethodAdded.new([1])
  [CoreExtMethodAdded.names, a[1], a.map { |x| x }]
end
check.call('a [] that is defined in Array again') do
  class Array
    alias core_ext_aref []
    def [](*_args)
      :aref
    end
  end
  begin
    values = [[4, 5][1], [4, 5].map { |x| x }, (1..5).first(2)]
  ensure
    class Array
      alias [] core_ext_aref
      remove_method :core_ext_aref
    end
  end
  values << [4, 5][1]
end
check.call('the hooks of all classes and objects') do
  class Module
    alias core_ext_method_added method_added
    def method_added(name)
      $core_ext_hooks << [to_s, name] if $core_ext_hooks
    end
  end
  class Object
    def singleton_method_added(name)
      $core_ext_hooks << [self.class.to_s, name] if $core_ext_hooks
    end
  end
  hooks = $core_ext_hooks = []
  begin
    class CoreExtHooked < Array
      def a; end

      def [](_i)
        :aref
      end
    end
    b = [1]
    def b.c; end
  ensure
    $core_ext_hooks = nil
    class Module
      alias method_added core_ext_method_added
      remove_method :core_ext_method_added
    end
    class Object
      remove_method :singleton_method_added
    end
  end
  [hooks, CoreExtHooked.new([1]).map { |x| x }]
end
class CoreExtArefMethod < Hash
  def [](key, other = 1)
    [key, other]
  end
end
check.call('the Method of a []') do
  m = CoreExtArefMethod.new.method(:[])
  [m.arity, m.parameters, m.call(5), CoreExtArefMethod.instance_method(:[]).parameters]
end
check.call('a [] called by its name') do
  h = CoreExtIgnoreCase.new
  h['a'] = 1
  [h.send(:[], 'A'), [h, 'A'].inject(:[]), [h].map { |x| x['A'] }]
end

# The methods that continue these calls in Ruby cannot be called with a
# receiver. (respond_to? of mruby counts private methods as well.)
check.call('helpers are not public') do
  calls = [
    -> { [].__block_initialize },
    -> { [].__block_index },
    -> { [].__block_delete(1) },
  ]
  calls.map do |call|
    begin
      call.call
      :called
    rescue NoMethodError
      :no_method
    end
  end
end

# 5000 symbols that a script keeps: mruby 4.1 raised RuntimeError ("symbol
# table overflow") from 4096 on.
check.call('5000 symbols kept') do
  syms = []
  5000.times { |i| syms << "core_ext_kept_#{i}".to_sym }
  syms.size
end

Nginx.rputs lines.join("\n")
