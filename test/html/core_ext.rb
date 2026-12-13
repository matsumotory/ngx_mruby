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
