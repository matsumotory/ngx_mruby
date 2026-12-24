# The keys of this Hash are Arrays, Structs or Hashes that hold a name; the
# arguments of the request say which. The keys of two groups of 2048 names of
# the same length are stored and read back by equal keys, and Array#uniq removes
# the duplicates of an Array of them. The answer is
# "keys found,unique keys,milliseconds" of each group.
HashNestedName = Struct.new(:name) unless Object.const_defined?(:HashNestedName)

hash_nested_measure = lambda do |keys, again|
  started = Time.now
  table = {}
  keys.each_with_index { |key, i| table[key] = i }
  found = 0
  again.each_with_index { |key, i| found += 1 if table[key] == i }
  unique = (keys + again).uniq.size
  [found, unique, ((Time.now - started) * 1000).to_i]
end

make = {
  'array' => lambda { |name| [name] },
  'pair' => lambda { |name| [1, [name, nil]] },
  'struct' => lambda { |name| HashNestedName.new(name) },
  'hash' => lambda { |name| { 'name' => name } },
}[Nginx::Var.new.args]

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  same = ['']
  parts = [['H8aa', 'l9On'], ['q2aa', 'mCCn']] + [['p2aa', 'lCCn']] * 9
  parts.each { |a, b| same = same.map { |s| s + a } + same.map { |s| s + b } }
  others = (0...same.size).map { |i| i.to_s.rjust(same[0].size, '0') }
  result = [same, others].map do |names|
    # The shortest of three runs, so that a busy machine does not count.
    (0...3).map { hash_nested_measure.call(names.map(&make), names.map(&make)) }.min_by { |r| r[2] }.join(',')
  end
ensure
  GC.enable
end
Nginx.rputs result.join(";")
