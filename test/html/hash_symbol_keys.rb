# Stores 4096 Symbols in a Hash, reads them back four times and removes the
# duplicates of an Array of them, and does the same with 4096 Strings. The
# answer is "keys found,unique keys,milliseconds" of each group. The Symbols
# stay below the limit that the test build of the 3.x line has
# (NGX_MRUBY_SYMBOL_MAX).
hash_symbol_measure = lambda do |keys|
  started = Time.now
  table = {}
  keys.each_with_index { |key, i| table[key] = i }
  4.times { keys.each { |key| table[key] } }
  unique = (keys + keys).uniq.size
  milliseconds = ((Time.now - started) * 1000).to_i
  found = 0
  keys.each_with_index { |key, i| found += 1 if table[key] == i }
  [found, unique, milliseconds]
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  names = (0...4096).map { |i| "hash-symbol-key-#{i}" }
  result = [names.map { |name| name.to_sym }, names].map do |keys|
    # The shortest of three runs, so that a busy machine does not count.
    (0...3).map { hash_symbol_measure.call(keys) }.min_by { |r| r[2] }.join(',')
  end
ensure
  GC.enable
end
Nginx.rputs result.join(';')
