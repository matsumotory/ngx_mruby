# Makes two groups of 8192 names of the same length, stores each group in a
# Hash, reads it back, and removes the duplicates of an Array of it. The answer
# is "values of String#hash, names found, unique names, milliseconds" of each
# group.
parts = [["H8aa", "l9On"], ["q2aa", "mCCn"]] + [["p2aa", "lCCn"]] * 11

def hash_many_names_measure(names)
  started = Time.now
  table = {}
  names.each { |name| table[name] = name }
  found = 0
  names.each { |name| found += 1 if table[name] == name }
  unique = names.uniq.size
  milliseconds = ((Time.now - started) * 1000).to_i
  [names.map { |name| name.hash }.uniq.size, found, unique, milliseconds]
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  same = [""]
  parts.each { |a, b| same = same.map { |s| s + a } + same.map { |s| s + b } }
  others = (0...same.size).map { |i| i.to_s.rjust(same[0].size, "0") }
  result = [same, others].map do |names|
    # The shortest of three runs, so that a busy machine does not count.
    (0...3).map { hash_many_names_measure(names) }.min_by { |r| r[3] }
  end
ensure
  GC.enable
end
Nginx.rputs result.map { |r| r.join(",") }.join(";")
