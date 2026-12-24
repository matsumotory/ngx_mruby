# Makes 2048 Symbols of each of two groups of names of one length, and finds
# them again 30 times. The answer is "names whose Symbol to_sym gives
# again,milliseconds" of each group. All the Symbols together stay below the
# limit that the test build of the 3.x line has (NGX_MRUBY_SYMBOL_MAX).
symbol_group_measure = lambda do |names|
  started = Time.now
  symbols = names.map { |name| name.to_sym }
  30.times { names.each { |name| name.to_sym } }
  milliseconds = ((Time.now - started) * 1000).to_i
  again = 0
  names.each_with_index { |name, i| again += 1 if name.to_sym == symbols[i] && symbols[i].to_s == name }
  [again, milliseconds]
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  same = ['']
  parts = [['H8aa', 'l9On'], ['q2aa', 'mCCn']] + [['p2aa', 'lCCn']] * 9
  parts.each { |a, b| same = same.map { |s| s + a } + same.map { |s| s + b } }
  others = (0...same.size).map { |i| i.to_s.ljust(same[0].size, 'n') }
  result = [others, same].map do |names|
    # The shortest of three runs, so that a busy machine does not count.
    (0...3).map { symbol_group_measure.call(names) }.min_by { |r| r[1] }.join(',')
  end
ensure
  GC.enable
end
Nginx.rputs result.join(';')
