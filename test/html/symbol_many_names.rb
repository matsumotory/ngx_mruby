# Makes Symbols of 512 names that are new to this worker, and finds them again
# 40 times, before and after 4096 more Symbols are made. The answer is
# "milliseconds before,milliseconds after,names whose Symbol to_sym gives
# again". All the Symbols together stay below the limit that the test build of
# the 3.x line has (NGX_MRUBY_SYMBOL_MAX).
started_at = (Time.now.to_f * 1000).to_i.to_s
symbol_names = lambda { |first, count| (first...(first + count)).map { |i| "#{started_at}-#{i}" } }
symbol_measure = lambda do |names|
  # The shortest of three runs, so that a busy machine does not count.
  runs = (0...3).map do
    started = Time.now
    40.times { names.each { |name| name.to_sym } }
    ((Time.now - started) * 1000).to_i
  end
  runs.min
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  names = symbol_names.call(0, 512)
  symbols = names.map { |name| name.to_sym }
  few = symbol_measure.call(names)
  others = symbol_names.call(512, 4096).map { |name| name.to_sym }
  many = symbol_measure.call(names)
  again = 0
  names.each_with_index { |name, i| again += 1 if name.to_sym == symbols[i] && symbols[i].to_s == name }
  again = 0 if others.uniq.size != 4096
ensure
  GC.enable
end
Nginx.rputs "#{few},#{many},#{again}"
