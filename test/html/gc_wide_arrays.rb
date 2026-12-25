# Answers with the milliseconds of GC.start while 524288 empty Arrays are
# alive, for two shapes of the Arrays that hold them.
gc_wide_arrays_measure = lambda do |make|
  # The GC does not run while the Arrays are made: test.sh builds mruby with
  # MRB_GC_STRESS, which collects at each allocation.
  GC.disable
  begin
    arrays = make.call
  ensure
    GC.enable
  end
  # The shortest of three runs, so that a busy machine does not count.
  milliseconds = (0...3).map do
    started = Time.now
    GC.start
    ((Time.now - started) * 1000).to_i
  end.min
  arrays.clear
  milliseconds
end

narrow = gc_wide_arrays_measure.call(lambda do
  Array.new(32) { Array.new(32) { Array.new(32) { Array.new(16) { [] } } } }
end)
wide = gc_wide_arrays_measure.call(lambda { Array.new(4) { Array.new(131072) { [] } } })
Nginx.rputs "#{narrow},#{wide}"
