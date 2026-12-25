# The milliseconds that ObjectSpace.each_object takes for each 32768 objects,
# when 32768 and when 524288 empty Arrays are alive, and the milliseconds for
# 256 fibers that end while the 524288 are alive. The answer is
# "few,many,fibers,values of the fibers".
heap_objects_measure = lambda do |count|
  started = Time.now
  seen = ObjectSpace.each_object(Array) { |_| }
  raise "#{seen} Arrays" if seen < count
  ((Time.now - started) * 1000 * 32768 / count).round(1)
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  arrays = Array.new(32768) { [] }
  few = (0...3).map { heap_objects_measure.call(32768) }.min
  arrays = Array.new(4) { Array.new(131072) { [] } }
  many = (0...3).map { heap_objects_measure.call(524288) }.min
  started = Time.now
  sum = 0
  256.times { |i| sum += Fiber.new { [i].map { |n| n }[0] }.resume }
  fibers = ((Time.now - started) * 1000).round(1)
ensure
  arrays = nil
  GC.enable
end
Nginx.rputs "#{few},#{many},#{fibers},#{sum}"
