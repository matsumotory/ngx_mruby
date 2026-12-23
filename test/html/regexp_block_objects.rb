# The Strings that are alive in the block of a method that calls it for each
# match, at the 100th and at the 1000th match. The answer has a line
# "method:difference,matches" for each method.
regexp_block_count = lambda do |&call|
  calls = 0
  strings = []
  block = lambda do
    calls += 1
    if calls == 100 || calls == 1000
      GC.enable
      GC.start
      strings << ObjectSpace.count_objects[:T_STRING]
      GC.disable
    end
  end
  call.call(block)
  "#{strings[1] - strings[0]},#{calls}"
end

text = 'a1' * 1000
# The GC runs at the two matches only: test.sh builds mruby with
# MRB_GC_STRESS, which collects at each allocation.
GC.disable
begin
  lines = {
    'scan' => regexp_block_count.call { |count| text.scan(/a/) { count.call } },
    'scan_groups' => regexp_block_count.call { |count| text.scan(/(a)(\d)/) { count.call } },
    'gsub' => regexp_block_count.call { |count| text.gsub(/a/) { count.call; 'b' } },
    'gsub_groups' => regexp_block_count.call { |count| text.gsub(/(a)(\d)/) { count.call; 'b' } },
    'gsub!' => regexp_block_count.call { |count| text.dup.gsub!(/a/) { count.call; 'b' } },
  }.map { |name, line| "#{name}:#{line}" }
ensure
  GC.enable
end
Nginx.rputs lines.join("\n")
