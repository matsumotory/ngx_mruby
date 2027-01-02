# Reads numbers of many digits. The arguments of the request say the base and
# the number of thousands of digits: "10,512". The answer is
# "milliseconds for all the digits at once,milliseconds for one multiplication
# of two numbers of that size,whether the number is the right one".
base, thousands = Nginx::Var.new.args.split(',').map { |n| n.to_i }
digits = (0...base).map { |d| d.to_s(base) }.join
piece = (digits * (1000 / base + 1))[1, 1000]

number_measure = lambda do |&block|
  # The shortest of three runs, so that a busy machine does not count.
  result = nil
  runs = (0...3).map do
    started = Time.now
    result = block.call
    ((Time.now - started) * 1000).round(1)
  end
  [runs.min, result]
end

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  text = piece * thousands
  whole, number = number_measure.call { text.to_i(base) }
  other = number + 1
  product, = number_measure.call { number * other }
  # The last and the first digits of the number, by arithmetic
  power = 1
  (thousands - 1).times { power *= base**1000 }
  low = number % (base**1000)
  high = number / power
  last = piece.to_i(base)
  right = low == last && high == last && (-number) == "-#{text}".to_i(base)
ensure
  GC.enable
end
Nginx.rputs "#{whole},#{product},#{right}"
