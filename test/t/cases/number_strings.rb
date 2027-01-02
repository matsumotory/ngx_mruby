# The numbers that a script reads from a String.
# Config: test/conf/conf.d/145-numbers.conf (port 18315), script:
# test/html/number_strings.rb.

t = SimpleTest.new "ngx_mruby test: numbers in Strings"

def number_strings_get(path)
  status, raw = tcp_client(18315, "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n")
  [status, raw.split("\r\n\r\n", 2)[1].to_s]
end

t.assert('number-strings', 'to_i, hex and oct give the number that the digits stand for') do
  status, body = number_strings_get('/to_i')
  t.assert_equal 'EOF', status
  t.assert_equal (['true'] * 14 + ['0', '0']).join(','), body
end

t.assert('number-strings', 'to_f and Float read all the characters of a String') do
  status, body = number_strings_get('/to_f')
  t.assert_equal 'EOF', status
  # What to_f and what Float gives, "x" for an ArgumentError. The first group
  # has more than 80 characters each.
  long = [
    %w[100000.0 100000.0], %w[7.0 7.0], %w[-7.5 -7.5], %w[1.0e-81 1.0e-81], %w[1.0e+80 1.0e+80],
    %w[1.0e+83 1.0e+83], %w[Infinity Infinity], %w[1.5 1.5], %w[100.0 100.0], %w[100000.0 100000.0],
    %w[100000.0 x], %w[1.0 x], %w[1.0 x], %w[0.0 x], %w[12.0 x],
  ]
  short = [%w[1.5 1.5], %w[2.5 2.5], %w[1000.0 1000.0], %w[3.0 x], %w[0.0 x], %w[0.0 26.0]]
  t.assert_equal (long + short).map { |pair| pair.join('|') }, body.split("\n")
end

t.assert('number-strings', 'Float reads a String of zeros') do
  status, body = number_strings_get('/zeros')
  t.assert_equal 'EOF', status
  t.assert_equal '0.0,0.0,-0.0,0.0,0.0,0.0,0.0,0.0,x,x,x,x', body
end

t.assert('number-strings', 'to_f counts all the digits that an exponent takes back') do
  status, body = number_strings_get('/exponents')
  t.assert_equal 'EOF', status
  t.assert_equal 'Infinity,0.0,10.0,5.0,1.0,1000000000.0,0.0,Infinity,100000.0', body
end

[[16, 128], [8, 128], [10, 512]].each do |base, thousands|
  t.assert('number-strings', "the time of to_i(#{base}) for #{thousands}000 digits") do
    status, body = number_strings_get("/digits?#{base},#{thousands}")
    t.assert_equal 'EOF', status
    whole, product, right = body.split(',')
    t.assert_equal 'true', right
    # Base 10 takes about 1.6 multiplications of two numbers of that size, and
    # the others less than 0.1. Each takes more than 25 when the whole number is
    # multiplied for every few digits.
    limit = product.to_f * 4
    t.assert_true whole.to_f <= limit, "#{whole} ms, limit #{limit} ms (one multiplication: #{product} ms)"
  end
end

t.report
