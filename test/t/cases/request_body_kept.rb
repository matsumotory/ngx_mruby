# The upstream of an include (SSI, add_after_body) in a page that goes through
# an output body filter gets the body of the request, from memory or from the
# file to which nginx writes a longer body.
# The nginx, the upstreams and the requests are those of
# test/t/cases/_request_body_kept.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: the body of a request for a second upstream"

r = {}
`ruby #{suite_path("test/t/cases/_request_body_kept.rb")}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

{
  'ssi' => 'the page [%s]!',
  'ssi without length' => 'the page [%s]',
  'addition' => 'the page!%s',
  'addition without length' => 'the page%s'
}.each do |location, body|
  ['1000', '200000'].each do |size|
    t.assert('request body kept', "#{location}, a body of #{size} bytes") do
      t.assert_equal "200 #{body.sub('%s', size)}", r["#{location} #{size}"]
    end
  end
end

t.assert('request body kept', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
