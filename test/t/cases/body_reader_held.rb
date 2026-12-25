# The answer of an upstream that a location holds until the code of its body
# reader has read it (Nginx::MCP::Pin#check does this for a tools/list): the
# client gets the answer when the code lets it go on, and 502 otherwise, also
# when nginx sends an answer of proxy_cache in place of that of the upstream,
# and in an SSI include.
# The nginx, the upstream and the requests are those of
# test/t/cases/_body_reader_held.rb (ports 18370 and 18371).

t = SimpleTest.new "ngx_mruby test: answers that wait for the body reader"

r = {}
`ruby #{suite_path("test/t/cases/_body_reader_held.rb")}`.split("\n").each do |line|
  key, value = line.split('=', 2)
  r[key] = value
end
puts r.inspect if r['error'] || r['sanitizer']

# What nginx does when the cached answer has expired: the upstream answers 500
# or closes the connection (proxy_cache_use_stale), or it answers 304
# (proxy_cache_revalidate), after which the cached answer is valid again.
{
  'error_500' => ['STALE', 'STALE'],
  'closed' => ['STALE', 'STALE'],
  'revalidated' => ['REVALIDATED', 'HIT'],
}.each do |answer, (status, next_status)|
  t.assert('body reader held', "an answer from the cache, #{answer}") do
    t.assert_equal '200|MISS|answer', r["held #{answer} first"]
    t.assert_equal '502|HIT|a page', r["held #{answer} cached"]
    t.assert_equal "502|#{status}|a page", r["held #{answer} expired"]
    t.assert_equal "200|#{next_status}|answer", r["held #{answer} expired, released"]
  end

  t.assert('body reader held', "an answer from the cache, #{answer}, with an error_page") do
    t.assert_equal '200|MISS|answer', r["page #{answer} first"]
    t.assert_equal '503|HIT|the error page', r["page #{answer} cached"]
    t.assert_equal "503|#{status}|the error page", r["page #{answer} expired"]
    t.assert_equal "200|#{next_status}|answer", r["page #{answer} expired, released"]
  end

  # The cached answer has the id of the request that filled the cache, and
  # Nginx::MCP::Pin lets only the answer to the request go on.
  t.assert('body reader held', "Nginx::MCP::Pin and an answer from the cache, #{answer}") do
    error = '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"busy"}}'
    t.assert_equal "200|MISS|#{error}", r["mcp #{answer} first"]
    t.assert_equal '502|HIT|a page', r["mcp #{answer} cached, another id"]
    t.assert_equal "502|#{status}|a page", r["mcp #{answer} expired, another id"]
    t.assert_equal "200|#{next_status}|#{error}", r["mcp #{answer} expired"]
  end
end

['1.0', '1.1'].each do |version|
  t.assert('body reader held', "an SSI include, HTTP/#{version}") do
    t.assert_equal 'before answer after', r["include #{version} full"]
    t.assert_equal 'before  after', r["include #{version} empty"]
  end
end

# The upstream of an error_page gets the body of the request, from memory or
# from a file, also when nginx has the answer of the first upstream: when the
# body reader holds it, and when an output body filter raises.
['held', 'filter'].each do |location|
  ['1000', '200000'].each do |size|
    t.assert('body reader held', "an error_page with an upstream, a request with a body of #{size} bytes (#{location})") do
      t.assert_equal "200||#{size}", r["request_body #{location} #{size}"]
    end
  end
end

t.assert('body reader held', 'nginx stays until it is stopped') do
  t.assert_equal nil, r['error']
  t.assert_equal nil, r['sanitizer']
  t.assert_equal 'exited 0', r['exit']
end

t.report
