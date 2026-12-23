# The gems of the default build that are fetched from GitHub at the head of
# their branch: Redis, Vedis and Cache with the values that a request can have,
# and with several objects for one store. A gem that goes back behind one of
# these fixes fails here. Config: test/conf/conf.d/162-bundled-gems.conf
# (port 18399). Hook script: test/html/stores.rb. No Redis server is needed.

t = SimpleTest.new "ngx_mruby test: Redis, Vedis and Cache (test/conf/conf.d/162-bundled-gems.conf)"

http = HttpRequest.new
worker = http.get(base(18399) + '/worker')['body']

{
  # nil, for a header that the request does not have
  'redis-sadd' => 'TypeError',
  'redis-host' => 'TypeError',
  # each key is the whole String, and no part of it runs as a command
  'vedis-key' => '["no", true]',
  'vedis-error' => '["vedis error: Empty key\n", "value"]',
  'vedis-table' => '200',
  'cache-delete' => '[true, "1", true, 0]',
  'cache-each' => '200',
  'cache-size' => 'value',
  'cache-name' => 'Cache::ArgError'
}.each do |check, value|
  t.assert('Redis, Vedis and Cache', check) do
    t.assert_equal value, http.get(base(18399) + '/stores?' + check)['body']
  end
end

t.assert('Redis, Vedis and Cache', 'the worker is the same after all checks') do
  t.assert_equal worker, http.get(base(18399) + '/worker')['body']
end

t.report
