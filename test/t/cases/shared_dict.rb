# mruby_shared_dict and Nginx::SharedDict (docs/proposals/archive/shared-dict.md).
# Config: test/conf/conf.d/99-shared-dict.conf (port 18174), whose /ops runs
# test/html/shared_dict.rb. The cases with several workers and reloads run
# the mode shared_dict of test/t/cases/_workers.rb (ports 18180 and 18181),
# and the cases with nginx_t check the configurations that nginx refuses.

t = SimpleTest.new "ngx_mruby test: shared dictionary"

SHARED_DICT_PORT = 18174

# The lines of a group of test/html/shared_dict.rb: label => result
def shared_dict_ops(group)
  res = HttpRequest.new.get base(SHARED_DICT_PORT) + "/ops?t=#{group}"
  lines = res["body"].to_s.split("\n").map { |line| line.split(': ', 2) }
  [res["code"], lines.to_h]
end

# Checks that the group gave exactly the results, in order.
def shared_dict_check(t, group, expected)
  code, results = shared_dict_ops(group)
  t.assert_equal 200, code
  expected.each { |label, result| t.assert_equal [label, result], [label, results[label]] }
  t.assert_equal expected.keys, results.keys
end

t.assert('shared dictionary', 'get, set and delete of the three types') do
  shared_dict_check(t, 'values',
    'missing' => 'nil',
    'set String' => 'true',
    'get String' => '"v"',
    'a new String each time' => 'false',
    'the entry after the String changed' => '"v"',
    'set Integer' => 'true',
    'get Integer' => '-42',
    'set Float' => 'true',
    'get Float' => '1.5',
    'set largest Integer' => 'true',
    'get largest Integer' => '9223372036854775807',
    'set empty String' => 'true',
    'get empty String' => '""',
    'set bytes' => 'true',
    'get bytes' => '[0, 255, 227, 129, 130]',
    'size' => '1',
    'delete' => 'true',
    'delete again' => 'false',
    'get deleted' => 'nil',
    'size after delete' => '0',
    'values that grow and shrink' => '[true]',
    'a number over a String and back' => '[8, true]')
end

SHARED_DICT_RANGE = 'RangeError: an Integer of a shared dictionary has 64 bits'
SHARED_DICT_KEY = 'ArgumentError: the key of an entry has 1 to 65535 bytes, not '
SHARED_DICT_VALUE = 'TypeError: the value of an entry is a String, an Integer or a Float, not '
SHARED_DICT_TTL = 'ArgumentError: the time to live of an entry is a number of seconds from 0.001 to 4611686018427387, not '

t.assert('shared dictionary', 'add writes only a key without an entry') do
  shared_dict_check(t, 'add',
    'a missing key' => '[true, "first"]',
    'a key with an entry' => '[false, "first"]',
    'a longer and a shorter value' => '[false, false, "first"]',
    'a value of another class' => '[false, "first"]',
    'Integer and Float' => '[true, true, -42, 1.5]',
    'an entry whose value is 0' => '[true, false, 0]',
    'size' => '4',
    'after delete' => '[true, true, "third"]',
    'the entry stays as set and incr leave it' => '[true, 8, false, 8]',
    'nil value' => "#{SHARED_DICT_VALUE}NilClass",
    'Symbol value of a key with an entry' => "#{SHARED_DICT_VALUE}Symbol",
    'value above the largest Integer' => SHARED_DICT_RANGE,
    'ttl 0' => "#{SHARED_DICT_TTL}0",
    'empty key' => "#{SHARED_DICT_KEY}0",
    'Symbol key' => 'TypeError: Symbol cannot be converted to String',
    'one argument' => 'ArgumentError: wrong number of arguments (given 1, expected 2..3)',
    'four arguments' => 'ArgumentError: wrong number of arguments (given 4, expected 2..3)',
    'nothing was added' => '[nil, 4]',
    'with a ttl' => '[true, true, true]',
    'the ttl of an entry does not change' => '[false, false, false]',
    'after the ttl' => '[nil, 1, 1]',
    'an expired entry is missing' => '[true, "new"]',
    'removes 2 expired entries each time' => '[7, false, 5, true, 4]')
end

t.assert('shared dictionary', 'incr') do
  shared_dict_check(t, 'incr',
    'create with 1' => '1',
    'add 1' => '2',
    'add delta' => '12',
    'add negative' => '10',
    'create with delta' => '5',
    'create false of a missing key' => 'nil',
    'the missing key' => 'nil',
    'create false of a key' => '7',
    'create nil with a ttl' => 'nil',
    'create true' => '3',
    'no keyword given by **{}' => '1',
    'Integer and Float' => '7.5',
    'Float and Integer' => '8.5',
    'create with Float' => '0.25',
    'largest' => 'true',
    'overflow' => SHARED_DICT_RANGE,
    'the entry after the overflow' => '9223372036854775807',
    'negative at the largest' => '9223372036854775806',
    'smallest' => 'true',
    'underflow' => SHARED_DICT_RANGE,
    'set above the largest' => SHARED_DICT_RANGE,
    'set below the smallest' => SHARED_DICT_RANGE,
    'delta above the largest' => SHARED_DICT_RANGE,
    'delta above the largest of a missing key' => SHARED_DICT_RANGE,
    'the entries after them' => '[true, nil]',
    'Integer and largest delta' => '-1',
    'String entry' => 'true',
    'incr of String' => 'TypeError: incr of an entry whose value is a String',
    'the entry after the TypeError' => '"1"',
    'set replaces it' => '2')
end

t.assert('shared dictionary', 'the exceptions, after which the dictionary is as before') do
  expected = {
    'unknown name' => 'KeyError: no mruby_shared_dict directive with the name "nothing"',
    'name that is no String' => 'TypeError: Symbol cannot be converted to String',
    'same object' => 'true',
    'class' => 'Nginx::SharedDict',
    'new' => "NoMethodError: undefined method 'new' for Class",
    'allocate' => 'TypeError: allocator undefined for Nginx::SharedDict',
    'dup' => 'ArgumentError: uninitialized Nginx::SharedDict',
    'FullError' => 'RuntimeError',
    'Symbol key' => 'TypeError: Symbol cannot be converted to String',
    'nil key' => 'TypeError: nil cannot be converted to String',
    'Integer key' => 'TypeError: Integer cannot be converted to String',
    'delete key' => 'TypeError: Float cannot be converted to String',
    'empty key' => "#{SHARED_DICT_KEY}0",
    'empty key of set' => "#{SHARED_DICT_KEY}0",
    'empty key of incr' => "#{SHARED_DICT_KEY}0",
    'empty key of delete' => "#{SHARED_DICT_KEY}0",
    'long key' => "#{SHARED_DICT_KEY}65536",
    'longest key' => '1',
    'delete longest key' => 'true',
    'nil value' => "#{SHARED_DICT_VALUE}NilClass",
    'true value' => "#{SHARED_DICT_VALUE}TrueClass",
    'Symbol value' => "#{SHARED_DICT_VALUE}Symbol",
    'Array value' => "#{SHARED_DICT_VALUE}Array",
    'nil delta' => 'TypeError: the delta of an entry is an Integer or a Float, not NilClass',
    'String delta' => 'TypeError: the delta of an entry is an Integer or a Float, not String',
  }
  [%w[0 0], %w[-1 -1], %w[0.0 0.0], %w[0.0009 0.0009], %w[-0.5 -0.5], ['"1"', '1'], %w[true true], %w[NaN NaN],
   %w[Infinity Infinity], %w[9223372036854775807 9223372036854775807], %w[1.0e+30 1.0e+30]].each do |ttl, shown|
    expected["set ttl #{ttl}"] = "#{SHARED_DICT_TTL}#{shown}"
    expected["incr ttl #{ttl}"] = "#{SHARED_DICT_TTL}#{shown}"
  end
  expected.update(
    'a Hash for the ttl' => "#{SHARED_DICT_TTL}{create: false}",
    'unknown keyword' => 'ArgumentError: unknown keyword: other',
    'keyword of set' => "#{SHARED_DICT_TTL}{create: false}",
    'no argument' => 'ArgumentError: wrong number of arguments (given 0, expected 1)',
    'too many arguments' => 'ArgumentError: wrong number of arguments (given 2, expected 1)',
    'keys prefix' => 'TypeError: Integer cannot be converted to String',
    'keys limit' => 'ArgumentError: the limit of keys is 0 or more, not -1',
    'keys limit type' => 'TypeError: String cannot be converted to Integer',
    'nothing was set' => '[nil, 0]',
    'set after the errors' => '2'
  )
  shared_dict_check(t, 'errors', expected)
end

t.assert('shared dictionary', 'the time to live') do
  shared_dict_check(t, 'ttl',
    'before' => '["v", 1.5, "v", 2, 2, 2, 7]',
    'keys before' => '["counter", "float", "long", "replaced", "short", "shortened", "untouched"]',
    'size counts what no operation removed' => '7',
    'after' => '[nil, nil, "v", 2, nil, nil]',
    'get removed the expired ones it met' => '3',
    'keys' => '["long", "replaced"]',
    'keys removed the expired one it met' => '2',
    'delete of an expired entry' => '[false, 2]',
    'incr creates again' => '[nil, 1, 1]',
    'set of an expired entry' => '[true, "n"]',
    'set and incr remove 2 expired entries each' => '[6, 5, 3, 1]')
end

t.assert('shared dictionary', 'keys over several batches, and keys of any bytes') do
  shared_dict_check(t, 'keys',
    'the default limit' => '1024',
    'all of a prefix' => 'true',
    'another prefix' => 'true',
    'a longer prefix' => 'true',
    'every key' => '1600',
    'limits' => '[0, 1, 255, 256, 257, 1599, 1600, 1600]',
    'no match' => '[]',
    'no match of a long prefix' => '[]',
    'empty' => '[[], 0]',
    'bytes' => '[0, 1, 2, 3, 4, 5]',
    'keys of bytes' => '[[0], [97], [97, 0, 98], [97, 0, 99], [227, 129, 130], [255, 254]]',
    'prefix of bytes' => '[[97, 0, 98], [97, 0, 99]]',
    'keys with the same hash' => '[[1, 2], ["user:1252", "user:498806"], [true, nil, 2]]',
    'keys that fill the buffer' => 'true',
    'the second of them' => '1')
end

SHARED_DICT_FULL = 'Nginx::SharedDict::FullError: the shared dictionary "sd_full" has no room for the entry'

t.assert('shared dictionary', 'a full zone without evict') do
  shared_dict_check(t, 'full',
    'raised' => '[Nginx::SharedDict::FullError, "the shared dictionary \\"sd_full\\" has no room for the entry", true]',
    'more than 300 entries of 1000 bytes in 1m' => 'true',
    'the first one is still there' => 'true',
    'set in place' => 'true',
    'set of a longer value' => SHARED_DICT_FULL,
    'the value before it' => 'true',
    'incr of a missing key with a long key' => SHARED_DICT_FULL,
    'the missing key' => 'nil',
    'add of a missing key' => SHARED_DICT_FULL,
    'add of a key with an entry' => '[false, true]',
    'a number over a value' => '2',
    'a value that can never fit' => SHARED_DICT_FULL,
    'no entry is gone' => 'true',
    'room after delete' => 'true',
    'expired entries make room' => '[true, 20000, true]',
    'empty' => '0')
end

t.assert('shared dictionary', 'a full zone with evict') do
  shared_dict_check(t, 'evict',
    'the last ones' => '[5000, 5000]',
    'the first ones' => '[nil, nil]',
    'the ones in use' => '[5000, 201]',
    'size' => 'true',
    'an entry that grows keeps its place' => 'true',
    'add removes the least recently used entries' => '[[true], true, 5000]',
    'what can never fit' => SHARED_DICT_FULL.sub('sd_full', 'sd_evict'),
    'removes nothing' => 'true',
    'what does not fit after the bounded removals' => SHARED_DICT_FULL.sub('sd_full', 'sd_evict'),
    'removes at most 30' => '30',
    'the entry that should grow stays' => 'true',
    'set after it' => '"x"',
    'the only entry' => '[Nginx::SharedDict::FullError, true]',
    'empty' => '0')
end

t.assert('shared dictionary', 'entries that expired in another order than nginx allocated them make room at the first call') do
  code, results = shared_dict_ops('expired')
  t.assert_equal 200, code
  expected = {
    'set of 300 bytes' => '[true, true, true]',
    'set of 60000 bytes' => '[true, true, true]',
    'set of a longer value of an entry' => '[true, true, true, true]',
    'incr of a long key' => '[true, 7, true]',
    'a value that can never fit removes no expired entry but 2' => '[Nginx::SharedDict::FullError, 2]',
    'evict' => '[true, 200000, [true]]',
  }
  expected.each { |label, result| t.assert_equal [label, result], [label, results[label]] }
  t.assert_equal expected.keys, results.keys
end

t.assert('shared dictionary', 'the results of keys and get survive the GC') do
  shared_dict_check(t, 'gc', 'results survive the GC' => '20')
end

t.assert('shared dictionary', 'every handler and filter of a request') do
  get = lambda do |path|
    status, raw = tcp_client(SHARED_DICT_PORT, "GET #{path} HTTP/1.0\r\nHost: shared-dict-phases.test\r\n\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    [status, head.to_s.split("\r\n"), body]
  end
  2.times do |i|
    status, head, body = get.call('/handlers')
    t.assert_equal 'EOF', status
    t.assert_equal 'HTTP/1.1 200 OK', head[0]
    t.assert_true head.include?("X-Header-Filter: #{i + 1}")
    t.assert_equal "content=#{i + 1} set=#{i + 1}", body
  end
  status, head, body = get.call('/body_filter')
  t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'body_filter=1'], [status, head[0], body]
  # nginx runs the log handler before it closes the connection
  res = HttpRequest.new.get base(SHARED_DICT_PORT) + '/phases'
  t.assert_equal 'access=2 body_filter=1 content=2 header_filter=2 log=2 post_read=3 rewrite=2 server_rewrite=3 set=2', res["body"]
end

t.assert('shared dictionary', 'nginx refuses the directive') do
  dynamic = ->(directives) { nginx_t("http {\n#{directives}\n}") }
  [
    ['mruby_shared_dict "" 1m;', 'the name of mruby_shared_dict is empty'],
    ['mruby_shared_dict d 1x;', 'invalid size "1x" of mruby_shared_dict "d"'],
    ['mruby_shared_dict d "";', 'invalid size "" of mruby_shared_dict "d"'],
    ['mruby_shared_dict d -1;', 'invalid size "-1" of mruby_shared_dict "d"'],
    ['mruby_shared_dict d 4k;', 'mruby_shared_dict "d" is too small'],
    ['mruby_shared_dict d 0;', 'mruby_shared_dict "d" is too small'],
    ['mruby_shared_dict d 1m; mruby_shared_dict d 1m;', 'mruby_shared_dict "d" is duplicate'],
    ['mruby_shared_dict d 1m; mruby_shared_dict d 2m evict;', 'mruby_shared_dict "d" is duplicate'],
    ['limit_req_zone $uri zone=d:1m rate=1r/s; mruby_shared_dict d 1m;',
     'the shared memory zone "d" is already declared for a different use'],
    ['mruby_shared_dict d 1m; limit_req_zone $uri zone=d:1m rate=1r/s;',
     'the shared memory zone "d" is already declared for a different use'],
    ['mruby_shared_dict d 1m other;', 'invalid parameter "other" of mruby_shared_dict "d"'],
    ['mruby_shared_dict d;', 'invalid number of arguments in "mruby_shared_dict" directive'],
    ['mruby_shared_dict d 1m evict evict;', 'invalid number of arguments in "mruby_shared_dict" directive'],
    ['server { mruby_shared_dict d 1m; }', '"mruby_shared_dict" directive is not allowed here'],
  ].each do |directives, message|
    out = dynamic.call(directives)
    t.assert_true out.include?("[emerg]") && out.include?(message), "#{directives}: #{out}"
    t.assert_true out.include?('test failed'), "#{directives}: #{out}"
  end
  out = dynamic.call('mruby_shared_dict d 1m; mruby_shared_dict D 1024k evict;')
  t.assert_true out.include?('syntax is ok') && out.include?('test is successful'), out
end

t.assert('shared dictionary', 'the methods raise while nginx reads the configuration') do
  code = <<-'CODE'
    d = Nginx::SharedDict["d"]
    results = [
      lambda { d.get "k" }, lambda { d.set "k", 1 }, lambda { d.add "k", 1 }, lambda { d.incr "k" }, lambda { d.delete "k" },
      lambda { d.keys }, lambda { d.size }, lambda { Nginx::SharedDict["other"] },
    ].map do |l|
      begin
        l.call.inspect
      rescue => e
        "#{e.class}: #{e.message}"
      end
    end
    puts "PLACE", results
  CODE
  out = nginx_t("http {\nmruby_shared_dict d 1m;\nmruby_init_code '#{code.sub('PLACE', 'init')}';\n" \
                "server { mruby_server_context_handler_code '#{code.sub('PLACE', 'server context')}'; }\n}")
  lines = out.split("\n")
  message = 'RuntimeError: the shared dictionary "d" cannot be used while nginx reads the configuration'
  results = [message] * 7 + ['KeyError: no mruby_shared_dict directive with the name "other"']
  ['init', 'server context'].each do |place|
    at = lines.index(place)
    t.assert_true !at.nil?, out
    t.assert_equal results, lines[(at || 0) + 1, 8]
  end
  t.assert_true out.include?('test is successful'), out
end

workers = workers_nginx('shared_dict')
first = ->(key) { (workers[key] || []).first }

t.assert('shared dictionary - the requests of four workers that add 1 at the same time end at their number, and every worker reads what one wrote', '18180, 18181') do
  t.assert_nil first.call('error')
  t.assert_equal first.call('master'), first.call('pid_file')
  old = first.call('workers').to_s.split(',')
  t.assert_equal 4, old.size
  t.assert_equal '4', first.call('init_worker')
  t.assert_equal '400', first.call('requests')
  t.assert_equal '80000', first.call('sum')
  # no two requests got the same count
  t.assert_equal '400', first.call('counts')
  t.assert_true first.call('incr_workers').to_i > 1, 'one worker answered every request'
  # 32 requests to /add for the same 200 keys: each key has one that added it
  t.assert_equal '32|200', first.call('adds')
  # get while other workers change the length of the value
  t.assert_equal '64*200|wrong=0', first.call('lengths')
  status, pid = first.call('writer').to_s.split('|pid=')
  t.assert_equal '200', status
  t.assert_true old.include?(pid)
  t.assert_equal old.sort.map { |p| "200|pid=#{p} value=\"written by #{pid}\"" }, (workers['reader'] || []).sort
  t.assert_equal 'handshake=1', first.call('handshake')
  t.assert_equal '200|Nginx::SharedDict::FullError', first.call('fill')
  t.assert_equal '"before the reload"', first.call('resized')
end

t.assert('shared dictionary - a reload keeps the entries, empties a zone of another size, and evict may change', '18180, 18181') do
  t.assert_true first.call('after').to_s.start_with?('200|generation 2 pid=')
  t.assert_equal '80000', first.call('sum_after')
  t.assert_equal 'n=401', first.call('requests_after')
  t.assert_equal %w[4 8], workers['init_worker']
  t.assert_equal '4', first.call('exit_worker')
  t.assert_equal '200|ok', first.call('fill_after')
  t.assert_equal ['nil', '200|0'], workers['resized_after']
end

t.assert('shared dictionary - nginx stops with the workers of both generations, without an error or a leak') do
  t.assert_equal 'master exited 0; 8 of 8 workers ended', first.call('exit')
  t.assert_equal '0', first.call('error_lines')
  t.assert_nil first.call('error_line')
  t.assert_nil first.call('sanitizer')
  (workers['valgrind'] || []).each { |v| t.assert_equal '0', v.split(':', 2)[1] }
end

t.report
