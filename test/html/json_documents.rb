# Hook script of test/conf/conf.d/142-json-documents.conf (port 18394), for
# test/t/cases/json_documents.rb. The query names one check, whose value the
# response has.

# The test build of mruby runs the GC for each object that it makes, whose
# time would hide that of the parser.
def json_without_gc
  GC.disable
  yield
ensure
  GC.enable
end

def json_raised
  yield
rescue => e
  e.class.to_s
end

# The CPU time that JSON.parse takes for an object with n names, in seconds
def json_names_time(n)
  document = '{' + (1..n).map { |i| "\"name#{i}\":#{i}" }.join(',') + '}'
  (1..2).map do
    start = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    JSON.parse(document)
    Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - start
  end.min
end

value =
  case Nginx::Request.new.args
  when 'long-array'
    # An Array has at most 131072 elements. What the parser had read of the
    # document is freed when the conversion to an Array raises: a build with
    # LeakSanitizer, or valgrind, reports it at the exit of nginx otherwise.
    zeros = '0,' * 131_072 + '0'
    json_without_gc do
      [json_raised { JSON.parse("[#{zeros}]") }, json_raised { JSON.parse("{\"a\":[1,{\"b\":[#{zeros}]}],\"c\":\"d\"}") },
       json_raised { JSON.parse("[#{'0,' * 131_071}0]").size }, JSON.parse('{"a":[1,2.5,"b",null,true]}').to_a].inspect
    end
  when 'many-names'
    # eight times as many names take about eight times as long
    ratio = json_without_gc { json_names_time(16_000) / json_names_time(2000) }
    ratio < 24 ? 'grows with the number of names' : "#{ratio} times as long for 8 times as many names"
  when 'same-names'
    # the last value of a name counts, at the place of the first
    JSON.parse('{"a":1,"b":{"x":1,"x":[2]},"a":{"y":3},"c":4,"a":5}').to_a.map { |k, v| [k, v.is_a?(Hash) ? v.to_a : v] }.inspect
  when 'large-integers'
    # an Integer of mruby-bigint from 2**63 on
    [JSON.generate([2**62, 2**63 - 1, 2**63, -(2**63), -(2**63) - 1, 2**70]), JSON.generate({ 'id' => 2**64 }),
     (2**64).to_json, JSON.pretty_generate(2**64), JSON.generate({ 2**64 => (2**64).to_s })].join(' ')
  end
Nginx.rputs value
