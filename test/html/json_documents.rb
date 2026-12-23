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
  end
Nginx.rputs value
