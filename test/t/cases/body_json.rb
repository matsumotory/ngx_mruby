# Nginx::Request#body_json (docs/proposals/archive/json-body-read.md).
# Config: test/conf/conf.d/99-body-json.conf (port 18207), whose locations
# run test/html/body_json.rb: one line for each path of the request header
# X-Paths, "<class>:<value>" with a String in hex, or
# "<exception class>:<message>".

require 'digest'

t = SimpleTest.new "ngx_mruby test: Nginx::Request#body_json"

BODY_JSON_PORT = 18207

# POSTs body to location with the paths; returns [status, lines].
def body_json(location, body, paths, headers = {})
  h = { 'X-Paths' => JSON.generate(paths), 'Content-Type' => 'application/json' }.merge(headers)
  res = HttpRequest.new.post(base(BODY_JSON_PORT) + location, body, h)
  [res['code'], res['body'].to_s.split("\n")]
end

# The line of a String value.
def json_s(str)
  "String:#{str.b.unpack1('H*')}"
end

def json_invalid(message, offset)
  "Nginx::JSONError:the request body is not valid JSON: #{message} at byte #{offset}"
end

# Valid JSON that body_json cannot return or decode.
def json_limit(message, offset)
  "Nginx::JSONError:body_json cannot return the value: #{message} at byte #{offset}"
end

def json_repeated(name)
  "Nginx::JSONError:the name \"#{name}\" appears more than once in its object"
end

PATH_BODY = '{"model":"m","metadata":{"user_id":"u1","a.b":"dot"},' \
            '"messages":[{"role":"user","content":"hi"},{"role":"assistant"}],"n":{"0":"zero"}}'

t.assert('body_json', 'a path of names and indexes') do
  code, lines = body_json('/read', PATH_BODY,
                          [['model'], ['metadata', 'user_id'], ['metadata', 'a.b'], ['metadata.user_id'],
                           ['messages', 1, 'role'], ['messages', 0, 'content'], ['messages', 5], ['n', '0'],
                           ['n', 0], ['messages', '0'], ['model', 'x'], ['missing'], ['messages', 1, 'content']])
  t.assert_equal 200, code
  t.assert_equal [json_s('m'), json_s('u1'), json_s('dot'), 'NilClass:nil',
                  json_s('assistant'), json_s('hi'), 'NilClass:nil', json_s('zero'),
                  'NilClass:nil', 'NilClass:nil', 'NilClass:nil', 'NilClass:nil', 'NilClass:nil'], lines
end

TYPES_BODY = '{"s":"x","i":42,"neg":-7,"zero":-0,"big":123456789012345678901234567890,' \
             '"min":-9223372036854775808,"min_more":-92233720368547758080,"min_123":-9223372036854775808123,' \
             '"under":-9223372036854775809,"over":9223372036854775808,"f":1.5,"e":1e3,"ne":-2.5E-1,' \
             '"t":true,"fa":false,"nu":null,"a":[1,"two",[3],{"k":null}],"o":{"x":{"y":[]}},"ea":[],"eo":{}}'

t.assert('body_json', 'the value of each JSON type') do
  code, lines = body_json('/read', TYPES_BODY,
                          %w[s i neg zero big min min_more min_123 under over f e ne t fa nu].map { |k| [k] } +
                          [['a'], ['o'], ['ea'], ['eo'], ['a', 3, 'k'], ['o', 'x', 'y']])
  t.assert_equal 200, code
  t.assert_equal [json_s('x'), 'Integer:42', 'Integer:-7', 'Integer:0', 'Integer:123456789012345678901234567890',
                  'Integer:-9223372036854775808', 'Integer:-92233720368547758080',
                  'Integer:-9223372036854775808123', 'Integer:-9223372036854775809', 'Integer:9223372036854775808',
                  'Float:1.5', 'Float:1000.0', 'Float:-0.25', 'TrueClass:true', 'FalseClass:false', 'NilClass:nil',
                  'Array:[1, "two", [3], {"k" => nil}]', 'Hash:{"x" => {"y" => []}}', 'Array:[]', 'Hash:{}',
                  'NilClass:nil', 'Array:[]'], lines
end

t.assert('body_json', 'escapes and UTF-8 in strings and names') do
  body = '{"esc":"\\"\\\\\\/\\b\\f\\n\\r\\t","u":"\\u00e9\\u65e5","pair":"\\ud83d\\ude00","nul":"a\\u0000b",' \
         '"raw":"日本語 é","mod\\u0065l":"escaped name","lone":"\\ud800","del":"' + "\x7f" + '"}'
  code, lines = body_json('/read', body, [['esc'], ['u'], ['pair'], ['nul'], ['raw'], ['model'], ['del'], ['lone']])
  t.assert_equal 200, code
  t.assert_equal [json_s("\"\\/\b\f\n\r\t"), json_s('é日'), json_s('😀'), json_s("a\0b"), json_s('日本語 é'),
                  json_s('escaped name'), json_s("\x7f"),
                  json_limit('a lone surrogate escape in a string', body.index('\\ud800'))], lines

  # in a name of the top-level object, which the first call decodes for every path
  _, lines = body_json('/read', '{"\\udc00":1,"model":"m"}', [['model'], ['model']])
  t.assert_equal [json_limit('a lone surrogate escape in a string', 2)] * 2, lines
end

t.assert('body_json', 'a name that appears twice in an object of the path') do
  code, lines = body_json('/read', '{"model":"a","x":1,"model":"b"}', [['model'], ['x']])
  t.assert_equal 200, code
  t.assert_equal [json_repeated('model'), 'Integer:1'], lines

  # the same name written with an escape
  _, lines = body_json('/read', '{"model":"a","mod\\u0065l":"b"}', [['model']])
  t.assert_equal [json_repeated('model')], lines

  # in a nested object of the path, and in an object that body_json returns
  _, lines = body_json('/read', '{"params":{"name":"a","name":"b"},"id":1}', [['params', 'name'], ['params'], ['id']])
  t.assert_equal [json_repeated('name'),
                  json_limit('a repeated name in an object', 22), 'Integer:1'], lines

  # a name that the path does not take may repeat
  _, lines = body_json('/read', '{"model":"a","x":1,"x":2}', [['model']])
  t.assert_equal [json_s('a')], lines
end

t.assert('body_json', 'a body that is not valid JSON') do
  [
    ['{"model":"a"', json_invalid('unexpected end of the body', 12)],
    ['{"model":"a",}', json_invalid('an unexpected character', 13)],
    ['{"model":}', json_invalid('an unexpected character', 9)],
    ['{model:"a"}', json_invalid('an unexpected character', 1)],
    ["{'model':'a'}", json_invalid('an unexpected character', 1)],
    ['{"model":"a"} x', json_invalid('data after the JSON value', 14)],
    ['{"model":"a"}{}', json_invalid('data after the JSON value', 13)],
    ['[1,2', json_invalid('unexpected end of the body', 4)],
    ['[1,]', json_invalid('an unexpected character', 3)],
    ['{"a":01}', json_invalid('an unexpected character', 6)],
    ['{"a":1.}', json_invalid('an invalid number', 5)],
    ['{"a":-}', json_invalid('an invalid number', 5)],
    ['{"a":1e}', json_invalid('an invalid number', 5)],
    ['{"a":+1}', json_invalid('an unexpected character', 5)],
    ['{"a":tru}', json_invalid('an unexpected character', 5)],
    ['{"a":NaN}', json_invalid('an unexpected character', 5)],
    ["{\"a\":\"\x01\"}", json_invalid('a control character in a string', 6)],
    ["{\"a\":\"x\ny\"}", json_invalid('a control character in a string', 7)],
    ['{"a":"\\q"}', json_invalid('an invalid escape in a string', 6)],
    ['{"a":"\\u12"}', json_invalid('an invalid \\u escape in a string', 6)],
    ["{\"a\":\"\xff\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"a\":\"\xc0\xaf\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"a\":\"\xe0\x80\xaf\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"a\":\"\xed\xa0\x80\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"a\":\"\xf4\x90\x80\x80\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"a\":\"\xe6\x97\"}", json_invalid('invalid UTF-8 in a string', 6)],
    ["{\"\xff\":1}", json_invalid('invalid UTF-8 in a string', 2)],
    ["\xef\xbb\xbf{}", json_invalid('an unexpected character', 0)],
    ['{"model":"abc', json_invalid('unexpected end of the body', 13)],
    ['{"model":"abc\\', json_invalid('unexpected end of the body', 14)],
    ['{"model":"\\u00', json_invalid('an invalid \\u escape in a string', 10)],
    ['   ', json_invalid('no JSON value in the request body', 3)]
  ].each do |body, expected|
    code, lines = body_json('/read', body, [['model']])
    t.assert_equal [200, [expected]], [code, lines], body.inspect
  end
end

t.assert('body_json', 'arrays and objects nested up to 100 deep') do
  _, lines = body_json('/read', '{"a":' + '[' * 99 + ']' * 99 + '}', [['a']])
  t.assert_equal ['Array:' + '[' * 99 + ']' * 99], lines
  _, lines = body_json('/read', '{"a":' + '[' * 100 + ']' * 100 + '}', [['model']])
  t.assert_equal [json_invalid('arrays and objects nested more than 100 deep', 104)], lines
  _, lines = body_json('/read', '[' * 100_000, [[0]])
  t.assert_equal [json_invalid('arrays and objects nested more than 100 deep', 100)], lines
  _, lines = body_json('/read', '{"a":' + '{"b":' * 200, [['a']])
  t.assert_equal [json_invalid('arrays and objects nested more than 100 deep', 500)], lines
end

t.assert('body_json', 'numbers that body_json returns are at most 1024 bytes long') do
  long = '1' * 1025
  _, lines = body_json('/read', "{\"n\":#{long},\"m\":#{'1' * 1024},\"x\":\"y\"}", [['n'], ['m'], ['x']])
  t.assert_equal [json_limit('a number of more than 1024 bytes', 5),
                  "Integer:#{'1' * 1024}", json_s('y')], lines
  _, lines = body_json('/read', '{"f":1e400,"g":-1e400}', [['f'], ['g']])
  t.assert_equal ['Float:Infinity', 'Float:-Infinity'], lines
end

t.assert('body_json', 'an empty body, no body, white space and any Content-Type') do
  _, lines = body_json('/read', '', [['model']])
  t.assert_equal [json_invalid('no JSON value in the request body', 0)], lines
  res = HttpRequest.new.get(base(BODY_JSON_PORT) + '/read', nil, 'X-Paths' => '[["model"]]')
  t.assert_equal json_invalid('no JSON value in the request body', 0), res['body']
  _, lines = body_json('/read', " \r\n\t{ \"model\" :\r\n \"a\" ,\t\"n\" : [ 1 , 2 ] }\n ", [['model'], ['n', 1]])
  t.assert_equal [json_s('a'), 'Integer:2'], lines
  _, lines = body_json('/read', '{"model":"a"}', [['model']], 'Content-Type' => 'text/plain')
  t.assert_equal [json_s('a')], lines
end

t.assert('body_json', 'a top-level value that is not an object') do
  _, lines = body_json('/read', '[{"model":"a"},2]', [[0, 'model'], ['model'], [1]])
  t.assert_equal [json_s('a'), 'NilClass:nil', 'Integer:2'], lines
  _, lines = body_json('/read', '"x"', [['model'], [0]])
  t.assert_equal ['NilClass:nil', 'NilClass:nil'], lines
end

t.assert('body_json', 'many top-level members and long names') do
  members = (0...70).map { |i| "\"k#{i}\":#{i}" }.join(',')
  _, lines = body_json('/read', "{#{members},\"model\":\"a\"}", [['model'], ['k69'], ['k0']])
  t.assert_equal [json_s('a'), 'Integer:69', 'Integer:0'], lines
  _, lines = body_json('/read', "{#{members},\"model\":\"a\",\"model\":\"b\"}", [['model']])
  t.assert_equal [json_repeated('model')], lines
  name = 'k' * 300
  _, lines = body_json('/read', "{\"#{name}\":1,\"model\":\"a\"}", [[name], ['model'], ['k' * 299]])
  t.assert_equal ['Integer:1', json_s('a'), 'NilClass:nil'], lines
  _, lines = body_json('/read', '{"model":"a"}', [[name]])
  t.assert_equal ['NilClass:nil'], lines
end

t.assert('body_json', 'the arguments of the path') do
  _, lines = body_json('/read', '{"model":"a"}', [[], [-1], [1.5], [nil], [['model']], Array.new(33, 'a')])
  t.assert_equal ['ArgumentError:wrong number of arguments (given 0, expected 1..32)',
                  'ArgumentError:Nginx::Request#body_json: an index of the path is 0 or more, not -1',
                  'TypeError:Nginx::Request#body_json: an element of the path is a String, a Symbol or an Integer, not Float',
                  'TypeError:Nginx::Request#body_json: an element of the path is a String, a Symbol or an Integer, not NilClass',
                  'TypeError:Nginx::Request#body_json: an element of the path is a String, a Symbol or an Integer, not Array',
                  'ArgumentError:wrong number of arguments (given 33, expected 1..32)'], lines
end

t.assert('body_json', 'a location that does not read the body') do
  _, lines = body_json('/unread', '{"model":"a"}', [['model']])
  t.assert_equal ['RuntimeError:Nginx::Request#body_json: the request body has not been read ' \
                  '(mruby_enable_read_request_body on reads it)'], lines
end

# A Messages request whose content crosses the 64 KB reads of the temporary
# file, with escapes and UTF-8 sequences at every offset of a read.
FILE_CONTENT = ('é\n日"x\\' * 20_000).force_encoding('UTF-8')
FILE_BODY = JSON.generate('messages' => [{ 'role' => 'user', 'content' => FILE_CONTENT }], 'model' => 'mock-a',
                          'max_tokens' => 1024)

t.assert('body_json', 'a body in a temporary file') do
  code, lines = body_json('/read_file', FILE_BODY, [['model'], ['max_tokens'], ['messages', 0, 'content'], ['stream']])
  t.assert_equal 200, code
  t.assert_equal ['file', json_s('mock-a'), 'Integer:1024', json_s(FILE_CONTENT), 'NilClass:nil'], lines
  code, lines = body_json('/read', FILE_BODY, [['model'], ['messages', 0, 'content']])
  t.assert_equal [200, [json_s('mock-a'), json_s(FILE_CONTENT)]], [code, lines]
  code, lines = body_json('/read_file', FILE_BODY[0..-2], [['model']])
  t.assert_equal [200, ['file', json_invalid('unexpected end of the body', FILE_BODY.bytesize - 1)]], [code, lines]
end

# reject_case_variants: true refuses a name of an object of the path that
# differs only in case from the name that the path takes there, at the top of
# the body, where the names are recorded once, and below it.
def json_variant(name)
  "Nginx::JSONError:the name \"#{name}\" appears in another case in its object"
end

t.assert('body_json', 'reject_case_variants: true refuses another case of a name of the path') do
  body = '{"model":"a","Model":"b","ma\\u017fk":1,"maX":2,"p":{"name":"x","NAME":"y","only":{"Tenant":"t"},"\\u212aey":3}}'
  paths = [['model'], ['mask'], ['max'], ['p', 'name'], ['p', 'only', 'tenant'], ['p', 'key'], ['p', 'other'], ['Model'],
           ['p', 'only', 'Tenant'], ['P', 'x']]
  code, lines = body_json('/read', body, paths, 'X-Reject-Variants' => '1')
  t.assert_equal 200, code
  t.assert_equal [json_variant('model'), json_variant('mask'), json_variant('max'), json_variant('name'), json_variant('tenant'),
                  json_variant('key'), 'NilClass:nil', json_variant('Model'), json_s('t'), json_variant('P')], lines
  # without the option, the names are compared as they are
  _, lines = body_json('/read', body, paths)
  t.assert_equal [json_s('a'), 'NilClass:nil', 'NilClass:nil', json_s('x'), 'NilClass:nil', 'NilClass:nil', 'NilClass:nil',
                  json_s('b'), json_s('t'), 'NilClass:nil'], lines
end

t.assert('body_json', 'reject_case_variants: true refuses a name that continues the name of the path after a NUL, and other forms of i') do
  [
    ['{"model":"a","model\\u0000":"b"}', ['model']],
    ['{"MODEL\\u0000x":"b"}', ['model']],
    ["{\"model\\u0000#{'x' * 300}\":\"b\",\"model\":\"a\"}", ['model']],
    ["{\"p\":{\"name\\u0000#{'x' * 300}\":1}}", %w[p name]],
    ["{\"p\":{\"l\u0131st\":1,\"list\":2}}", %w[p list]],
    ["{\"L\u0130ST\":1}", ['list']],
  ].each do |body, path|
    code, lines = body_json('/read', body, [path], 'X-Reject-Variants' => '1')
    t.assert_equal [body, 200, [json_variant(path.last)]], [body, code, lines]
  end
  body = '{"model":"a","\\u0000model":1,"mode\\u0000l":2,"nodel":3}'
  t.assert_equal [200, [json_s('a')]], body_json('/read', body, [['model']], 'X-Reject-Variants' => '1')
  # without the option, the names are compared as they are
  t.assert_equal [200, [json_s('a')]], body_json('/read', '{"model":"a","model\\u0000":"b"}', [['model']])
end

t.assert('body_json', 'reject_case_variants: true with more names, and longer ones, than the record of the top names has') do
  many = (0...70).map { |i| "\"k#{i}\":#{i}" }.join(',')
  long = 'n' * 300
  [
    ["{#{many},\"model\":\"a\"}", json_s('a')],
    ["{#{many},\"model\":\"a\",\"MODEL\":\"b\"}", json_variant('model')],
    ["{\"#{long}\":1,\"model\":\"a\"}", json_s('a')],
    ["{\"#{long}\":1,\"model\":\"a\",\"modeL\":\"b\"}", json_variant('model')],
    ['{"model":"a","model":"b","MODEL":"c"}', json_variant('model')],
    ['{"model":"a","models":"b","mode":"c","xmodel":"d","ModelS":"e"}', json_s('a')],
  ].each do |body, line|
    code, lines = body_json('/read', body, [['model']], 'X-Reject-Variants' => '1')
    t.assert_equal [200, [line]], [code, lines]
  end
end

t.assert('body_json', 'reject_case_variants: true compares a name of more than 256 bytes with its own bytes') do
  # the names before the long one have the bytes "MODEL" and a NUL together
  members = "\"xxxxL\\u0000\":1,\"MODE\":2,\"#{'n' * 300}\":3,\"model\":\"a\""
  t.assert_equal [200, [json_s('a')]], body_json('/read', "{#{members}}", [['model']], 'X-Reject-Variants' => '1')
  t.assert_equal [200, [json_s('a')]], body_json('/read', "{\"p\":{#{members}}}", [%w[p model]], 'X-Reject-Variants' => '1')
end

# Bodies above the 10 MiB of a Ruby String (MRB_STR_LENGTH_MAX), up to the
# 32 MB of a Messages request.
def body_json_large(size)
  head = '{"messages":[{"role":"user","content":"'
  tail = '"}],"model":"mock-large","max_tokens":1}'
  head + 'x' * (size - head.bytesize - tail.bytesize) + tail
end

t.assert('body_json', 'a body of 12 MB in memory and of 32 MB in a temporary file') do
  body = body_json_large(12_000_000)
  code, lines = body_json('/read', body, [['model'], ['max_tokens'], ['messages', 0, 'role']])
  t.assert_equal [200, [json_s('mock-large'), 'Integer:1', json_s('user')]], [code, lines]
  _, lines = body_json('/read', body, [['messages', 0, 'content']])
  t.assert_equal 1, lines.size
  t.assert_true lines[0].start_with?('ArgumentError:'), lines[0][0, 200]
  body = body_json_large(32_000_000)
  code, lines = body_json('/read_file', body, [['model'], ['max_tokens']])
  t.assert_equal [200, ['file', json_s('mock-large'), 'Integer:1']], [code, lines]
end

# The answer of test/html/json_max_values.rb for the member "a" of the body.
def json_values(location, body, max_values = nil)
  h = { 'Content-Type' => 'application/json' }
  h['X-Max-Values'] = JSON.generate([max_values]) unless max_values.nil?
  res = HttpRequest.new.post(base(BODY_JSON_PORT) + location, body, h)
  [res['code'], res['body'].to_s]
end

# The number of the values that a call makes when max_values: is not given.
MAX_VALUES = 524_288

# An array that is count values with itself: arrays of up to 100,000 zeros.
def json_zeros(count)
  left = count - 1
  parts = []
  while left.positive?
    zeros = [left - 1, 100_000].min
    parts << "[#{'0,' * (zeros - 1)}0]"
    left -= zeros + 1
  end
  "[#{parts.join(',')}]"
end

VALUES_LIMIT = 'cannot return the value: more values than max_values at byte'

t.assert('body_json', 'body_json makes up to 524,288 values, and max_values: gives another number') do
  t.assert_equal [200, 'Array:6'], json_values('/values', "{\"a\":#{json_zeros(MAX_VALUES)}}")
  more = "{\"a\":#{json_zeros(MAX_VALUES + 1)},\"model\":\"m\"}"
  t.assert_equal [200, "Nginx::JSONError:body_json #{VALUES_LIMIT} #{more.rindex('0')}"], json_values('/values', more)
  t.assert_equal [200, 'Array:6'], json_values('/values', more, MAX_VALUES + 1)
  # what the method only checks does not count
  t.assert_equal [200, [json_s('m'), 'Integer:0']], body_json('/read', more, [['model'], ['a', 5, 24_281]])
end

t.assert('body_json', 'a text of 1 MiB has no more values than a call makes') do
  # two bytes for each value: the most that a text can have
  text = ' ' + json_zeros(MAX_VALUES)
  t.assert_equal 1_048_576, text.bytesize
  t.assert_equal [200, 'Array:6'], json_values('/values_text', text)
end

t.assert('body_json', 'max_values: counts each value and each name of an object') do
  # the array, 1, the object, its name, 2, "x", nil, true, 1.5 and the empty array
  body = '{"a":[1,{"b":2},"x",null,true,1.5,[]],"c":[1,2,3]}'
  t.assert_equal [200, 'Array:7'], json_values('/values', body, 10)
  t.assert_equal [200, "Nginx::JSONError:body_json #{VALUES_LIMIT} #{body.index('[]')}"], json_values('/values', body, 9)
  t.assert_equal [200, "Nginx::JSONError:body_json #{VALUES_LIMIT} #{body.index('"b"')}"], json_values('/values', body, 3)
  t.assert_equal [200, "Nginx::JSONError:body_json #{VALUES_LIMIT} #{body.index('2}')}"], json_values('/values', body, 4)
  t.assert_equal [200, 'String:x'], json_values('/values', '{"a":"x"}', 1)
  t.assert_equal [200, 'NilClass:'], json_values('/values', '{"b":[1,2]}', 1)
end

t.assert('body_json', 'max_values: is an Integer of 1 or more') do
  [[0, 'ArgumentError:max_values is 1 or more, not 0'], [-1, 'ArgumentError:max_values is 1 or more, not -1'],
   ['5', 'TypeError:max_values is an Integer, not String'], [1.5, 'TypeError:max_values is an Integer, not Float'],
   [false, 'TypeError:max_values is an Integer, not FalseClass']].each do |value, line|
    t.assert_equal [200, line], json_values('/values', '{"a":1}', value)
  end
end

t.assert('body_json', 'Nginx::Filter::Event#json and Nginx::Filter::Body#json make as many') do
  most = "{\"a\":#{json_zeros(MAX_VALUES)}}"
  more = "{\"a\":#{json_zeros(MAX_VALUES + 1)}}"
  { '/values_event' => ['data: ', "\n\n"], '/values_reader' => ['', ''] }.each do |location, (head, tail)|
    t.assert_equal [200, "#{head}Array:6#{tail}"], json_values(location, most)
    t.assert_equal [200, "#{head}Nginx::JSONError:json #{VALUES_LIMIT} #{more.rindex('0')}#{tail}"], json_values(location, more)
    t.assert_equal [200, "#{head}Array:6#{tail}"], json_values(location, more, MAX_VALUES + 1)
    t.assert_equal [200, "#{head}Nginx::JSONError:json #{VALUES_LIMIT} 8#{tail}"], json_values(location, '{"a":[1,2]}', 2)
  end
end

t.assert('body_json', 'the methods that Nginx::MCP reads with make as many') do
  half = json_zeros(MAX_VALUES / 2)
  t.assert_equal [200, 'String:[3, 3]'], json_values('/values_members', "{\"a\":#{half},\"b\":#{half}}")
  body = "{\"a\":#{half},\"b\":#{json_zeros(MAX_VALUES / 2 + 1)}}"
  t.assert_equal [200, "Nginx::JSONError:body_json #{VALUES_LIMIT} #{body.rindex('0')}"], json_values('/values_members', body)
  body = json_zeros(MAX_VALUES + 1)
  t.assert_equal [200, "Nginx::JSONError:read_json #{VALUES_LIMIT} #{body.rindex('0')}"], json_values('/values_text', body)
end

# A Messages request of the largest size, with images in Base64: few values.
t.assert('body_json', 'a body of images in Base64, whose messages body_json returns') do
  images = Array.new(5) do
    { 'type' => 'image', 'source' => { 'type' => 'base64', 'media_type' => 'image/png', 'data' => 'iVBORw0K' * 800_000 } }
  end
  messages = [{ 'role' => 'user', 'content' => images }]
  body = JSON.generate('model' => 'mock-a', 'a' => messages)
  t.assert_true body.bytesize > 32_000_000
  t.assert_equal [200, 'Array:1'], json_values('/values', body)
  t.assert_equal [200, 'Array:1'], json_values('/values', body, 61)
end

t.assert('body_json', 'an access handler routes by model and proxy_pass sends the body from the file') do
  [
    [FILE_BODY, 200, "mock-a #{Digest::SHA256.hexdigest(FILE_BODY)}"],
    [FILE_BODY.sub('"model":"mock-a"', '"model":"mock-a","model":"other"'), 400, nil],
    [FILE_BODY[0..-2], 400, nil],
    [FILE_BODY.sub('"model":"mock-a"', '"model":"other"'), 403, nil]
  ].each do |body, status, answer|
    res = HttpRequest.new.post(base(BODY_JSON_PORT) + '/route', body, 'Content-Type' => 'application/json')
    t.assert_equal status, res['code']
    t.assert_equal answer, res['body'] if answer
  end
end

t.report
