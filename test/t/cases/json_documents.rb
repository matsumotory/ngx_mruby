# JSON of mrbgems/mruby-json. The script test/html/json_documents.rb has what
# each check does. Config: test/conf/conf.d/142-json-documents.conf (port
# 18394).

t = SimpleTest.new "ngx_mruby test: JSON (test/conf/conf.d/142-json-documents.conf)"

def json_documents(check)
  res = HttpRequest.new.get base(18394) + '/?' + check
  [res.code, res['body']]
end

t.assert('JSON documents', 'an array with more elements than an Array can hold') do
  3.times do
    t.assert_equal [200, '["ArgumentError", "ArgumentError", 131072, [["a", [1, 2.5, "b", nil, true]]]]'], json_documents('long-array')
  end
end

t.assert('JSON documents', 'an object with many names, and with a name more than once') do
  t.assert_equal [200, 'grows with the number of names'], json_documents('many-names')
  t.assert_equal [200, '[["a", 5], ["b", [["x", [2]]]], ["c", 4]]'], json_documents('same-names')
end

t.assert('JSON documents', 'integers of more than 63 bits') do
  t.assert_equal [200, '[4611686018427387904,9223372036854775807,9223372036854775808,-9223372036854775808,' \
                       '-9223372036854775809,1180591620717411303424] {"id":18446744073709551616} ' \
                       '18446744073709551616 18446744073709551616 {"18446744073709551616":"18446744073709551616"}'],
                 json_documents('large-integers')
end

t.report
