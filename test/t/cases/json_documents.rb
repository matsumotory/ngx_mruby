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

t.report
