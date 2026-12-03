# A second Nginx::Async operation (sub_request or sleep) from a handler after a
# subrequest resumed it runs on next (v3), and the handler answers with what
# both operations gave. 2.7.18 raises a RuntimeError there instead (the case of
# the same name on master). A single subrequest runs and reads its response.
# Config: test/conf/conf.d/85-async-nested-reentry.conf (port 18210).
t = SimpleTest.new "ngx_mruby test: a nested Nginx::Async operation runs"

def nested_reentry(path)
  res = HttpRequest.new.get base(18210) + path
  [res['code'], res['body']]
end

[
  ['/nested_after_upstream', 'backend,200:leaf', 'a second sub_request after a sub_request to an upstream'],
  ['/nested_in_content', 'leaf,backend', 'a second sub_request in a content handler'],
  ['/sleep_after_sub_request', 'slept:leaf', 'Nginx::Async.sleep after a sub_request'],
].each do |path, expected, what|
  t.assert('async nested reentry', "#{what} runs, and the handler answers after it") do
    code, body = nested_reentry(path)
    t.assert_equal 200, code
    t.assert_equal expected, body
  end
end

t.assert('async nested reentry', 'a single sub_request is unaffected') do
  code, body = nested_reentry('/single')
  t.assert_equal 200, code
  t.assert_equal 'ok:200', body
end

t.report
