# A second Nginx::Async operation (sub_request or sleep) from the fiber that the
# post handler of a subrequest resumed raises a RuntimeError the handler can
# rescue, so the request finishes cleanly. A single subrequest still runs and
# reads its response.
# Config: test/conf/conf.d/85-async-nested-reentry.conf (port 18210).
#
# Before the fix the handlers do not finish the request cleanly.
t = SimpleTest.new "ngx_mruby test: a nested Nginx::Async operation raises"

def nested_reentry(path)
  res = HttpRequest.new.get base(18210) + path
  [res['code'], res['body']]
end

[
  ['/nested_after_upstream', 'a second sub_request after a sub_request to an upstream'],
  ['/nested_in_content', 'a second sub_request in a content handler'],
  ['/sleep_after_sub_request', 'Nginx::Async.sleep after a sub_request'],
].each do |path, what|
  t.assert('async nested reentry', "#{what} raises a RuntimeError the handler rescues") do
    code, body = nested_reentry(path)
    t.assert_equal 200, code
    t.assert_equal 'raised:RuntimeError', body
  end
end

t.assert('async nested reentry', 'a single sub_request is unaffected') do
  code, body = nested_reentry('/single')
  t.assert_equal 200, code
  t.assert_equal 'ok:200', body
end

t.report
