# Nginx.redirect with a local URI in the handlers of the phases: the other
# location answers the request, with its access control and one response, and
# the next request on the connection is answered too.
# Config: test/conf/conf.d/150-redirect-later-access.conf (ports 18335 and
# 18336).

t = SimpleTest.new "ngx_mruby test: the location that Nginx.redirect sends a request to decides about it"

# The answers to the requests ("PORT/PATH"), and to a request to /leaf on the
# same connection, as test/t/cases/_redirect_client.rb prints them
def redirect_later_access(requests)
  answers = {}
  `ruby test/t/cases/_redirect_client.rb /leaf #{requests.map { |r| "'#{r}'" }.join(' ')}`.split("\n").each do |line|
    request, answer = line.split("\t", 2)
    answers[request] = answer
  end
  answers
end

def redirect_later_access_answer(status, body)
  "#{status}|#{body}|200 OK|leaf||EOF"
end

# Active connections of the worker, without the one of this request, as in
# test/t/cases/redirect_to_raising_handler.rb
def redirect_later_access_active
  res = HttpRequest.new.get base(18335) + '/status'
  res['body'].split("\n")[0].split(':')[1].strip.to_i - 1
end

# How the request gets to the other location => the requests, without the URI
# of that location
from = {
  'a post_read handler' => '18336/post_read',
  'a server rewrite handler' => '18336/server_rewrite',
  'a rewrite handler' => '18335/rewrite',
  'a rewrite handler that returns Nginx::DECLINED' => '18335/rewrite_declined',
  'a rewrite handler, after Nginx::Async.sleep' => '18335/rewrite_after_sleep',
  'a rewrite handler, after a subrequest' => '18335/rewrite_after_sub_request',
  'an access handler' => '18335/access',
  'an access handler that returns Nginx::DECLINED' => '18335/access_declined',
  'an access handler, after Nginx::Async.sleep' => '18335/access_after_sleep',
  'an access handler, after a subrequest' => '18335/access_after_sub_request',
  'a content handler' => '18335/content',
  'a content handler, after Nginx::Async.sleep' => '18335/content_after_sleep',
  'a content handler, after a subrequest' => '18335/content_after_sub_request',
  'the rewrite handler of a named location' => '18335/named',
}

# The other location => its answer
refused = redirect_later_access_answer('403 Forbidden', 'a page')
refusing = {
  'refused' => refused,        # auth_request
  'access_handler' => refused, # an mruby access handler that waits
  'denied' => refused,         # deny
}
answering = {
  'allowed' => redirect_later_access_answer('200 OK', 'upstream'), # auth_request
  'sleep' => redirect_later_access_answer('200 OK', 'slept'),      # a content handler that waits
  'plain' => redirect_later_access_answer('200 OK', 'plain'),
}

# server on 18336 => its locations for the redirect
local = ['refused', 'allowed', 'sleep', 'plain']

active = redirect_later_access_active

[refusing, answering].each do |targets|
  expected = {}
  from.each do |name, request|
    targets.each do |target, answer|
      prefix = request.start_with?('18336') ? '/local/' : '/target/'
      next if prefix == '/local/' && !local.include?(target)

      expected["#{request}?to=#{prefix}#{target}"] = ["#{name} to #{target}", answer]
    end
  end

  HttpRequest.new.get(base(18336) + '/count')
  answers = redirect_later_access(expected.keys)
  expected.each do |request, (name, answer)|
    t.assert('redirect', name) do
      t.assert_equal answer, answers[request]
    end
  end

  # A location that refuses a request does not send it to its upstream
  t.assert('redirect', "the requests that the upstream got (#{targets.keys.join(', ')})") do
    hits = targets.include?('allowed') ? from.size : 0
    t.assert_equal hits.to_s, HttpRequest.new.get(base(18336) + '/count')['body']
  end
end

after = {
  '/access?to=/target/no_status' => ['to an access handler that sets no status', 'content'],
  '/after_status?to=/target/plain' => ['a status before the call', 'plain'],
  '/after_status?to=/target/no_status' => ['a status before the call, to an access handler that sets none', 'content'],
  '/after_output_and_status?to=/target/plain' => ['output and a status before the call', 'plain'],
  '/after_output_and_status?to=/target/no_status' => ['output and a status before the call, to an access handler that sets none', 'content'],
  '/after_status_and_sleep?to=/target/plain' => ['a status and Nginx::Async.sleep before the call', 'plain'],
  '/after_status_and_sleep?to=/target/no_status' => ['a status and Nginx::Async.sleep before the call, to an access handler that sets none', 'content'],
  '/then_output?to=/target/plain' => ['output before and after the call', 'plain'],
  '/then_output?to=/target/sleep' => ['output before and after the call, to a handler that waits', 'slept'],
  '/then_status?to=/target/plain' => ['a status after the call', 'plain'],
  '/then_status?to=/target/allowed' => ['a status after the call, to an auth_request', 'upstream'],
  '/then_exception?to=/target/plain' => ['an exception after the call', 'plain'],
  '/then_exception?to=/target/allowed' => ['an exception after the call, to an auth_request', 'upstream'],
  '/then_sleep?to=/target/plain' => ['Nginx::Async.sleep after the call', 'plain'],
  '/then_sleep?to=/target/allowed' => ['Nginx::Async.sleep after the call, to an auth_request', 'upstream'],
  '/then_sub_request?to=/target/plain' => ['a subrequest after the call', 'plain'],
  '/then_sub_request?to=/target/allowed' => ['a subrequest after the call, to an auth_request', 'upstream'],
  '/access_then_sub_request?to=/target/plain' => ['a subrequest and an exception after the call', 'plain'],
  '/then_yield?to=/target/plain' => ['Fiber.yield after the call', 'plain'],
  '/then_yield?to=/target/allowed' => ['Fiber.yield after the call, to an auth_request', 'upstream'],
  '/content_then_yield?to=/target/plain' => ['Fiber.yield after the call in a content handler', 'plain'],
  '/after_sleep_then_yield?to=/target/plain' => ['Nginx::Async.sleep before, and Fiber.yield after the call', 'plain'],
  '/after_sub_request_then_yield?to=/target/plain' => ['a subrequest before, and Fiber.yield after the call', 'plain'],
  '/then_redirect?to=/target/plain' => ['two more redirects after the call', 'plain'],
  '/then_redirect?to=/target/allowed' => ['two more redirects after the call, to an auth_request', 'upstream'],
  '/then_args' => ['a change of the arguments after the call', 'args: at the call'],
  '/sub_request' => ['the content handler of a subrequest', 'got:200:slept'],
}
answers = redirect_later_access(after.keys.map { |path| "18335#{path}" })
after.each do |path, (name, body)|
  t.assert('redirect', "the other location answers: #{name}") do
    t.assert_equal redirect_later_access_answer('200 OK', body), answers["18335#{path}"]
  end
end

t.assert('redirect', 'no connection stays open') do
  t.assert_true redirect_later_access_active <= active, "active connections before the cases: #{active}"
end

t.report
