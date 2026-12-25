# Nginx.redirect with a local URI in an mruby_set handler: the other location
# answers the request, with its access control and one response, also when a
# "return" or a "rewrite" follows mruby_set, and the next request on the
# connection is answered too.
# Config: test/conf/conf.d/151-redirect-from-set.conf (ports 18337 and 18338).

t = SimpleTest.new "ngx_mruby test: the location that Nginx.redirect of an mruby_set handler sends a request to answers it"

# The answers to the requests ("PORT/PATH"), and to a request to /leaf on the
# same connection, as test/t/cases/_redirect_client.rb prints them
def redirect_from_set(requests)
  answers = {}
  `ruby test/t/cases/_redirect_client.rb /leaf #{requests.map { |r| "'#{r}'" }.join(' ')}`.split("\n").each do |line|
    request, answer = line.split("\t", 2)
    answers[request] = answer
  end
  answers
end

def redirect_from_set_answer(status, body)
  "#{status}|#{body}|200 OK|leaf||EOF"
end

# Active connections of the worker, without the one of this request, as in
# test/t/cases/redirect_to_raising_handler.rb
def redirect_from_set_active
  res = HttpRequest.new.get base(18337) + '/status'
  res['body'].split("\n")[0].split(':')[1].strip.to_i - 1
end

def redirect_from_set_log_path
  File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
end

from = {
  'nothing_after' => 'mruby_set',
  'return_after' => 'mruby_set before a return',
  'rewrite_after' => 'mruby_set before a rewrite',
  'proxy_after' => 'mruby_set in a location with proxy_pass',
  'access_after' => 'mruby_set in a location with an access and a content handler',
  'in_if' => 'mruby_set in an if',
  'after_sleep' => 'mruby_set, after Nginx::Async.sleep',
  'after_another_that_sleeps' => 'mruby_set, after another one that sleeps',
  'without_a_value' => 'mruby_set without a value',
  'then_exception' => 'mruby_set that raises after the call',
  'then_sleep' => 'mruby_set that sleeps after the call, before a return',
  'then_sleep_in_if' => 'mruby_set that sleeps after the call, in an if with a return',
  'then_sub_request' => 'mruby_set that starts a subrequest after the call',
  'then_sub_request_before_return' => 'mruby_set that starts a subrequest after the call, before a return',
  'then_rescued_waits' => 'mruby_set that rescues the exceptions of waits after the call',
  'after_sleep_then_sleep' => 'mruby_set that sleeps before and after the call',
  'then_yield' => 'mruby_set that yields after the call',
}

refused = redirect_from_set_answer('403 Forbidden', 'a page')
refusing = {
  'refused' => refused,        # auth_request
  'access_handler' => refused, # an mruby access handler that waits
  'denied' => refused,         # deny
}
answering = {
  'allowed' => redirect_from_set_answer('200 OK', 'upstream'), # auth_request
  'sleep' => redirect_from_set_answer('200 OK', 'slept'),      # a content handler that waits
  'plain' => redirect_from_set_answer('200 OK', 'plain'),
}

active = redirect_from_set_active

[refusing, answering].each do |targets|
  expected = {}
  from.each do |path, name|
    targets.each { |target, answer| expected["18337/#{path}?to=/target/#{target}"] = ["#{name} to #{target}", answer] }
  end

  HttpRequest.new.get(base(18338) + '/count')
  answers = redirect_from_set(expected.keys)
  expected.each do |request, (name, answer)|
    t.assert('redirect from mruby_set', name) do
      t.assert_equal answer, answers[request]
    end
  end

  # Neither the location with mruby_set nor one that refuses a request sends
  # it to the upstream
  t.assert('redirect from mruby_set', "the requests that the upstream got (#{targets.keys.join(', ')})") do
    hits = targets.include?('allowed') ? from.size : 0
    t.assert_equal hits.to_s, HttpRequest.new.get(base(18338) + '/count')['body']
  end
end

t.assert('redirect from mruby_set', 'mruby_set of a server') do
  HttpRequest.new.get(base(18338) + '/count')
  t.assert_equal redirect_from_set_answer('200 OK', '0'), redirect_from_set(['18338/server_set'])['18338/server_set']
end

t.assert('redirect from mruby_set', 'without the call, the directives after mruby_set run') do
  t.assert_equal redirect_from_set_answer('200 OK', 'no redirect: value'),
                 redirect_from_set(['18337/no_redirect'])['18337/no_redirect']
end

t.assert('redirect from mruby_set', 'after a subrequest, for which nginx does not wait, the call raises') do
  offset = File.size(redirect_from_set_log_path)
  request = '18337/after_sub_request?to=/target/plain'
  t.assert_equal redirect_from_set_answer('200 OK', 'upstream'), redirect_from_set([request])[request]
  log = File.open(redirect_from_set_log_path) do |f|
    f.seek offset
    f.read
  end
  t.assert_include log, 'redirect_from_set: Nginx.redirect with a local URI is not available in an mruby_set ' \
                        'handler that nginx does not wait for'
end

t.assert('redirect from mruby_set', 'after the call, a wait raises') do
  offset = File.size(redirect_from_set_log_path)
  request = '18337/then_rescued_waits?to=/target/plain'
  t.assert_equal redirect_from_set_answer('200 OK', 'plain'), redirect_from_set([request])[request]
  log = File.open(redirect_from_set_log_path) do |f|
    f.seek offset
    f.read
  end
  %w(Nginx::Async.sleep Nginx::Async::HTTP.sub_request).each do |method|
    t.assert_include log, "redirect_from_set: #{method} is not available in an mruby_set handler after " \
                          'Nginx.redirect with a local URI'
  end
end

t.assert('redirect from mruby_set', 'no connection stays open') do
  t.assert_true redirect_from_set_active <= active, "active connections before the cases: #{active}"
end

t.report
