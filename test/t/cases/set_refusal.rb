# mruby_set code that refuses a request with a call that answers or ends the
# request on v2 and raises a RuntimeError in an mruby_set handler on v3:
# Nginx.redirect to a path, Nginx::Async::HTTP.sub_request, Nginx.rputs and
# Nginx.echo. When the code made such a call and an exception ends it, whichever
# it is, the request gets 500 and does not reach the upstream of its location.
# Code that rescues the exception and ends without one, and code that another
# exception ends without such a call, which leaves the variable empty, do not
# end the request.
# Config: test/conf/conf.d/99-set-refusal.conf (port 18126),
# test/html/set_refusal.rb and test/html/set_refusal_end.rb.

t = SimpleTest.new "ngx_mruby test: mruby_set code that refuses a request"

SET_REFUSAL_MESSAGES = {
  'redirect' => 'Nginx.redirect with a local URI is not available in an mruby_set handler',
  'sub_request' => 'Nginx::Async::HTTP.sub_request is not available in an mruby_set handler',
  'rputs' => 'Nginx.rputs is not available in an mruby_set handler',
  'echo' => 'Nginx.echo is not available in an mruby_set handler',
}

def set_refusal_error_log
  File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
end

# Sends GET path to the server host and returns [status line, headers
# (lower-case names), body, the lines of error.log that the request wrote].
def set_refusal_get(path, host = 'set-refusal.test', header = '')
  offset = File.size(set_refusal_error_log)
  status, raw = tcp_client(18126, "GET #{path} HTTP/1.1\r\nHost: #{host}\r\n#{header}Connection: close\r\n\r\n")
  return [status, {}, raw, []] if status != 'EOF'

  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  headers = {}
  lines[1..-1].to_a.each do |l|
    name, value = l.split(':', 2)
    headers[name.downcase] = value.to_s.strip
  end
  if headers['transfer-encoding'] == 'chunked'
    rest = body.to_s
    body = ''.b
    while (size = rest.to_i(16)) > 0
      rest = rest.split("\r\n", 2)[1]
      body << rest[0, size]
      rest = rest[size + 2..-1].to_s
    end
  end
  errors = File.open(set_refusal_error_log) do |f|
    f.seek(offset)
    f.read.to_s.split("\n")
  end
  [lines[0].to_s, headers, body.to_s, errors]
end

# The lines of an exception that the code did not rescue
def set_refusal_raised(errors)
  errors.select { |l| l.include?('[error]') && l.include?('mrb_run failed') }
end

NGINX_500 = '<title>500 Internal Server Error</title>'

SET_REFUSAL_MESSAGES.each do |call, message|
  [
    ['/guard', 'inline code'],
    ['/file', 'a file that nginx reads for each request'],
    ['/file_cache', 'a file with cache'],
    ['/if', 'a file in an if block'],
    ['/return_after', 'a file before a return'],
    ['/set_before', 'a file whose variable has a value'],
    ['/error_page', 'inline code in the target of error_page'],
    ['/error_page_recursive', 'inline code in the target of error_page with recursive_error_pages'],
    ['/internal_redirect', 'inline code in the target of a redirect of a handler'],
    ['/rewrite_last', 'inline code in the target of rewrite'],
    ['/try_files', 'inline code in the target of try_files'],
  ].each do |path, what|
    t.assert('set refusal', "#{call} without a rescue in #{what} answers 500, and the request does not go on") do
      line, _headers, body, errors = set_refusal_get("#{path}?call=#{call}")
      t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
      t.assert_include body, NGINX_500
      t.assert_not_include body, 'denied'
      raised = set_refusal_raised(errors)
      t.assert_true raised.size >= 1
      t.assert_true raised.all? { |l| l.include?("return 500 HTTP status code to client: error: #<RuntimeError: #{message}>") }
    end
  end

  t.assert('set refusal', "#{call} in the location of a subrequest gives the parent a 500 without the response of the upstream") do
    line, _headers, body, _errors = set_refusal_get("/subrequest?call=#{call}")
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal 'status=500 upstream=false', body
  end

  t.assert('set refusal', "#{call} in the location of auth_request refuses the request with 500") do
    line, _headers, body, _errors = set_refusal_get("/auth_request?call=#{call}")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_include body, NGINX_500
  end

  t.assert('set refusal', "an error_page of the location answers the 500 of #{call}") do
    line, _headers, body, errors = set_refusal_get("/own_page?call=#{call}")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_equal 'page', body
    t.assert_equal 1, set_refusal_raised(errors).size
  end

  t.assert('set refusal', "#{call} while another mruby_set waits answers 500 with an error_page that waits, and the other does not go on") do
    line, _headers, body, errors = set_refusal_get("/other_waits?call=#{call}")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_equal 'page after a wait', body
    t.assert_equal [], errors.select { |l| l.include?('the other went on 42') }
  end

  t.assert('set refusal', "#{call} in the server block answers 500 with the page of error_page") do
    line, _headers, body, _errors = set_refusal_get("/any?call=#{call}", 'set-refusal-server.test')
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_equal 'page', body
  end

  t.assert('set refusal', "#{call} in the server block that refuses the page of error_page as well answers 500") do
    line, _headers, body, errors = set_refusal_get('/any', 'set-refusal-server.test', "X-Call: #{call}\r\n")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_include body, NGINX_500
    t.assert_equal 2, set_refusal_raised(errors).size
  end

  [
    ['raised_again', 'that the code rescues and raises again'],
    ['raised_after_others', 'that the code raises again after another exception'],
    ['ensure', 'that passes an ensure'],
    ['block', 'in a block'],
    ['fiber', 'in a fiber of the code'],
  ].each do |what, title|
    t.assert('set refusal', "the exception of #{call} #{title} answers 500") do
      line, _headers, body, errors = set_refusal_get("/end/#{what}?call=#{call}")
      t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
      t.assert_include body, NGINX_500
      t.assert_equal 1, set_refusal_raised(errors).size
      t.assert_include set_refusal_raised(errors)[0].to_s, message
    end
  end

  # another exception takes the place of that of the call
  [
    ['another', 'the code rescues the exception and another one ends it', 'set refusal: another exception'],
    ['another_in_rescue', 'the rescue of the code raises an exception of its own', message],
    ['another_in_ensure', 'an ensure of the code raises', 'set refusal: in the ensure'],
    ['error_in_ensure', 'an ensure of the code calls a method that does not exist', 'set_refusal_no_method'],
    ['raise_without_argument', 'the rescue of the code logs the exception and calls raise without an argument', 'error: RuntimeError,'],
    ['raise_with_message', 'the rescue of the code raises an exception with its message', "set refusal: #{message}"],
    ['gives_up', 'the code tries the call again and gives up', 'set refusal: given up'],
    ['rescued_then_other', 'the code rescues the exception and an error of its own ends it', 'set_refusal_no_method'],
  ].each do |what, title, logged|
    t.assert('set refusal', "#{call}: the request gets 500 when #{title}") do
      line, _headers, body, errors = set_refusal_get("/end/#{what}?call=#{call}")
      t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
      t.assert_include body, NGINX_500
      t.assert_equal 1, set_refusal_raised(errors).size
      t.assert_include set_refusal_raised(errors)[0].to_s, logged
    end
  end

  t.assert('set refusal', "Nginx.rputs before #{call} answers 500") do
    line, _headers, body, errors = set_refusal_get("/end/output_first?call=#{call}")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_include body, NGINX_500
    t.assert_equal 1, set_refusal_raised(errors).size
    t.assert_include set_refusal_raised(errors)[0].to_s, SET_REFUSAL_MESSAGES['rputs']
  end

  [
    ['rescued', 'the code rescues the exception and returns a value', 'value=RuntimeError:0'],
    ['rescue_modifier', 'a rescue modifier takes the exception', 'value=modifier'],
  ].each do |what, title, value|
    t.assert('set refusal', "#{call}: the request goes on when #{title}") do
      line, _headers, body, errors = set_refusal_get("/end/#{what}?call=#{call}")
      t.assert_equal 'HTTP/1.1 200 OK', line
      t.assert_equal value, body
      t.assert_equal [], set_refusal_raised(errors)
    end
  end
end

t.assert('set refusal', 'Nginx.rputs before Nginx.return answers 500') do
  line, _headers, body, errors = set_refusal_get('/end/output_and_status')
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  t.assert_include body, NGINX_500
  t.assert_equal 1, set_refusal_raised(errors).size
end

t.assert('set refusal', 'sub_request with a query that has the key :method answers 500 with the RuntimeError of the call') do
  line, _headers, body, errors = set_refusal_get('/end/query_with_method')
  t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
  t.assert_include body, NGINX_500
  t.assert_equal 1, set_refusal_raised(errors).size
  t.assert_include set_refusal_raised(errors)[0].to_s, SET_REFUSAL_MESSAGES['sub_request']
end

# Calls that end the worker (exit), work or do nothing on v2 and raise on v3,
# so that code after them does not refuse the request
[
  ['exit', 'exit', 'error: SystemExit,'],
  ['filter_body', 'Nginx::Filter#body', 'Nginx::Filter#body can only be used in an output body filter'],
  ['assign_unknown', 'an assignment to a variable that nginx does not know', '$set_refusal_no_such is not defined'],
  ['assign_unknown_with_set', 'Nginx::Var#set with a variable that nginx does not know', '$set_refusal_no_such is not defined'],
  ['assign_not_changeable', 'an assignment to a variable that scripts cannot change', '$uri cannot be changed by a script'],
  ['assign_without_place', 'an assignment to a variable that the configuration does not refer to',
   '$var_assign_mapped cannot be assigned by a script'],
  ['assign_then_other', 'such an assignment and another exception', 'set refusal: in the ensure'],
  ['server_name', 'Nginx::Upstream#server= with a host name', 'upstream server localhost:18126 is not an IP address'],
  ['server_short_address', 'Nginx::Upstream#server= with an address that only the system resolver reads',
   'upstream server 127.1:18126 is not an IP address'],
  ['server_then_other', 'Nginx::Upstream#server= with a host name and another exception', 'set refusal: in the ensure'],
  ['content_length', 'a Content-Length that is not a number', 'Content-Length must be a non-negative integer'],
  ['content_length_array', 'a Content-Length of two values', 'Content-Length takes one non-negative integer'],
].each do |what, title, logged|
  t.assert('set refusal', "#{title} answers 500, and the request does not go on") do
    line, _headers, body, errors = set_refusal_get("/end/#{what}")
    t.assert_equal 'HTTP/1.1 500 Internal Server Error', line
    t.assert_include body, NGINX_500
    t.assert_equal 1, set_refusal_raised(errors).size
    t.assert_include set_refusal_raised(errors)[0].to_s, logged
  end
end

[
  ['assign_rescued', 'an assignment'],
  ['server_rescued', 'Nginx::Upstream#server= with a host name'],
  ['content_length_rescued', 'a Content-Length that is not a number'],
].each do |what, title|
  t.assert('set refusal', "the request goes on when the code rescues the exception of #{title}") do
    line, _headers, body, errors = set_refusal_get("/end/#{what}")
    t.assert_equal ['HTTP/1.1 200 OK', 'value=nothing'], [line, body]
    t.assert_equal [], set_refusal_raised(errors)
  end
end

t.assert('set refusal', 'an access handler refuses the request with a redirect, or lets it go on') do
  line, _headers, body, errors = set_refusal_get('/access_redirect')
  t.assert_equal 'HTTP/1.1 403 Forbidden', line
  t.assert_include body, '<title>403 Forbidden</title>'
  t.assert_equal [], set_refusal_raised(errors)
  line, _headers, body, _errors = set_refusal_get('/access_redirect', 'set-refusal.test', "X-Key: 1\r\n")
  t.assert_equal ['HTTP/1.1 200 OK', 'upstream'], [line, body]
end

t.assert('set refusal', 'an access handler refuses the request after a subrequest, or sets the variable and lets it go on') do
  line, _headers, body, errors = set_refusal_get('/access_sub_request')
  t.assert_equal 'HTTP/1.1 403 Forbidden', line
  t.assert_include body, '<title>403 Forbidden</title>'
  t.assert_equal [], set_refusal_raised(errors)
  line, _headers, body, _errors = set_refusal_get('/access_sub_request', 'set-refusal.test', "X-Key: 1\r\n")
  t.assert_equal ['HTTP/1.1 200 OK', 'plan=gold'], [line, body]
end

t.assert('set refusal', 'an exception of the code leaves the variable empty, and the request goes on') do
  %w[ordinary ordinary_type server_not_a_server].each do |what|
    line, _headers, body, errors = set_refusal_get("/end/#{what}")
    t.assert_equal 'HTTP/1.1 200 OK', line
    t.assert_equal 'value=', body
    t.assert_equal 1, set_refusal_raised(errors).size
  end
end

t.assert('set refusal', 'code that returns nil leaves the variable empty for proxy_pass') do
  line, _headers, body, errors = set_refusal_get('/end/nil')
  t.assert_equal ['HTTP/1.1 200 OK', 'value='], [line, body]
  t.assert_equal [], set_refusal_raised(errors)
end

t.assert('set refusal', 'a regular expression of an if matches the empty value of code that returns nil or raises') do
  %w[/match /match?raise].each do |path|
    line, _headers, body, _errors = set_refusal_get(path)
    t.assert_equal ['HTTP/1.1 200 OK', 'empty'], [line, body]
  end
end

t.assert('set refusal', 'Nginx::Var#args is nil after the mruby_set of $args whose code returns nil or raises') do
  %w[/args?a=1 /args?raise].each do |path|
    line, _headers, body, _errors = set_refusal_get(path)
    t.assert_equal ['HTTP/1.1 200 OK', 'args=nil'], [line, body]
  end
end

t.assert('set refusal', 'Nginx.redirect with a URL raises nothing, and the request goes on') do
  _line, _headers, body, errors = set_refusal_get('/end/url')
  t.assert_equal 'value=url', body
  t.assert_equal [], set_refusal_raised(errors)
end

t.assert('set refusal', 'code that makes no call sets its variable, and every location answers') do
  %w[/guard /file /file_cache /if /error_page_recursive /internal_redirect /rewrite_last /try_files /own_page /other_waits].each do |path|
    line, _headers, body, errors = set_refusal_get(path)
    t.assert_equal "#{path}: HTTP/1.1 #{path == '/error_page_recursive' ? '404 Not Found' : '200 OK'}", "#{path}: #{line}"
    t.assert_equal "#{path}: upstream", "#{path}: #{body}"
    t.assert_equal [], set_refusal_raised(errors)
  end
  _line, headers, _body, _errors = set_refusal_get('/guard')
  t.assert_equal 'passed', headers['x-guard']
  t.assert_equal 'value=passed', set_refusal_get('/set_before')[2]
  t.assert_equal 'content', set_refusal_get('/auth_request')[2]
  t.assert_equal 'status=200 upstream=true', set_refusal_get('/subrequest')[2]
  t.assert_equal 'upstream', set_refusal_get('/any', 'set-refusal-server.test')[2]
end

t.report
