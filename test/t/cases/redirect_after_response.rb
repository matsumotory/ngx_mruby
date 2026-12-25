# Nginx.redirect with a local URI in a log handler raises a RuntimeError: the
# response has been sent, and the request ends.
# Config: test/conf/conf.d/152-redirect-after-response.conf (port 18339).

t = SimpleTest.new "ngx_mruby test: Nginx.redirect with a local URI after the response"

def redirect_after_response_log_path
  File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
end

# The answer to path and to a request to /leaf on the same connection, as
# test/t/cases/_redirect_client.rb prints them, and the lines that error.log
# gets until then
def redirect_after_response(path)
  offset = File.size(redirect_after_response_log_path)
  answer = `ruby test/t/cases/_redirect_client.rb /leaf 18339#{path}`.split("\n")[0].to_s.split("\t", 2)[1]
  log = File.open(redirect_after_response_log_path) do |f|
    f.seek offset
    f.read
  end
  [answer, log]
end

%w(/log /log_to_upstream).each do |path|
  t.assert('redirect after the response', "#{path}: the call raises") do
    answer, log = redirect_after_response(path)
    t.assert_equal '200 OK|own|200 OK|leaf||EOF', answer
    t.assert_include log, 'Nginx.redirect with a local URI is not available in a log handler'
  end
end

t.assert('redirect after the response', 'a URL in a log handler') do
  answer, log = redirect_after_response('/log_to_url')
  t.assert_equal '200 OK|own|200 OK|leaf||EOF', answer
  t.assert_include log, 'redirect_after_response: a URL in a log handler'
end

# the worker is there after the handlers above
t.assert('redirect after the response', 'the next request') do
  sleep 0.2
  t.assert_equal 'leaf', HttpRequest.new.get(base(18339) + '/leaf')['body']
end

t.report
