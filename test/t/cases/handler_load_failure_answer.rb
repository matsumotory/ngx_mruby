# A request whose script file cannot be read or compiled when it arrives gets
# 500 from every handler of a phase, and error_page can replace it. As a
# subrequest it ends with 500, and the main request gets its response. When the
# file is back, the handlers run it again.
# Config: test/conf/conf.d/150-handler-load-failure-answer.conf (port 18339, with
# the server names below), script test/html/handler_load_failure_answer.rb.

t = SimpleTest.new "ngx_mruby test: the answer to a request whose script file cannot be loaded"

# The status of the connection, the status line and the body, with an HTML
# page as "a page"
def handler_load_failure_answer(server, path)
  status, raw = tcp_client(18339, "GET #{path} HTTP/1.0\r\nHost: #{server}\r\n\r\n")
  head, body = raw.to_s.split("\r\n\r\n", 2)
  body = body.to_s
  body = 'a page' if body.start_with?('<html>')
  [status, head.to_s.split("\r\n")[0].to_s, body]
end

# The handler => the name of its server, and its location
HANDLER_LOAD_FAILURE_ANSWER = {
  'a post_read handler' => ['load-failure-post-read', '/'],
  'a server rewrite handler' => ['load-failure-server-rewrite', '/'],
  'a rewrite handler' => ['load-failure', '/rewrite'],
  'an access handler' => ['load-failure', '/access'],
  'an access handler with satisfy any' => ['load-failure', '/access_satisfy_any'],
  'a content handler' => ['load-failure', '/content'],
}

HANDLER_LOAD_FAILURE_ANSWER_500 = ['EOF', 'HTTP/1.1 500 Internal Server Error', 'a page']
HANDLER_LOAD_FAILURE_ANSWER_200 = ['EOF', 'HTTP/1.1 200 OK', 'answered']

def handler_load_failure_answer_ok(t, state)
  HANDLER_LOAD_FAILURE_ANSWER.each do |name, (server, path)|
    t.assert('handler load failure answer', "#{name}, #{state}") do
      t.assert_equal HANDLER_LOAD_FAILURE_ANSWER_200, handler_load_failure_answer(server, path)
    end
  end
end

path = html_path('handler_load_failure_answer.rb')
script = File.open(path) { |f| f.read }

handler_load_failure_answer_ok(t, 'the script as it was compiled at the start')

begin
  {
    'a script file that is gone' => -> { File.delete(path) },
    'a script file that does not compile' => -> { File.open(path, 'w') { |f| f.write "if true\n" } }
  }.each do |state, change|
    change.call
    HANDLER_LOAD_FAILURE_ANSWER.each do |name, (server, uri)|
      t.assert('handler load failure answer', "#{name}, #{state}") do
        t.assert_equal HANDLER_LOAD_FAILURE_ANSWER_500, handler_load_failure_answer(server, uri)
      end
    end

    t.assert('handler load failure answer', "error_page, #{state}") do
      t.assert_equal ['EOF', 'HTTP/1.1 503 Service Temporarily Unavailable', 'page of the location'],
                     handler_load_failure_answer('load-failure', '/error_page')
    end

    t.assert('handler load failure answer', "subrequests, #{state}") do
      t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'before page of the location after'],
                     handler_load_failure_answer('load-failure', '/include')
      t.assert_equal ['EOF', 'HTTP/1.1 200 OK', 'status:500'], handler_load_failure_answer('load-failure', '/sub_request')
    end
  end
ensure
  File.open(path, 'w') { |f| f.write script }
end

handler_load_failure_answer_ok(t, 'the script when it is back')

t.assert('handler load failure answer', 'error_page of mruby_add_handler, for a directory and a file that is not Ruby') do
  ['/handler_load_failure/', '/handler_load_failure/not_ruby.txt'].each do |uri|
    t.assert_equal ['EOF', 'HTTP/1.1 500 Internal Server Error', 'page of the location'],
                   handler_load_failure_answer('load-failure', uri), uri
  end
end

t.report
