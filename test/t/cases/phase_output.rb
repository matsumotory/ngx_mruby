# An access or post_read handler that writes the response with Nginx.rputs and
# sets no other status ends the request: the request does not reach the
# upstream of proxy_pass, the client gets the output once, and nginx answers
# the next request on the connection. The client sends that next request 0.3
# seconds after the first one, so the connection stays open in between.
# Config: test/conf/conf.d/124-phase-output.conf (ports 18322 to 18324).

t = SimpleTest.new "ngx_mruby test: the output of an access or post_read handler ends the request"

PHASE_OUTPUT_NEXT = "GET /next HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

# Sends request and the next request on one connection. Returns the status of
# the connection, and the status line and the body of each response.
def phase_output_exchange(port, request)
  status, rest = tcp_client(port, request, PHASE_OUTPUT_NEXT)
  responses = []
  while rest.include?("\r\n\r\n")
    head, rest = rest.split("\r\n\r\n", 2)
    lines = head.split("\r\n")
    length = lines.find { |line| line.downcase.start_with?('content-length: ') }.to_s.split(' ')[1].to_i
    responses << [lines[0], rest[0, length].to_s]
    rest = rest[length..-1].to_s
  end
  responses << rest unless rest.empty?
  [status, responses]
end

def phase_output_counts
  HttpRequest.new.get(base(18324) + '/counts')['body']
end

def phase_output_get(path)
  "GET #{path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
end

PHASE_OUTPUT_ANSWERS = ['EOF', [['HTTP/1.1 200 OK', 'answered'], ['HTTP/1.1 200 OK', 'next']]]

[
  ['an access handler', 18322, phase_output_get('/access')],
  ['an access handler, for a request with a body', 18322,
   "POST /access HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody"],
  ['an access handler that set a status before the output', 18322, phase_output_get('/status_before')],
  ['an access handler that returns Nginx::HTTP_OK after the output', 18322, phase_output_get('/ok_after')],
  ['an access handler with satisfy any and deny all', 18322, phase_output_get('/satisfy_any')],
  ['a post_read handler', 18323, phase_output_get('/post_read')]
].each do |name, port, request|
  t.assert('phase output', name) do
    phase_output_counts
    t.assert_equal PHASE_OUTPUT_ANSWERS, phase_output_exchange(port, request)
    t.assert_equal 'hits=0 runs=0 status=', phase_output_counts
  end
end

t.assert('phase output', 'an access handler that waited in Nginx::Async.sleep') do
  phase_output_counts
  t.assert_equal PHASE_OUTPUT_ANSWERS, phase_output_exchange(18322, phase_output_get('/sleep'))
  t.assert_equal 'hits=0 runs=0 status=200', phase_output_counts
end

t.assert('phase output', 'an access handler that waited for a subrequest runs once') do
  phase_output_counts
  expected = ['EOF', [['HTTP/1.1 200 OK', 'answered leaf'], ['HTTP/1.1 200 OK', 'next']]]
  t.assert_equal expected, phase_output_exchange(18322, phase_output_get('/sub_request'))
  t.assert_equal 'hits=0 runs=1 status=', phase_output_counts
end

# nginx closes the connection after a response that one of its filters put in
# the place of the output, here the 412 of a request with If-Match.
t.assert('phase output', 'an access handler whose response nginx replaces with 412') do
  phase_output_counts
  request = "GET /access HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"none\"\r\n\r\n"
  status, responses = phase_output_exchange(18322, request)
  t.assert_equal ['EOF', 1, 'HTTP/1.1 412 Precondition Failed'], [status, responses.size, responses[0].to_a[0]]
  t.assert_equal 'hits=0 runs=0 status=', phase_output_counts
end

# The response goes out after the subrequest that resumed the handler is
# finalized, and nginx closes the connection then.
t.assert('phase output', 'an access handler that waited for a subrequest, whose response nginx replaces with 412') do
  phase_output_counts
  request = "GET /sub_request HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"none\"\r\n\r\n"
  status, responses = phase_output_exchange(18322, request)
  t.assert_equal ['EOF', 1, 'HTTP/1.1 412 Precondition Failed'], [status, responses.size, responses[0].to_a[0]]
  t.assert_include responses[0].to_a[1].to_s, '<center><h1>412 Precondition Failed</h1></center>'
  t.assert_equal 'hits=0 runs=1 status=', phase_output_counts
end

t.assert('phase output', 'an access handler without output lets the request go on') do
  phase_output_counts
  expected = ['EOF', [['HTTP/1.1 200 OK', 'upstream'], ['HTTP/1.1 200 OK', 'next']]]
  t.assert_equal expected, phase_output_exchange(18322, phase_output_get('/goes_on'))
  t.assert_equal 'hits=1 runs=0 status=', phase_output_counts
end

t.report
