# Hook script of test/conf/conf.d/143-request-args.conf (port 18395), for
# test/t/cases/request_args.rb. The query names one check, whose value the
# response has.

# Whether the block takes less CPU time than a loop in Ruby of n rounds
def escape_faster_than_a_loop(n)
  start = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
  yield
  done = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
  i = 0
  i += 1 while i < n
  loop_time = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - done
  done - start < loop_time ? 'less than a loop' : "#{(done - start) / loop_time} times as long as a loop"
end

bytes = (0..255).to_a.pack('C*')
long = '%' * 10_000
value =
  case Nginx::Request.new.args
  when 'bytes'
    # each byte, a part of a longer String, and values that are no Strings
    [Nginx::Utils.escape(bytes), Nginx::Utils.escape(('a' * 40 + '/b/' + 'c' * 40)[39, 5]), Nginx::Utils.escape(12),
     Nginx::Utils.escape(:'a b'), Nginx::Utils.escape(nil), Nginx::Utils.escape(''),
     Nginx::Utils.encode_parameters('k 1' => 'v/1', 'k2' => 2)].join("\n")
  when 'long'
    escape_faster_than_a_loop(100_000) { Nginx::Utils.escape(long) }
  when 'http-request'
    [HttpRequest.new.escape(bytes) == Nginx::Utils.escape(bytes), HttpRequest.new.escape(:'a b+c'),
     escape_faster_than_a_loop(1_000_000) { HttpRequest.new.escape(long) }].join(' ')
  when 'http-request-spaces'
    # more spaces than the half of the elements that an Array can have
    text = 'a ' * 70_000
    [HttpRequest.new.escape(text) == 'a%20' * 70_000,
     HttpRequest.new.create_http_request('POST', { 'text' => text }, {})['Content-Length']].join(' ')
  end
Nginx.rputs value
