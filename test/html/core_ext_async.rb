# The handler of /async (test/conf/conf.d/105-core-ext.conf): the blocks of
# Array.new, index and delete wait for a timer and for a subrequest
# (mrbgems/core-ext). The query names the method whose block waits for a
# subrequest; without it, each block waits for a timer.
part = proc do
  Nginx::Async::HTTP.sub_request '/part', 'n=1'
  Nginx::Async::HTTP.last_response.body
end
r = case Nginx::Request.new.var.arg_part
    when 'new' then Array.new(1) { part.call }
    when 'index' then [0].index { part.call == 'part 1' }
    when 'delete' then [0].delete(1) { part.call }
    else
      [Array.new(2) { |i| Nginx::Async.sleep 1; i },
       [3, 4].index { |x| Nginx::Async.sleep 1; x == 4 },
       [3, 4].delete(5) { Nginx::Async.sleep 1; :none }]
    end
Nginx.rputs r.inspect
