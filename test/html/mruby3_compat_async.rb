# Config: test/conf/conf.d/97-mruby3-compat.conf
# Array.new, index and delete call their blocks from Ruby code, so that the
# blocks can wait for a timer and for a subrequest. The query names the method
# whose block waits for a subrequest, after which a handler cannot wait again.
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
