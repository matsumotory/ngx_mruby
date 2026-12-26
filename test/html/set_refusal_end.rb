# The code of the mruby_set handler of the location /end/ of
# test/conf/conf.d/99-set-refusal.conf: the last part of the URI is what the
# code does with the exception of the call that the argument call names.
v = Nginx::Var.new
call = lambda do
  case Nginx::Request.new.args.to_s.split("=").last
  when "redirect"
    Nginx.redirect "/denied"
  when "sub_request"
    Nginx::Async::HTTP.sub_request "/auth"
  when "rputs"
    Nginx.rputs "denied"
  when "echo"
    Nginx.echo "denied"
  end
end

case v.uri.split("/").last
when "rescued"
  begin
    call.call
    "no exception"
  rescue => e
    "#{e.class}:#{e.instance_variables.size}"
  end
when "rescue_modifier"
  (call.call rescue nil) || "modifier"
when "another"
  # the object of the first exception is free for the second one
  begin
    call.call
  rescue RuntimeError
  end
  GC.start
  raise "set refusal: another exception"
when "another_in_rescue"
  begin
    call.call
  rescue RuntimeError => e
    raise ArgumentError, e.message
  end
when "another_in_ensure"
  begin
    call.call
  ensure
    raise "set refusal: in the ensure"
  end
when "error_in_ensure"
  begin
    call.call
  ensure
    nil.set_refusal_no_method
  end
when "raise_without_argument"
  # the way to log an exception: mruby makes a new RuntimeError here
  begin
    call.call
  rescue => e
    Nginx.log Nginx::LOG_INFO, e.message
    raise
  end
when "raise_with_message"
  begin
    call.call
  rescue => e
    raise "set refusal: " + e.message
  end
when "gives_up"
  n = 0
  begin
    n += 1
    call.call
  rescue
    retry if n < 3
    raise "set refusal: given up"
  end
when "rescued_then_other"
  # the exception that ends the code has nothing to do with the call
  (call.call rescue nil)
  "x".set_refusal_no_method
when "raised_again"
  begin
    call.call
  rescue RuntimeError => e
    GC.start
    raise e
  end
when "raised_after_others"
  begin
    call.call
  rescue RuntimeError => e
    begin
      raise "set refusal: in between"
    rescue RuntimeError
    end
    raise e
  end
when "ensure"
  begin
    call.call
  ensure
    v.set "set_refusal_end", "ensure"
  end
when "block"
  [1].each { |_| call.call }
when "fiber"
  Fiber.new { call.call }.resume
when "output_first"
  # the code writes a body and refuses the request after it
  Nginx.rputs "denied"
  call.call
when "output_and_status"
  Nginx.rputs "denied"
  Nginx.return Nginx::HTTP_FORBIDDEN
when "query_with_method"
  # v2 takes the Hash as the query; on v3 a Hash with the key :method is the
  # options, where :token has no meaning
  Nginx::Async::HTTP.sub_request "/auth", {token: "t", method: "GET"}
when "exit"
  begin
    exit
  rescue => e
    "rescued #{e.class}"
  end
when "filter_body"
  Nginx::Filter.new.body
  Nginx.redirect "/denied"
when "assign_unknown"
  v.set_refusal_no_such = "x"
  Nginx.redirect "/denied"
when "assign_unknown_with_set"
  v.set "set_refusal_no_such", "x"
when "assign_not_changeable"
  v.uri = "/x"
when "assign_without_place"
  v.var_assign_mapped = "x" # the map of 99-var-assign.conf
when "assign_then_other"
  begin
    v.set_refusal_no_such = "x"
  ensure
    raise "set refusal: in the ensure"
  end
when "assign_rescued"
  (v.set_refusal_no_such = "x") rescue "nothing"
when "ordinary"
  raise "set refusal: an exception of the code"
when "ordinary_type"
  Nginx.redirect
when "nil"
  nil
when "url"
  Nginx.redirect "http://example.com/"
  "url"
else
  "end"
end
