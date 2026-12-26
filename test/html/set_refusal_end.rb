# The code of the mruby_set handler of the location /end/ of
# test/conf/conf.d/99-set-refusal.conf: the last part of the URI is what the
# code does with the exception of the call that the argument call names.
v = Nginx::Var.new
call = lambda do
  if Nginx::Request.new.args.to_s.end_with?("redirect")
    Nginx.redirect "/denied"
  else
    Nginx::Async::HTTP.sub_request "/auth"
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
