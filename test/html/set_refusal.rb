# The code of mruby_set handlers of test/conf/conf.d/99-set-refusal.conf that
# refuses a request.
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
"passed"
