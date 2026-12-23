# Hook script of test/conf/conf.d/143-request-args.conf (port 18395), for
# test/t/cases/request_args.rb.

r = Nginx::Request.new
Nginx.rputs((r.method == 'POST' ? r.post_args : r.uri_args).to_a.inspect)
