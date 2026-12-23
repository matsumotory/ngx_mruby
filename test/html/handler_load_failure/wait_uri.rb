# Loaded by mruby_add_handler (test/conf/conf.d/122-handler-load-failure.conf).
Nginx::Request.new.uri = "/elsewhere"
Nginx::Async.sleep 1
Nginx.rputs "slept"
