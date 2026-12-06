# The content handler of the first server of the upstream (port 18216 of
# test/conf/conf.d/79-guide-first-byte.conf).

# It accepts the request and sends nothing for 5 seconds, as a model API
# that does not begin its response would.
Nginx::Async.sleep 5000
Nginx.rputs "answered by the first server\n"
