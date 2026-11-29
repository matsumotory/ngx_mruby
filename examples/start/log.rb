# The log handler of /v1/responses. On v3 it runs before access_log, which
# then writes the variables that this handler assigns.
r = Nginx::Request.new
v = Nginx::Var.new

# The id that the client sent, or nginx's own id of the request.
id = r.headers_in["X-Request-Id"].to_s
v.log_id = id.empty? ? v.request_id : id

# $upstream_status is empty when nginx did not start to connect to an upstream,
# as for a request that route.rb rejected.
routed = !v.upstream_status.to_s.empty?
v.log_model = routed ? v.selected_model : "none"
v.log_upstream = routed ? v.selected_backend : "none"
