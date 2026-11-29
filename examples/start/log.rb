# The log handler of /v1/responses. On v3 it runs before access_log, which
# then writes the variables that this handler assigns.
r = Nginx::Request.new
v = Nginx::Var.new

# The id that the client sent, or nginx's own id of the request.
id = r.headers_in["X-Request-Id"].to_s
v.log_request = id.empty? ? v.request_id : id

# A request that route.rb rejected went to no upstream.
relayed = !v.upstream_status.to_s.empty?
v.log_model = relayed ? v.selected_model : "none"
v.log_upstream = relayed ? v.selected_backend : "none"
