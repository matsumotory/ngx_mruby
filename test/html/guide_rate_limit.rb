# The key of limit_req for the request (test/conf/conf.d/75-guide-rate-limit.conf):
# the client of a listed API key, or else the client address. A request with a
# key that is not listed counts like one without a key: a client that sends a
# new made-up key each time would otherwise have a new limit each time.
clients = { "demo-key" => "demo" }

r = Nginx::Request.new
client = clients[r.headers_in["X-API-Key"].to_s]
client ? "client:#{client}" : "addr:#{r.var.remote_addr}"
