# The content handler and the access handler of
# test/conf/conf.d/114-event-change.conf, which answer without an upstream: the
# request header X-Stream has the body in hex. X-Type, X-Encoding and X-Status
# give the response another media type, a Content-Encoding and a status, which
# the handler sets after the output (X-Status) or before it (X-Status-First).

r = Nginx::Request.new
given = r.headers_in
r.content_type = given["X-Type"] || "text/event-stream"
r.headers_out["ETag"] = '"handler"'
r.headers_out["Content-Encoding"] = given["X-Encoding"] if given["X-Encoding"]
Nginx.status_code = given["X-Status-First"].to_i if given["X-Status-First"]
Nginx.rputs [given["X-Stream"]].pack("H*")
Nginx.return given["X-Status"].to_i if given["X-Status"]
