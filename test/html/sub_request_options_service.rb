# The service that the subrequests of test/html/sub_request_options.rb reach
# (test/conf/conf.d/112-sub-request-options.conf). It counts each request and
# answers with what it received: the method, the URI with its query, every
# header, the values of X-Repeated, the bytes of X-Bytes in hex, and the body.
# A body of more than 1024 bytes is answered as its length and its SHA-256.
r = Nginx::Request.new
headers = r.headers_in
body = Nginx::Var.new.request_body.to_s
Nginx::SharedDict["sub_request_options"].incr "#{r.method} #{r.uri}"

body = "#{body.bytesize} bytes #{Digest::SHA256.hexdigest(body)}" if body.bytesize > 1024
bytes = headers["X-Bytes"]
received = headers.all
received.delete "X-Bytes"

r.headers_out["X-Service"] = "sub-request-options"
r.content_type = "application/json"
Nginx.rputs JSON.generate({
  "method" => r.method, "uri" => r.unparsed_uri, "headers" => received,
  "repeated" => headers["X-Repeated"], "bytes" => bytes && bytes.unpack("H*")[0], "body" => body
})
Nginx.return Nginx::HTTP_CREATED if r.uri == "/service/created"
