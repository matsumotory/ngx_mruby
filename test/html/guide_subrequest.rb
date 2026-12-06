# The content handler of /orders/42 (test/conf/conf.d/81-guide-subrequest.conf).

# sub_request waits for the subrequest without blocking the worker, and
# returns its response: the status, the headers and the body.
res = Nginx::Async::HTTP.sub_request "/internal/stock"

if res.status == 200
  stock = JSON.parse(res.body)["stock"]
  r = Nginx::Request.new
  r.headers_out["Content-Type"] = "application/json"
  Nginx.rputs JSON.generate({ "order" => "42", "available" => stock > 0 }) + "\n"
else
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
end
