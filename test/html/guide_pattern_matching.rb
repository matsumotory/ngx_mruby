# The content handler of /v1/ (test/conf/conf.d/83-guide-pattern-matching.conf).

r = Nginx::Request.new
# "fields=id,status" becomes ["id", "status"]
fields = r.args.to_s.split("&").map { it.split("=", 2) }.to_h["fields"].to_s.split(",")

# The method and the parts of the path, matched with array patterns
answer =
  case [r.method, r.uri.split("/").drop(1)]
  in ["GET", ["v1", "orders"]]
    { "action" => "list" }
  in ["GET", ["v1", "orders", id]]
    { "action" => "show", "id" => id, "fields" => fields }
  in ["DELETE", ["v1", "orders", id]]
    { "action" => "cancel", "id" => id }
  else
    nil
  end

if answer
  r.headers_out["Content-Type"] = "application/json"
  Nginx.rputs JSON.generate(answer) + "\n"
else
  Nginx.return Nginx::HTTP_NOT_FOUND
end
