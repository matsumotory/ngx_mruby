# The access handler of /request/ and /used/ of the server variables.example of
# test/conf/conf.d/112-sub-request-options.conf. It assigns a variable, calls
# /read and /write with options (the last part of the URI is "options"),
# without them ("plain") or not at all ("none"), and gives the request to
# proxy_pass. The header X-Calls has what the service received from the calls,
# and the variables of the request after them.
r = Nginx::Request.new
var = Nginx::Var.new
var.sub_request_options_ruby = "by Ruby"

case r.uri.split("/").last
when "options"
  read = Nginx::Async::HTTP.sub_request("/read", method: "POST", body: "a")
  write = Nginx::Async::HTTP.sub_request("/write", method: "POST", body: "a")
when "plain"
  read = Nginx::Async::HTTP.sub_request("/read")
  write = Nginx::Async::HTTP.sub_request("/write")
end

if read
  calls = [read, write].map { |res| JSON.parse(res.body)["headers"] }
  r.headers_out["X-Calls"] = JSON.generate(calls + [{ "set" => var.sub_request_options_set, "ruby" => var.sub_request_options_ruby, "id" => var.request_id }])
end
