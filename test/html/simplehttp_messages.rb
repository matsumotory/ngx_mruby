# The hook script of test/conf/conf.d/160-simplehttp-messages.conf. The path
# is /CHECK or /CHECK/VALUE. VALUE is what nginx decoded from the request, with
# a NUL for NUL, because nginx refuses %00.

_, check, value = Nginx::Request.new.uri.split("/", 3)
value = value.split("NUL", -1).join("\0") if value
simple = SimpleHttp.new("http", "127.0.0.1", 18397)
http = HttpRequest.new
url = "http://127.0.0.1:18397/"

result = begin
  case check
  when "path"          then simple.get(value).body
  when "method"        then simple.request(value, "/", nil).body
  when "header-name"   then simple.get("/", { value => "1" }).body
  when "header-value"  then simple.get("/", { "X-User" => value }).body
  when "header-values" then simple.get("/", { "X-User" => ["a", value] }).body
  when "url-header"    then http.get(url, nil, { "X-User" => value }).body
  when "post"          then simple.post("/post", { "Body" => value, "X-Number" => 1 }).body
  when "url-post"      then http.post(url + "post?a=1", { "k" => value }, { "X-Number" => 1 }).body
  when "same-headers"
    headers = { "X-User" => value }
    http.post(url + "first", "body of the first", headers)
    http.get(url + "second", nil, headers)
    headers.keys.join(",")
  when "response"
    r = http.get(url + value)
    [[r.code, r.status, r.body, r["code"], r["body"], r.header.class, r["x-server"]],
     r.headers.keys.sort.map { |name| [name, r.headers[name]] }].inspect
  end
rescue ArgumentError => e
  "ArgumentError: #{e.message}"
end
Nginx.rputs result
