# The calls of Nginx::Async::HTTP.sub_request with the options method:, body:
# and headers: for test/t/cases/sub_request_options.rb. The configuration
# test/conf/conf.d/112-sub-request-options.conf runs this file as a content,
# a rewrite and an access handler; the last part of the URI chooses the call,
# and the handler answers with JSON.
r = Nginx::Request.new
http = Nginx::Async::HTTP
counts = Nginx::SharedDict["sub_request_options"]

# What a call returned; the body of the service is JSON.
answer = lambda do |res|
  { "status" => res.status, "service" => res.headers["X-Service"], "body" => res.body }
end

# The class and the message of the error that a call raises, or "posted" when
# it raises none.
error = lambda do |*args|
  begin
    http.sub_request(*args)
    "posted"
  rescue => e
    "#{e.class}: #{e.message}"
  end
end

case r.uri.split("/").last
when "post"
  result = answer.call(http.sub_request("/service/created", "tenant=7", method: "POST", body: "token=abc&hint=x",
                                        headers: { "Content-Type" => "application/x-www-form-urlencoded", "X-Purpose" => "introspection" }))
  result["last_response"] = http.last_response.body == result["body"]

when "methods"
  # each method without a body and with one
  methods = %w[GET HEAD POST PUT DELETE OPTIONS PATCH MKCOL COPY MOVE PROPFIND PROPPATCH LOCK UNLOCK]
  result = []
  while (method = methods.shift)
    result << [method, answer.call(http.sub_request("/service/methods", method: method)),
               answer.call(http.sub_request("/service/methods", method: method, body: "a body"))]
  end

when "defaults"
  # a call that states only one of the options
  result = [
    answer.call(http.sub_request("/service/headers", headers: { "X-Only" => "headers" })),
    answer.call(http.sub_request("/service/body", body: "only a body")),
    answer.call(http.sub_request("/service/empty", body: "")),
    answer.call(http.sub_request("/service/nil", method: nil, body: nil, headers: nil)),
  ]

when "client"
  # with options, and without, for a client that sends credentials and a body
  result = [
    answer.call(http.sub_request("/variables/options", headers: { "X-Purpose" => "options" })),
    answer.call(http.sub_request("/service/plain")),
    r.headers_in["X-Added"],
  ]

when "host"
  # a call whose location is that of a request with this Host, or without one
  hosts = [nil, "service.example", "Service.Example:8443", "[2001:DB8::1]:8443"]
  result = [
    *hosts.map { |host| answer.call(http.sub_request("/host", headers: { "Host" => host })) },
    answer.call(http.sub_request("/host", method: "POST", body: "a body")),
    answer.call(http.sub_request("/host")),
    r.hostname,
  ]

when "length"
  Nginx::Var.new.sub_request_options_length
  result = [
    answer.call(http.sub_request("/length/body", method: "POST", body: "a body")),
    answer.call(http.sub_request("/length/empty", method: "POST")),
    answer.call(http.sub_request("/length/none", method: "GET")),
  ]

when "local"
  result = http.sub_request("/local", method: "POST", body: "a body", headers: { "X-Purpose" => "local" }).body

when "headers"
  bytes = "\t" + (0x20..0x7e).map { |c| c.chr }.join + (0x80..0xff).map { |c| c.chr }.join + "."
  result = [
    answer.call(http.sub_request("/service/headers", headers: { "X-Repeated" => ["one", "two", "three"], "X-None" => nil, "X-No-Value" => [], "X-Empty" => "", :"X-Symbol" => "symbol" })),
    answer.call(http.sub_request("/variables/headers", headers: { "cookie" => ["a=1", "b=2"], "User-Agent" => "gateway/1.0", "X-Forwarded-For" => ["192.0.2.1", "192.0.2.2"], "Host" => "service.example" })),
    answer.call(http.sub_request("/service/headers", headers: { "X-Bytes" => ".#{bytes}" })),
    ".#{bytes}".unpack("H*")[0],
  ]

when "no_field"
  result = answer.call(http.sub_request("/variables/no_field", headers: { "X-Repeated" => ["one", "two", "three"], "Proxy-Connection" => "keep-alive, keep-alive, keep-alive", "X-After" => "sent" }))

when "query"
  key = "q1"
  result = [
    http.sub_request("/args", q1: "foo").body,
    http.sub_request("/args", { q1: "foo", q2: "a b" }).body,
    http.sub_request("/args", { "method" => "x", "body" => "y" }).body,
    http.sub_request("/args", { key => "foo" }, method: "GET").body,
    http.sub_request("/args", { method: "x" }, headers: {}).body,
    http.sub_request("/args", "q=1", {}).body,
    http.sub_request("/args", nil, method: "GET").body,
    http.sub_request("/args", {}).body,
  ]
  begin
    http.sub_request "/service/query", method: "POST", q1: "foo"
    result << "posted"
  rescue => e
    result << "#{e.class}: #{e.message}"
  end
  begin
    http.sub_request "/service/query", "q1=foo", "POST"
    result << "posted"
  rescue => e
    result << "#{e.class}: #{e.message}"
  end

when "errors"
  # The token of a header name in the first call holds every byte that is
  # one; the error is that of the Content-Length after it.
  tchar = "!\#$%&'*+-.^_`|~0123456789" + ("A".."Z").to_a.join + ("a".."z").to_a.join
  result = {
    "tchar" => error.call("/service/errors", nil, { headers: { tchar => "v", "Content-Length" => "1" } }),
    "names" => ["", " ", "a b", "a\r\nX-Injected: b", "a\nb", "a\0b", "a\x7f", "a\x80", "a\t", *'"(),/:;<=>?@[\]{}'.split("")].map do |name|
      error.call("/service/errors", nil, { headers: { name => "v" } })
    end,
    "values" => ["secret\r\nX-Injected: b", "secret\n", "secret\r", "secret\0", "secret\x7f", "\x01secret", "secret\x1f", ["fine", "secret\n"]].map do |value|
      error.call("/service/errors", nil, { headers: { "Authorization" => value } })
    end,
    "framing" => [{ "Content-Length" => "3" }, { "content-length" => nil }, { "TRANSFER-ENCODING" => "chunked" }, { :"Transfer-Encoding" => [] },
                { "CONTENT_LENGTH" => "3" }, { "transfer_encoding" => "chunked" }].map do |headers|
      error.call("/service/errors", nil, { headers: headers })
    end,
    "hosts" => ["", "a b", "a/b", "../a", "a..b", "a:65536", "a:b", ["a", "b"]].map do |value|
      error.call("/service/errors", nil, { headers: { "Host" => value } })
    end,
    "methods" => ["get", "", "CONNECT", "TRACE", "FOO", "FOO BAR", "GET\r\n", "GET\0"].map do |method|
      error.call("/service/errors", nil, { method: method })
    end,
    "types" => [{ method: :POST }, { body: 1 }, { body: ["a"] }, { headers: "X-A: b" }, { headers: [["X-A", "b"]] }, { headers: { 1 => "b" } },
                { headers: { nil => "b" } }, { headers: { "X-A" => 1 } }, { headers: { "X-A" => :b } }, { headers: { "X-A" => ["b", nil] } }].map do |options|
      error.call("/service/errors", nil, options)
    end,
    "options" => [{ verb: "POST" }, { "method" => "POST" }, { method: "POST", timeout: 1 }].map do |options|
      error.call("/service/errors", nil, options)
    end,
    "location" => error.call("", nil, { method: "POST" }),
    "query" => error.call("/service/errors", "a\r\nb", { method: "POST" }),
  }
  # the handler that rescued the errors makes a call as before
  result["after"] = http.sub_request("/args", "after=1", method: "GET").body

when "large"
  body = "0123456789abcdef" * 4096
  result = [answer.call(http.sub_request("/service/large", method: "POST", body: body)), Digest::SHA256.hexdigest(body)]

when "retry"
  # nginx sends the request of a PUT to the next server again, and not that
  # of a POST, whose request a service may have carried out
  body = "0123456789abcdef" * 32
  result = [answer.call(http.sub_request("/retry/put", method: "PUT", body: body)), body,
            http.sub_request("/retry/post", method: "POST", body: body).status]

when "http2"
  body = "0123456789abcdef" * 32
  result = [answer.call(http.sub_request("/http2/post", method: "POST", body: body, headers: { "X-Purpose" => "http2" })), body,
            answer.call(http.sub_request("/http2/empty", method: "POST"))]

when "head"
  result = [answer.call(http.sub_request("/large", method: "HEAD")),
            answer.call(http.sub_request("/large_service/head", method: "HEAD"))]

when "small"
  result = [http.sub_request("/small/limit", method: "POST", body: "x" * 1024).status,
            http.sub_request("/small/limit", method: "POST", body: "x" * 1025).status]

when "wait", "sleep"
  # counts how often the handler runs before and after the wait
  counts.incr "before #{r.uri}"
  Nginx::Async.sleep 20 if r.uri.end_with?("sleep")
  res = http.sub_request("/service/wait", method: "POST", body: r.uri, headers: { "X-Purpose" => "wait" })
  counts.incr "after #{r.uri}"
  result = answer.call(res)
end

r.content_type = "application/json"
Nginx.rputs JSON.generate(result)
