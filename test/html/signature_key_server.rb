# Stands in for the server of a JWK Set
# (test/conf/conf.d/115-signature-remote-keys.conf). The case sets the answer of
# a name with /_setup/NAME, a JSON object: "body", "status" (200 when it is
# missing), "headers", an object of headers, "delay", the milliseconds before
# the answer, "hold", a name for which the answer waits until the case has set
# an answer for it, "limit", and "pad", the spaces after the body. It counts the
# requests and keeps the last one, for /_state/NAME.
#
# The requests that wait for a fetch give up when its entry in the dictionary
# expires, 5 seconds after the fetch began. On a machine under load, the fetch of
# a test can take longer. "limit" gives the entry that many seconds from now on,
# so that such a test does not depend on the time. The 1 is that of a fetch for
# which no request waits yet.
r = Nginx::Request.new
dict = Nginx::SharedDict["remote_keys_server"]
name = r.uri.split("/")[2]
dict.incr "#{name} count"
dict.set "#{name} request", JSON.generate([r.method, r.unparsed_uri, r.headers_in.all.keys.sort])
answer = JSON.parse(dict.get("#{name} answer") || '{"status":404}')
Nginx::SharedDict["remote_keys"].set "signature /_keys/#{name} fetch", 1, answer["limit"] if answer["limit"]
Nginx::Async.sleep answer["delay"] if answer["delay"]
if hold = answer["hold"]
  Nginx::Async.sleep 20 until dict.get("#{hold} answer")
end
(answer["headers"] || {}).each { |field, value| r.headers_out[field] = value }
r.content_type = "application/jwk-set+json"
Nginx.rputs answer["body"].to_s + " " * answer["pad"].to_i
Nginx.return answer["status"] || 200
