# /verify/NAME (test/conf/conf.d/115-signature-remote-keys.conf): verifies the
# token of the request with the keys of a location, and answers the subject, or
# the reason with the status that a gateway gives.
r = Nginx::Request.new
begin
  token = Nginx::Signature::JWT.bearer(r.headers_in["Authorization"])
  Nginx.rputs REMOTE_TOKENS[r.uri.split("/")[2]].verify(token)["sub"]
rescue Nginx::Signature::Unavailable => e
  Nginx.rputs "#{e.reason}: #{e.message}"
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
rescue Nginx::Signature::Error => e
  Nginx.rputs e.reason.to_s
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
