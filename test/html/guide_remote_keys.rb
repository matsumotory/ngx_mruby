# The access handler of the server on port 18294
# (test/conf/conf.d/116-guide-remote-keys.conf).
r = Nginx::Request.new
begin
  tokens = ISSUER_TOKENS.fetch(Nginx::Var.new.api)
  r.store["claims"] = tokens.verify(Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
rescue Nginx::Signature::Unavailable
  # There are no keys, so nothing is known about the token. The error log has
  # the reason.
  r.headers_out["Retry-After"] = "5"
  Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
  r.headers_out["WWW-Authenticate"] = e.reason == :missing ? "Bearer" : 'Bearer error="invalid_token"'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
