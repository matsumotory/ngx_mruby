# The access handler of the server on port 18284
# (test/conf/conf.d/113-guide-verify-tokens.conf).
r = Nginx::Request.new
begin
  tokens = API_TOKENS.fetch(Nginx::Var.new.api)
  claims = tokens.verify(Nginx::Signature::JWT.bearer(r.headers_in["Authorization"]))
  # for the content handler, the filters and the log handler
  r.store["claims"] = claims
  unless claims["scope"].to_s.split(" ").include?("reports:read")
    r.headers_out["WWW-Authenticate"] = 'Bearer error="insufficient_scope", scope="reports:read"'
    Nginx.return Nginx::HTTP_FORBIDDEN
  end
rescue Nginx::Signature::Error => e
  Nginx.log Nginx::LOG_INFO, "token refused: #{e.reason}"
  r.headers_out["WWW-Authenticate"] = e.reason == :missing ? "Bearer" : 'Bearer error="invalid_token"'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
