# The rewrite handler of / (test/conf/conf.d/82-guide-upstream-headers.conf).

# The API keys, each with its tenant. A key that is not listed gets 401.
tenants = { "demo-acme" => "acme", "demo-globex" => "globex" }

r = Nginx::Request.new
tenant = tenants[r.headers_in["X-API-Key"].to_s]

if tenant.nil?
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  # A header that no proxy_set_header of the location sets reaches the
  # upstream as the script sets it; the client's own X-Tenant is replaced.
  r.headers_in["X-Tenant"] = tenant

  # proxy_set_header of the location sets X-Gateway as well. On v3 the
  # upstream gets only the line of proxy_set_header; v2 sent this line too,
  # and the upstream got two X-Gateway lines.
  r.headers_in["X-Gateway"] = "ruby"

  # Host is set by proxy_set_header, so the script gives its value through a
  # variable. A Host that the script put into headers_in would not be sent.
  Nginx::Var.new.backend_host = "#{tenant}.orders.internal"
  Nginx.return Nginx::DECLINED
end
