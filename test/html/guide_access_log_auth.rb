# The access handler of /api/ (test/conf/conf.d/80-guide-access-log.conf).

accounts = { "demo-key" => { tenant: "acme", plan: :paid } }

r = Nginx::Request.new
account = accounts[r.headers_in["X-API-Key"].to_s]

if account.nil?
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  # The store keeps the Hash as it is for the later handlers of the request.
  r.store[:account] = account
  Nginx.return Nginx::DECLINED
end
