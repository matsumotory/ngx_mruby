# The rewrite handler of /search on port 18282
# (test/conf/conf.d/120-guide-signed-agents.conf): writes the URL of the agent
# into $agent when the request has a good signature of it.
r = Nginx::Request.new
if r.headers_in["Signature-Input"]
  refused = Nginx::SharedDict["refused_signatures"]
  address = Nginx::Connection.new.remote_ip
  # limit_req runs after this handler, so it counts no request that is refused
  # here. An address has ten of them in a minute. After that, nothing is
  # verified for it, and its requests go on as those without a signature.
  if refused.get(address).to_i < 10
    begin
      v = Nginx::Var.new
      v.set "agent", SIGNED_AGENTS.fetch(v.site).verify(r).agent
    rescue Nginx::Signature::Invalid => e
      # :missing: the signature is one for another purpose
      unless e.reason == :missing
        refused.incr address, 1, 60
        Nginx.log Nginx::LOG_INFO, "agent signature refused: #{e.reason}"
        Nginx.return Nginx::HTTP_FORBIDDEN
      end
    rescue Nginx::Signature::Error => e
      # Not verified: the agent or its key is not known here, or the keys could
      # not be fetched. The request goes on as one without a signature.
      Nginx.log Nginx::LOG_INFO, "agent signature not verified: #{e.reason}"
    end
  end
end
