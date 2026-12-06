# The access handler of /api/ (test/conf/conf.d/78-guide-daily-quota.conf).

# The requests that each API key may send in a day. A key that is not
# listed gets 401, so a client cannot fill the zone with made-up keys.
limits = { "demo-free" => 2, "demo-paid" => 10_000 }

r = Nginx::Request.new
key = r.headers_in["X-API-Key"].to_s
limit = limits[key]

if limit.nil?
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  # incr adds 1 and returns the new count in one step, under the lock of
  # the zone, so the requests that all workers receive are all counted.
  # The 86400 seconds start at the first request of the key.
  count = Nginx::SharedDict["quotas"].incr "day:#{key}", 1, 86400
  Nginx.return count > limit ? Nginx::HTTP_TOO_MANY_REQUESTS : Nginx::DECLINED
end
