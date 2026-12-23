# The hook script of /stores in test/conf/conf.d/162-bundled-gems.conf. The query
# names the check. The answer is the value, or the class of the exception.

r = Nginx::Request.new
missing = r.headers_in["X-User"]
files = Nginx::Var.new.files
value = begin
  case r.args
  when "redis-sadd"   then Redis.allocate.sadd("seen", missing)
  when "redis-host"   then Redis.new(missing, 6379)
  when "vedis-key"
    v = Vedis.new
    v["admin"] = "no"
    keys = ["a b", "a;SET admin yes", "'a'", "007", "a\0b"]
    keys.each { |key| v[key] = "value of #{key}" }
    [v["admin"], keys.all? { |key| v[key] == "value of #{key}" }].inspect
  when "vedis-error"
    v = Vedis.new
    v["key"] = "value"
    begin
      v[""] = "a"
    rescue RuntimeError => e
      message = e.message
    end
    [message, v["key"]].inspect
  when "vedis-table"
    v = Vedis.new
    200.times { |i| v.exec "HSET table#{i} user u#{i}" }
    200.times.count { |i| v.exec("HGET table#{i} user") == "u#{i}" }
  when "cache-delete"
    # what an earlier run has left
    Cache.drop(:filename => files + "/stores.lmc")
    c = Cache.new(:filename => files + "/stores.lmc", :size_mb => 1)
    # the two keys have the same hash
    c["Aa"] = "1"
    c["BB"] = "2"
    [c.delete("BB"), c["Aa"], c.delete("Aa"), c.size].inspect
  when "cache-each"
    # the GC closes the objects of the turns before
    c = Cache.new(:filename => files + "/stores.lmc", :size_mb => 1)
    c["key"] = "value"
    c = nil
    200.times.count { Cache.new(:filename => files + "/stores.lmc", :size_mb => 1)["key"] == "value" }
  when "cache-size"
    Cache.drop(:filename => files + "/stores-size.lmc")
    c = Cache.new(:filename => files + "/stores-size.lmc", :size_mb => 4)
    c["key"] = "value"
    Cache.new(:filename => files + "/stores-size.lmc", :size_mb => 1)["key"]
  when "cache-name"   then Cache.new(:filename => "a" * 2000)
  end
rescue StandardError => e
  e.class.to_s
end
Nginx.rputs value.to_s
