# The body filter of test/conf/conf.d/141-guide-filter-rescue.conf: adds a
# field to a JSON object. A body that it cannot read goes on as it came.
f = Nginx::Filter.new
begin
  status = JSON.parse(f.body)
  status["served_by"] = "edge"
  f.body = JSON.generate(status)
rescue => e
  Nginx.log Nginx::LOG_WARN, "the body goes on as it came: #{e.message}"
end
