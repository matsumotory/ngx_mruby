# The methods that change the stream, in a filter without the parameter
# change and in a content handler (test/conf/conf.d/114-event-change.conf):
# what each raises goes to error.log and, in the handler, to the client.

e = Nginx::Filter::Event.new
calls = {
  "data=" => lambda { e.data = "x" },
  "delete" => lambda { e.delete },
  "insert" => lambda { e.insert "x" },
  "finish" => lambda { e.finish "x" },
}
lines = calls.map do |name, call|
  begin
    call.call
    "#{name}: nothing raised"
  rescue StandardError => ex
    "#{name}: #{ex.class}: #{ex.message}"
  end
end
lines.each { |line| Nginx.log Nginx::LOG_ERR, "event_change_reads #{line}" }
if Nginx::Request.new.uri == "/outside"
  Nginx.rputs lines.join("\n") + "\n"
end
