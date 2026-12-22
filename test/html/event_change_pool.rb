# The code of /pool and /pool_buffered of test/conf/conf.d/114-event-change.conf:
# the first word of the data says how the event is changed. The 100th event
# and the event "end" get an event before them with the numbers of the
# request pool.

e = Nginx::Filter::Event.new
s = Nginx::Request.new.store
n = s[:n] = (s[:n] || 0) + 1
way, rest = e.data.split(" ", 2)

if n == 100 || way == "end"
  p = Nginx::Debug.request_pool
  e.insert ["pool", "#{p[:blocks]}/#{p[:large]}"]
end
e.insert "i" if way.start_with?("insert")
e.data = "changed " + rest if way.end_with?("data")
e.delete if way == "delete"
