# The code of the event filters of test/conf/conf.d/114-event-change.conf.
# The request header X-Ops has, as JSON, the operations for the events that
# the code runs for: the key is the number of the event, or "*" for every
# event without an entry of its own. An operation is an Array with its name
# and its arguments. An argument is the data of an event in hex, or an Array
# of the name and the data of an event in hex, with null for no name; that
# of "repeat" is how many times the first 8 bytes of the data are sent.

r = Nginx::Request.new
e = Nginx::Filter::Event.new
v = Nginx::Var.new
store = r.store
ops = (store[:ops] ||= JSON.parse(r.headers_in["X-Ops"] || "{}"))
n = store[:n] = (store[:n] || 0) + 1

bytes = lambda { |hex| hex && [hex].pack("H*") }
event = lambda { |arg| arg.is_a?(Array) ? arg.map(&bytes) : bytes.call(arg) }

# A test with a long stream sets X-Quiet: a variable takes memory of the
# request at each assignment.
unless r.headers_in["X-Quiet"]
  v.event_change_seen = v.event_change_seen + e.name.unpack1("H*") + ":" + e.data.unpack1("H*") + ";"
end
(ops[n.to_s] || ops["*"] || []).each do |op, *args|
  case op
  when "data" then e.data = event.call(args[0])
  when "repeat" then e.data = e.data[0, 8] * args[0]
  when "delete" then e.delete
  when "insert" then e.insert(*args.map(&event))
  when "finish" then e.finish(*args.map(&event))
  when "raise" then raise "event_change: raised"
  when "yield" then Fiber.yield
  when "read"
    # The event as it came, also after a change.
    e.insert "name=#{e.name} data=#{e.data}"
  end
end

# X-Bad has, as JSON, a method and an argument that it refuses, for the first
# event: what the call raises goes to the client as an event.
if n == 1 && r.headers_in["X-Bad"]
  method, arg = JSON.parse(r.headers_in["X-Bad"])
  begin
    case method
    when "data" then e.data = arg
    when "insert" then e.insert("first", arg)
    when "finish" then e.finish("first", arg)
    end
    e.insert "nothing raised"
  rescue StandardError => ex
    e.insert "#{ex.class}: #{ex.message}"
  end
end
