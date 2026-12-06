# Access handler of the agent_json_read_file scenario
# (test/soak/nginx.agent.conf): three reads of a body in a temporary file
# with Nginx::Request#body_json (the first checks the whole body, the others
# use what it recorded), then the routing of agent_json_read.rb. A request
# whose body does not have these values gets 403.
r = Nginx::Request.new
v = Nginx::Var.new
group = AgentProxy::GROUPS[r.body_json("model")]
if group && r.body_json("max_tokens") == 1024 && r.body_json("messages", 0, "role") == "user"
  v.agent_backend = group
  Nginx.return Nginx::DECLINED
else
  Nginx.return Nginx::HTTP_FORBIDDEN
end
