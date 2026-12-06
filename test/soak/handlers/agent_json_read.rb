# Access handler of the json_read_* scenarios (test/soak/nginx.agent.conf):
# reads the "model" of the JSON body with Nginx::Request#body_json, looks up
# its upstream block and sets $agent_backend for proxy_pass, as
# agent_route.rb does with JSON.parse. A model without an upstream block
# gets 403; a body that is not valid JSON raises Nginx::JSONError (500).
r = Nginx::Request.new
v = Nginx::Var.new
group = AgentProxy::GROUPS[r.body_json("model")]
if group
  v.agent_backend = group
  Nginx.return Nginx::DECLINED
else
  Nginx.return Nginx::HTTP_FORBIDDEN
end
