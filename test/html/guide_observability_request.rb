# The access handler of /v1/messages (test/conf/conf.d/101-guide-observability.conf).
# It keeps the model and the streaming mode that the client asks for.

r = Nginx::Request.new
v = Nginx::Var.new
begin
  model = r.body_json("model")
  # The client may write anything here: a long value is no name of a model.
  v.request_model = model if model.is_a?(String) && model.bytesize <= 128
  v.request_stream = "true" if r.body_json("stream") == true
rescue Nginx::JSONError
  # The variables keep their defaults, and the model API answers the request.
end
Nginx.return Nginx::DECLINED
