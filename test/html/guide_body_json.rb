# The access handler of /v1/messages (test/conf/conf.d/84-guide-body-json.conf).

r = Nginx::Request.new
model = begin
  # Reads the member "model" of the JSON body. The method checks the whole
  # body, but the other members do not become Ruby values. A body that also has
  # a "Model" is refused, as the model API could read that one.
  r.body_json("model", reject_case_variants: true)
rescue Nginx::JSONError
  Nginx.return Nginx::HTTP_BAD_REQUEST
  return
end

if ["claude-opus-5-5", "claude-sonnet-5"].include?(model)
  # The handlers that run later read the model from the store.
  r.store[:model] = model
  Nginx.return Nginx::DECLINED
else
  Nginx.return Nginx::HTTP_FORBIDDEN
end
