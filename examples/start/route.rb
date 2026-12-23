# Local demonstration credentials. Never use these values for a public service.
r = Nginx::Request.new
v = Nginx::Var.new

if r.headers_in["Authorization"] != "Bearer local-client"
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  routes = {
    "mock-model-a" => ["local_api_a", "Bearer local-upstream-a"],
    "mock-model-b" => ["local_api_b", "Bearer local-upstream-b"]
  }
  begin
    # An API could read another model from a body that also has a "Model", so
    # reject_case_variants refuses it, as a body that has "model" twice.
    model = r.body_json("model", reject_case_variants: true)
    route = routes[model]
    if route
      v.selected_model = model
      v.selected_backend = route[0]
      v.upstream_credential = route[1]
      Nginx.return Nginx::DECLINED
    else
      Nginx.return Nginx::HTTP_FORBIDDEN
    end
  rescue Nginx::JSONError
    Nginx.return Nginx::HTTP_BAD_REQUEST
  end
end
