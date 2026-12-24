# Stands in for the introspection endpoint of an authorization server
# (test/conf/conf.d/113-guide-http-api.conf). It answers a POST of a form
# with the credentials of the gateway, and any other request with 400 or 401.
# The case fills http_api_stand_in with the credentials of the gateway, the
# subject of each token under "subject TOKEN", and under "answer TOKEN" an
# answer to send as it is. It keeps the last form that it received under
# "form".
r = Nginx::Request.new
dict = Nginx::SharedDict["http_api_stand_in"]
form = Nginx::Var.new.request_body.to_s
fields = form.split("&").map { |field| field.split("=", 2) }.to_h

if r.headers_in["Authorization"] != "Basic #{dict.get("gateway")}"
  Nginx.return Nginx::HTTP_UNAUTHORIZED
elsif r.method != "POST" || r.headers_in["Content-Type"] != "application/x-www-form-urlencoded" || !fields.key?("token")
  Nginx.return Nginx::HTTP_BAD_REQUEST
else
  dict.set "form", form
  subject = dict.get("subject #{fields["token"]}")
  r.content_type = "application/json"
  active = { "active" => true, "sub" => subject, "aud" => "https://api.example.com/documents", "scope" => "documents" }
  Nginx.rputs dict.get("answer #{fields["token"]}") || JSON.generate(subject ? active : { "active" => false })
end
