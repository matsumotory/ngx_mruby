# Asks the introspection endpoint of the authorization server (RFC 7662)
# about the Bearer token of the request, and lets the request go on to the API
# with the subject of the token, when the token is active, was issued for this
# API (aud) and has its scope.
audience = "https://api.example.com/documents"
scope = "documents"

r = Nginx::Request.new
scheme, token = r.headers_in["Authorization"].to_s.split(" ", 2)

if scheme.to_s.downcase != "bearer" || token.to_s.empty?
  r.headers_out["WWW-Authenticate"] = 'Bearer realm="documents"'
  Nginx.return Nginx::HTTP_UNAUTHORIZED
else
  # The call states the whole request: no header and no body of the client
  # goes to the authorization server. encode_parameters escapes the token,
  # which the client chose.
  credentials = Nginx::SharedDict["http_api_credentials"].get("gateway")
  res = Nginx::Async::HTTP.sub_request "/_introspect",
    method: "POST",
    body: Nginx::Utils.encode_parameters({ "token" => token, "token_type_hint" => "access_token" }),
    headers: { "Content-Type" => "application/x-www-form-urlencoded",
               "Accept" => "application/json",
               "Authorization" => "Basic #{credentials}" }

  # A service that did not answer 200 with JSON decided nothing: the request
  # does not pass.
  answer = begin
             JSON.parse(res.body) if res.status == 200
           rescue JSON::ParserError
             nil
           end
  subject = answer["sub"] if answer.is_a?(Hash)
  if !answer.is_a?(Hash)
    Nginx.log Nginx::LOG_ERR, "token introspection failed with the status #{res.status}"
    Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
  elsif answer["active"] != true || ![answer["aud"]].flatten.include?(audience)
    r.headers_out["WWW-Authenticate"] = 'Bearer realm="documents", error="invalid_token"'
    Nginx.return Nginx::HTTP_UNAUTHORIZED
  elsif !answer["scope"].to_s.split(" ").include?(scope)
    r.headers_out["WWW-Authenticate"] = "Bearer realm=\"documents\", error=\"insufficient_scope\", scope=\"#{scope}\""
    Nginx.return Nginx::HTTP_FORBIDDEN
  elsif !subject.is_a?(String) || subject.empty? || subject.bytes.any? { |b| b < 0x20 || b == 0x7f }
    # proxy_set_header writes $api_subject into the request to the API as it
    # is, so a subject that does not fit a header decided nothing either.
    Nginx.log Nginx::LOG_ERR, "token introspection gave an active token without a usable subject"
    Nginx.return Nginx::HTTP_SERVICE_UNAVAILABLE
  else
    Nginx::Var.new.set "api_subject", subject
  end
end
