# The sample of Nginx::Signature::Keys#verify in
# docs/class_and_method/README.md, for the location /webhook of
# test/conf/conf.d/112-signature.conf. The case signature.rb compares the lines
# below with those of the reference.

# A webhook whose sender signs "timestamp.body" with Ed25519 and sends the
# signature in base64 with its padding (=). The location has
# mruby_enable_read_request_body on, and client_body_buffer_size is at least
# the largest body that the sender may send.
r = Nginx::Request.new
body = r.body
time = r.headers_in["X-Example-Timestamp"].to_s
signature = r.headers_in["X-Example-Signature"].to_s.unpack("m")[0]
# Digits only: the signature covers the joined text and does not say where the
# time ends, so a part of the body could be moved into the time. And at most
# five minutes from now, so that a copy of the request is refused after that.
# The body is nil when nginx wrote it to a temporary file, because it is larger
# than client_body_buffer_size: without the check, "#{body}" would be empty and
# the signature of an empty body would do for it.
unless body && time =~ /\A[0-9]+\z/ && (Time.now.to_i - time.to_i).abs <= 300
  Nginx.return Nginx::HTTP_UNAUTHORIZED
  return
end
begin
  $hook_keys.verify "Ed25519", signature, "#{time}.#{body}"
rescue Nginx::Signature::Error
  Nginx.return Nginx::HTTP_UNAUTHORIZED
end
