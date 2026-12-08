# The handshake handler of the server on port 18227
# (test/conf/conf.d/86-guide-certificate.conf). The client chooses the
# server name, so the handler only looks it up in the table that the server
# read while nginx read its configuration. A name that is not in the table,
# and a handshake without one (an empty name), keep the certificate of
# ssl_certificate.
ssl = Nginx::SSL.new
pem = GUIDE_CERTIFICATES[ssl.servername]
if pem
  ssl.certificate_data = pem[0]
  ssl.certificate_key_data = pem[1]
end
