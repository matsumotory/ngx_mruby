# Hook script of test/conf/conf.d/106-http-parser-dup-transfer-encoding.conf
# (port 18242), for test/t/cases/http_parser_dup_te.rb. It parses three fixed
# HTTP messages with HTTP::Parser and writes what the parser did, so the case
# can tell the http_parser with the fix for CVE-2020-8287 from the one without
# it by the values, not by "not 500".
#
# dup_req and dup_res carry two Transfer-Encoding header fields, the second a
# token other than chunked, and a chunked body. The fix clears the chunked
# flag on the second field: parse_request raises
# ArgumentError HPE_INVALID_TRANSFER_ENCODING, and parse_response no longer
# de-chunks the body. Without the fix both read the chunked body "hello".
# one_res has a single Transfer-Encoding: chunked; both de-chunk it, which
# guards ordinary chunked parsing against a regression.

dup_req = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
dup_res = "HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
one_res = "HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"

dreq = begin
  HTTP::Parser.new.parse_request(dup_req)
  "accepted"
rescue => e
  "rejected:#{e.message}"
end
dres = (HTTP::Parser.new.parse_response(dup_res).body == "hello") ? "dechunked" : "notdechunked"
ores = (HTTP::Parser.new.parse_response(one_res).body == "hello") ? "dechunked" : "notdechunked"

Nginx.rputs "dup_req=#{dreq};dup_res=#{dres};one_res=#{ores}"
