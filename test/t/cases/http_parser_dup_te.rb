# mruby-http's bundled http_parser has the fix for CVE-2020-8287: a second
# Transfer-Encoding header field clears the chunked flag. The handler
# test/html/http_parser_dup_te.rb parses three fixed messages with
# HTTP::Parser and writes what the parser did; this case asserts the fixed
# behavior. Config: test/conf/conf.d/106-http-parser-dup-transfer-encoding.conf
# (port 18242).
#
# With the http_parser that mattn/mruby-http bundles (without the fix) the body
# is "dup_req=accepted;dup_res=dechunked;one_res=dechunked": the smuggled
# chunked body is read, so this case fails. With the fix the body is
# "dup_req=rejected:HPE_INVALID_TRANSFER_ENCODING;dup_res=notdechunked;
# one_res=dechunked": the duplicate-Transfer-Encoding request is rejected and
# the response is not de-chunked, while a single Transfer-Encoding: chunked is
# still de-chunked (one_res=dechunked guards that against a regression).

t = SimpleTest.new "ngx_mruby test: mruby-http rejects a smuggled Transfer-Encoding (CVE-2020-8287)"

t.assert('http_parser duplicate Transfer-Encoding', 'a second Transfer-Encoding field clears the chunked flag') do
  res = HttpRequest.new.get base(18242) + '/'
  t.assert_equal 200, res.code
  t.assert_equal 'dup_req=rejected:HPE_INVALID_TRANSFER_ENCODING;dup_res=notdechunked;one_res=dechunked', res["body"]
end

t.report
