# onigmo 6.2.0 lets the repeat id (a 16-bit MemNumType) overflow while it
# compiles a regexp with more than 32767 bounded repeats, and the null-check id
# while it compiles one with more than 32767 optional groups under a star: it
# builds the regexp instead of rejecting it, and the overflowed id makes the
# regexp read out of bounds when it is matched (CVE-2026-110264). The maintained
# onigmo that mrbgems/mruby-onig-regexp bundles rejects such a pattern at compile
# with a RegexpError (ONIGERR_TOO_MANY_RANGE_REPEAT / ONIGERR_TOO_MANY_NULL_CHECK).
#
# The content handler at /onig_regexp_cve compiles both patterns, labels each
# "rejected" when OnigRegexp.new raises RegexpError and "compiled" otherwise, and
# answers the two labels joined by a comma (test/html/onig_regexp_cve.rb). With
# the bundled onigmo the body is "rejected,rejected" and the worker stays up;
# with onigmo 6.2.0 both patterns compile, the body is "compiled,compiled", and
# this case fails.
# Config: test/conf/conf.d/107-onig-regexp-cve.conf (port 18255).

t = SimpleTest.new "ngx_mruby test: the bundled onigmo rejects the regexps whose repeat/null-check id overflowed onigmo 6.2.0"

ONIG_REGEXP_CVE_PORT = 18255

# Sends GET path over HTTP/1.0 and returns the connection status and the body.
def onig_regexp_cve_get(path)
  req = "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n"
  status, raw = tcp_client(ONIG_REGEXP_CVE_PORT, req)
  _, body = raw.to_s.split("\r\n\r\n", 2)
  [status, body.to_s]
end

t.assert('onig regexp cve', 'the bundled onigmo rejects both oversized patterns and the worker answers') do
  status, body = onig_regexp_cve_get('/onig_regexp_cve')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected,rejected', body
end

# The worker still answers a second request after the first.
t.assert('onig regexp cve', 'the server answers a second request') do
  status, body = onig_regexp_cve_get('/onig_regexp_cve')
  t.assert_equal 'EOF', status
  t.assert_equal 'rejected,rejected', body
end

t.report
