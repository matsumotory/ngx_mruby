# The bundled onigmo of mrbgems/mruby-onig-regexp rejects the regexps that
# overflowed onigmo 6.2.0 while it compiled them (CVE-2026-110264): a pattern
# with too many range repeats, and one with too many null checks. The content
# handler at /onig_regexp_cve compiles both, catches the RegexpError and
# answers "rejected,rejected" (test/html/onig_regexp_cve.rb).
#
# Before the bundled onigmo carried the fix, compiling either pattern
# overflowed the offset type and wrote past the allocation: AddressSanitizer
# reported a heap-buffer-overflow in the worker, and the worker could end, so
# the request got no response.
# Config: test/conf/conf.d/107-onig-regexp-cve.conf (port 18255).

t = SimpleTest.new "ngx_mruby test: the bundled onigmo rejects the regexps that overflowed onigmo 6.2.0"

ONIG_REGEXP_CVE_PORT = 18255

# Sends GET path over HTTP/1.0 and returns the connection status and the body.
def onig_regexp_cve_get(path)
  req = "GET #{path} HTTP/1.0\r\nHost: localhost\r\n\r\n"
  status, raw = tcp_client(ONIG_REGEXP_CVE_PORT, req)
  _, body = raw.to_s.split("\r\n\r\n", 2)
  [status, body.to_s]
end

t.assert('onig regexp cve', 'the handler rejects both oversized patterns and the worker answers') do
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
