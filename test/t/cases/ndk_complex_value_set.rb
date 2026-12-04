# An mruby_set directive whose extra arguments interpolate a variable.
# Config: test/conf/conf.d/100-ndk-complex-value-set.conf (port 18220).
# Hook script: test/html/ndk_complex_value_set.rb.
#
# The argument "$host" interpolates a variable, so NDK's ndk_http_rewrite_value
# compiles it through the nginx complex value script codes
# (ngx_http_script_complex_value_code). On the pinned nginx (1.31.8 and
# 1.30.6) the request is answered the same whether or not the vendored NDK
# carries the complex value end code, because ngx_mruby's set handler ignores
# the arguments and returns a fixed string. The end code matters on nginx
# 1.31.3 and 1.30.4, where its absence ends the worker; a build on those
# versions shows that, so this case guards the compiled path on the pinned
# nginx and does not depend on the nginx version.

t = SimpleTest.new "ngx_mruby test: mruby_set with an argument that interpolates a variable"

t.assert('ndk complex value set', 'the directive compiles, the argument evaluates, and the handler sets the variable') do
  res = HttpRequest.new.get base(18220) + '/ndk_complex_value/go'
  t.assert_equal 200, res.code
  t.assert_equal '[ndk-cv-ok]', res["body"]
end

t.report
