# An mruby_set directive whose extra arguments interpolate a variable.
# Config: test/conf/conf.d/100-ndk-complex-value-set.conf (port 18220).
# Hook script: test/html/ndk_complex_value_set.rb.
#
# The argument "$host" interpolates a variable, so NDK's ndk_http_rewrite_value
# compiles it through the nginx complex value script codes
# (ngx_http_script_complex_value_code). On the pinned nginx (1.31.11 and
# 1.30.9) the request is answered the same whether or not the vendored NDK
# carries the complex value end code, because ngx_mruby's set handler ignores
# the arguments and returns a fixed string. The end code matters on nginx
# 1.31.3, 1.30.4 and 1.30.5, where the complex value code no longer pushes on
# the stack. This case does not show that: on those versions, at the commit
# before the fix, with the suite's nginx.conf (master_process off), it passed
# with no worker exit, because whether the missing end code reaches memory
# that crashes the worker depends on where the request pool places the script
# engine. The pull request shows the worker exit with a minimal configuration,
# not this case; here the case guards the compiled path on the pinned nginx.

t = SimpleTest.new "ngx_mruby test: mruby_set with an argument that interpolates a variable"

t.assert('ndk complex value set', 'the directive compiles, the argument evaluates, and the handler sets the variable') do
  res = HttpRequest.new.get base(18220) + '/ndk_complex_value/go'
  t.assert_equal 200, res.code
  t.assert_equal '[ndk-cv-ok]', res["body"]
end

# The path has another length each time, and so has the memory of the request.
t.assert('ndk complex value set', 'more arguments than nginx keeps values for, in an "if" block') do
  { 'file' => '[ndk-cv-ok]', 'code' => '[ndk-if-ok]', 'many' => '[ndk-if-ok]' }.each do |name, body|
    40.times do |i|
      res = HttpRequest.new.get base(18220) + "/ndk_if/#{name}/#{'a' * (7 * i + 1)}"
      t.assert_equal 200, res.code
      t.assert_equal body, res["body"]
    end
  end
end

t.report
