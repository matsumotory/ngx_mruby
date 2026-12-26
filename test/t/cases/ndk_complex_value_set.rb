# mruby_set and mruby_set_code directives with arguments after the script. The
# handler does not use them, and nginx does not evaluate them.
# Config: test/conf/conf.d/100-ndk-complex-value-set.conf (port 18220).
# Hook script: test/html/ndk_complex_value_set.rb.

t = SimpleTest.new "ngx_mruby test: mruby_set with arguments after the script"

t.assert('ndk complex value set', 'the directive takes the arguments, and the handler sets the variable') do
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
