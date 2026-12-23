# The address that Nginx::Stream.add_listener gives to nginx stays readable
# until nginx has read the whole configuration: the warning about two servers
# with the same name on it has the whole address.
# The configuration is that of test/t/cases/_listen.rb, mode stream_names.

t = SimpleTest.new "ngx_mruby test: the address of Nginx::Stream.add_listener in a message of nginx"

t.assert('stream add_listener', 'nginx names the unix: address in its warning') do
  out = `ruby #{suite_path('test/t/cases/_listen.rb')} stream_names`
  warnings = out.split("\n").select { |l| l.include?('conflicting server name') }
  t.assert_equal 1, warnings.size, out
  t.assert_include warnings[0].to_s, 'conflicting server name "names.example.test" on unix:a_socket_of_two_servers.sock, ignored'
  t.assert_include out, 'test is successful'
end

t.report
