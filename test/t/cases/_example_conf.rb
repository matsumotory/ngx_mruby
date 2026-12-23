#!/usr/bin/env ruby
# Runs an nginx of its own (test/t/cases/_private_nginx.rb) with the locations
# of example/nginx.conf that choose where a request goes, and prints what they
# answer. It runs with CRuby, like the other helpers in this directory, for
# test/t/cases/example_conf.rb.
#
# Usage: ruby test/t/cases/_example_conf.rb
#
# Port: 18370. The files are in the directory of the nginx: static/hello and
# others for the location /static/, and the file other beside static/.
#
# The script prints one line "KEY=STATUS|LOCATION|BODY" for each request below,
# with the body of a 200 only, and the lines that private_nginx describes.

require_relative '_private_nginx'

EXAMPLE = File.read('example/nginx.conf')

# The block of a location, as the example has it.
def example_location(name)
  EXAMPLE[/^        location #{Regexp.escape(name)} \{\n.*?^        \}\n/m] or raise "no location #{name} in the example"
end

REQUESTS = {
  'redirect_path' => '/redirect?to=vars',
  'redirect_url' => '/redirect?to=nginx',
  'redirect_none' => '/redirect',
  'redirect_other_name' => '/redirect?to=other',
  'redirect_url_of_client' => '/redirect?to=http://www.example.com/',
  'redirect_path_of_client' => '/redirect?to=/static/hello',
  'redirect_url_parameter' => '/redirect?url=/static/hello',
  'dynamic_name' => '/redirect/internal/dynamic/path?path=hello',
  'dynamic_none' => '/redirect/internal/dynamic/path',
  'dynamic_empty' => '/redirect/internal/dynamic/path?path=',
  'dynamic_missing' => '/redirect/internal/dynamic/path?path=no-page_1',
  'dynamic_parent' => '/redirect/internal/dynamic/path?path=../other',
  'dynamic_slash' => '/redirect/internal/dynamic/path?path=sub/hello',
  'dynamic_dot' => '/redirect/internal/dynamic/path?path=hello.html',
  'dynamic_encoded' => '/redirect/internal/dynamic/path?path=hello%0a'
}.freeze

dir = File.join(ENV.fetch('NGINX_INSTALL_DIR'), 'private_nginx', 'example_conf')
private_nginx('example_conf', <<~CONF) do |nginx, result|
  http {
      access_log off;
      server {
          listen 127.0.0.1:18370;
          #{['/redirect', '/redirect/internal/dynamic/path', '/vars'].map { |name| example_location(name) }.join}
          #{example_location('/static/').sub('/path/to/static/', "#{dir}/static/")}
      }
  }
CONF
  FileUtils.mkdir_p(File.join(nginx.dir, 'static', 'sub'))
  %w[static/hello static/hello.html static/sub/hello].each { |f| File.write(File.join(nginx.dir, f), 'the static file') }
  File.write(File.join(nginx.dir, 'other'), 'the other file')
  REQUESTS.each do |key, target|
    raw = nginx.exchange(nginx.tcp(18370), "GET #{target} HTTP/1.0\r\nHost: localhost\r\n\r\n")
    head, body = raw.split("\r\n\r\n", 2)
    status = head.to_s[%r{\AHTTP/1\.1 (\d+)}, 1]
    result[key] = [status, head.to_s[/^Location: (\S+)/, 1], status == '200' ? body[0, 16] : nil].join('|')
  end
end
