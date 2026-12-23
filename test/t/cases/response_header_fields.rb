# The response headers that nginx sends after an output header filter changed
# them with Nginx::Headers_out#delete and #[]=. nginx's own filters run after
# the script: they change the headers that they know (ETag, Accept-Ranges,
# Expires, Cache-Control), and no other header.
# Config: test/conf/conf.d/58-header-fields.conf (port 18299), which runs
# test/html/response_header_fields.rb for the changes that the query names.

t = SimpleTest.new "ngx_mruby test: the response headers that nginx sends after a script changed them"

# The response headers of one request, as a Hash
def response_header_fields(path)
  _, raw = tcp_client(18299, "GET #{path} HTTP/1.0\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n")
  fields = {}
  raw.split("\r\n\r\n", 2).first.to_s.split("\r\n")[1..-1].to_a.each do |line|
    name, value = line.split(': ', 2)
    fields[name] = value
  end
  fields
end

# [what, path, the headers of the response; nil is a header that is not there]
DATE = 'Thu, 01 Jan 2032 00:00:00 GMT'
[
  ['a header added, with gzip', '/response_gzip?X-Added:script', { 'X-Added' => 'script', 'Content-Encoding' => 'gzip' }],
  ['ETag deleted, with gzip', '/response_gzip?-ETag', { 'ETag' => nil, 'Content-Encoding' => 'gzip' }],
  ['ETag deleted and a header added, with gzip', '/response_gzip?-ETag&X-Added:script',
   { 'ETag' => nil, 'X-Added' => 'script', 'Content-Encoding' => 'gzip' }],
  ['ETag deleted and two headers added, with gzip', '/response_gzip?-ETag&X-Added:one&X-Second:two',
   { 'ETag' => nil, 'X-Added' => 'one', 'X-Second' => 'two', 'Content-Encoding' => 'gzip' }],
  ['Accept-Ranges of an upstream deleted and a header added, with gzip', '/response_gzip_proxy?-Accept-Ranges&X-Added:script',
   { 'Accept-Ranges' => nil, 'X-Added' => 'script', 'Content-Encoding' => 'gzip' }],
  ['Cache-Control of an upstream deleted, with expires', '/response_cache_control?-Cache-Control',
   { 'Cache-Control' => nil, 'date in Expires' => true }],
  ['Cache-Control of an upstream deleted and a header added, with expires',
   '/response_cache_control?-Cache-Control&X-Added:script',
   { 'Cache-Control' => nil, 'X-Added' => 'script', 'date in Expires' => true }],
  ['Expires of an upstream deleted and a header added, with expires', '/response_expires?-Expires&X-Added:script',
   { 'X-Added' => 'script', 'Cache-Control' => 'max-age=60' }],
  ['Expires of an upstream, not changed', '/response_expires?X-Added:script',
   { 'X-Added' => 'script', 'Cache-Control' => 'max-age=60', 'date in Expires' => true }],
].each do |what, path, expected|
  t.assert('response header fields', "#{what} (#{path})") do
    fields = response_header_fields(path)
    fields['date in Expires'] = fields['Expires'].to_s.end_with?(' GMT') && fields['Expires'] != DATE
    t.assert_equal expected, expected.keys.inject({}) { |h, name| h.merge(name => fields[name]) }
  end
end

t.report
