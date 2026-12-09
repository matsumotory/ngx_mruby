# The body reader: mruby_output_body_reader{,_code} and Nginx::Filter::Body.
# Config: test/conf/conf.d/102-body-reader.conf (ports 18230 and 18231).
# Hooks: test/html/body_reader_*.rb. Client and raw upstream (port 18232):
# test/t/cases/_body_reader_client.rb (CRuby), which prints "key=value"
# lines, "ok" for a check that it made itself, or what differed.

t = SimpleTest.new "ngx_mruby test: body reader"

body_reader = {}
`ruby #{suite_path('test/t/cases/_body_reader_client.rb')}`.split("\n").each do |line|
  key, value = line.split("=", 2)
  body_reader[key] = value
end

{
  'the client gets the bytes of the upstream unchanged, and the code reads them all' =>
    %w[chunked_read_one chunked_read_bytes chunked_read_big chunked_unbuffered_one chunked_unbuffered_bytes
       chunked_unbuffered_big length_read_one length_read_bytes length_read_big length_unbuffered_one
       length_unbuffered_bytes length_unbuffered_big],
  'max_size keeps the first bytes and marks the body as truncated' => %w[small_16 small_17 small_40],
  'json reads values, and raises for a truncated, invalid or empty body' =>
    %w[json_values json_truncated json_invalid json_empty],
  'an empty body and a status that is not 2xx run the code' => %w[empty_chunked empty_length status_404],
  'a response with Content-Encoding passes unchanged and is not kept' => %w[encoded encoded_json identity],
  'a HEAD response, a relayed 204 or 304 and a response cut by the upstream run no code' =>
    %w[head status_204 status_304 upstream_closed],
  'a static file is read from the file, and a range of it as nginx sends it' =>
    %w[static_file static_file_range static_file_ranges],
  'an exception is logged and the response goes on' => %w[raise],
  'what the code may call, and Nginx::Filter::Body outside a body reader' => %w[calls outside],
  'with an mruby body filter, the reader reads the bytes before it and cannot change the head' =>
    %w[with_body_filter],
  'the reader runs before an mruby body filter sends the response, also for a relayed 206' =>
    %w[order_buffered order_unbuffered order_partial_buffered order_partial_unbuffered],
  'the server level, a location of its own and an SSI subrequest' => %w[inherit own ssi],
}.each do |what, keys|
  keys.each do |key|
    t.assert('ngx_mruby - body reader', "#{what}: #{key}") do
      t.assert_nil body_reader['error']
      t.assert_equal 'ok', body_reader[key]
    end
  end
end

t.report
