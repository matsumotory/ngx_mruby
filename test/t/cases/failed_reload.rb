# The output filters of a worker that nginx starts after a failed reload.
# test/t/cases/_workers.rb starts that nginx, reloads it with configurations
# that nginx cannot take, ends the worker after each, and prints what the next
# worker answers; this file checks it. Config:
# test/conf/workers/failed_reload.conf (port 18369). workers_nginx is in
# test/t/cases/_prelude.rb.

t = SimpleTest.new "ngx_mruby test: a new worker after a failed reload"

FAILED_RELOAD_RUN = workers_nginx('failed_reload')

# [status line, header fields (names in lower case), body] of the response to
# the request name of a stage
def failed_reload_response(stage, name)
  raw = [(FAILED_RELOAD_RUN["response #{stage} #{name}"] || [])[0].to_s].pack('H*')
  head, body = raw.split("\r\n\r\n", 2)
  lines = head.to_s.split("\r\n")
  fields = {}
  (lines[1..-1] || []).each do |line|
    key, value = line.split(':', 2)
    fields[key.downcase] = value.to_s.strip
  end
  [lines[0], fields, body]
end

# start: before any reload. after_http: after a reload that failed behind an
# http {} block without an mruby output filter. header_only: the same with an
# mruby output header filter. charset_map: after a reload that failed in a
# module of nginx that comes before ngx_mruby. init_raises: after one more,
# whose mruby_init_code raised. variable_taken: after a reload that failed at
# the check of mruby_variable.
FAILED_RELOAD_STAGES = %w[start after_http header_only charset_map init_raises variable_taken]

FAILED_RELOAD_STAGES.each_with_index do |stage, i|
  t.assert('failed reload - a worker runs the output filters of its configuration', stage) do
    status, fields, body = failed_reload_response(stage, 'masked')
    t.assert_equal 'HTTP/1.1 200 OK', status
    t.assert_equal '8', fields['content-length']
    t.assert_equal "id=****\n", body

    status, fields, body = failed_reload_response(stage, 'marked')
    t.assert_equal 'HTTP/1.1 200 OK', status
    t.assert_equal 'ran', fields['x-filter']
    t.assert_equal "id=1234\n", body

    status, _, body = failed_reload_response(stage, 'event')
    t.assert_equal 'HTTP/1.1 200 OK', status
    # sent chunked: the filter may change the length
    t.assert_true body.include?("data: id=****\n\n")
    t.assert_false body.include?('1234')

    status, _, body = failed_reload_response(stage, 'read')
    t.assert_equal 'HTTP/1.1 200 OK', status
    t.assert_equal "id=1234\n", body
    # the body reader has run once for this worker and for each one before
    t.assert_equal (i + 1).to_s, (FAILED_RELOAD_RUN["readers #{stage}"] || [])[0]
  end

  t.assert('failed reload - a worker runs the output filters of nginx', stage) do
    status, fields, body = failed_reload_response(stage, 'range')
    t.assert_equal 'HTTP/1.1 206 Partial Content', status
    t.assert_equal '4', fields['content-length']
    t.assert_equal 'bytes 3-6/8', fields['content-range']
    t.assert_equal '1234', body

    status, _, body = failed_reload_response(stage, 'not_modified')
    t.assert_equal 'HTTP/1.1 304 Not Modified', status
    t.assert_equal '', body
  end
end

t.assert('failed reload - the run of the nginx') do
  t.assert_nil FAILED_RELOAD_RUN['error']
  # nginx took none of the configurations, and each stage has a worker of its own
  t.assert_equal FAILED_RELOAD_STAGES.size - 1, (FAILED_RELOAD_RUN['reload_error'] || []).size
  workers = FAILED_RELOAD_STAGES.map { |stage| (FAILED_RELOAD_RUN["worker #{stage}"] || [])[0].to_s }
  t.assert_equal workers.size, workers.uniq.size
  t.assert_equal ["master exited 0; #{workers.size} of #{workers.size} workers ended"], FAILED_RELOAD_RUN['exit']
  t.assert_nil FAILED_RELOAD_RUN['sanitizer']
  (FAILED_RELOAD_RUN['valgrind'] || []).each { |summary| t.assert_equal '0', summary.split(':', 2)[1] }
end

t.report
