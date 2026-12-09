# The body reader of /calls in test/conf/conf.d/102-body-reader.conf:
# assigns "<what>=<result>,..." to $body_reader_seen, with "ok", the value,
# or the class of the exception for the calls that a reader may or may not
# make.
r = Nginx::Request.new
v = Nginx::Var.new
out = []
[
  ['rputs', -> { Nginx.rputs 'x' }],
  ['header', -> { r.headers_out['X-Body-Reader'] = 'set' }],
  ['async', -> { Nginx::Async.sleep 1 }],
  ['body', -> { Nginx::Filter.new.body }],
  ['event', -> { Nginx::Filter::Event.new.data }],
  ['redirect', -> { Nginx.redirect 'http://example.com/' }],
  ['uri', -> { r.uri }],
  ['header_in', -> { r.headers_in['X-Case'].to_s.empty? ? 'empty' : 'set' }],
  ['store', -> { r.store[:body_reader] = 1 }],
  ['dict', -> { Nginx::SharedDict['body_reader'].incr('responses').to_s }],
  ['log', -> { Nginx.log Nginx::LOG_INFO, 'body reader test log' }],
].each do |what, call|
  begin
    value = call.call
    out << "#{what}=#{value.is_a?(String) ? value : 'ok'}"
  rescue => e
    out << "#{what}=#{e.class}"
  end
end
v.body_reader_seen = out.join(',')
