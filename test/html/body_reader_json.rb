# The body reader of /json in test/conf/conf.d/102-body-reader.conf: reads
# the paths of the request header X-Json-Path (a JSON array of paths, each
# an array of path arguments) from the body with Nginx::Filter::Body#json
# and assigns "<class>:<value as JSON>" or "!<exception class>:<message>"
# for each, joined with "|", to $body_reader_seen.
b = Nginx::Filter::Body.new
paths = JSON.parse(Nginx::Request.new.headers_in['X-Json-Path'])
out = paths.map do |path|
  begin
    value = b.json(*path)
    "#{value.class}:#{JSON.generate([value])}"
  rescue => ex
    "!#{ex.class}:#{ex.message}"
  end
end
Nginx::Var.new.body_reader_seen = out.join('|')
