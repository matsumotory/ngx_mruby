# The body reader of /read, /unbuffered, /small and the static file in
# test/conf/conf.d/102-body-reader.conf: assigns
# "<size>|<truncated?>|<content_encoding>|<data in hex, or nil>|<status>"
# to $body_reader_seen.
b = Nginx::Filter::Body.new
d = b.data
seen = [b.size, b.truncated?, b.content_encoding.to_s, d.nil? ? 'nil' : d.unpack1('H*'),
        Nginx::Request.new.var.status]
Nginx::Var.new.body_reader_seen = seen.join('|')
