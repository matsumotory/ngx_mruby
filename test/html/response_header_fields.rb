# Hook script of test/conf/conf.d/58-header-fields.conf (port 18299), for
# test/t/cases/response_header_fields.rb. The query names the changes of the
# response headers, in order: "-NAME" is Nginx::Headers_out#delete, and
# "NAME:VALUE" is #[]=.
r = Nginx::Request.new
h = r.headers_out
r.args.to_s.split("&").each do |change|
  if change[0] == "-"
    h.delete change[1..-1]
  else
    name, value = change.split(":", 2)
    h[name] = value
  end
end
