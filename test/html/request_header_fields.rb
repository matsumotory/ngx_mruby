# Hook script of test/conf/conf.d/58-header-fields.conf (port 18299), for
# test/t/cases/request_header_fields.rb. The query names the changes of the
# request headers, in order: "-NAME" is Nginx::Headers_in#delete, "NAME:VALUE"
# is #[]= with a String, and "NAME:VALUE,VALUE" is #[]= with an Array.
r = Nginx::Request.new
h = r.headers_in
r.args.to_s.split("&").each do |change|
  if change[0] == "-"
    h.delete change[1..-1]
  else
    name, value = change.gsub("+", " ").split(":", 2)
    h[name] = value.include?(",") ? value.split(",") : value
  end
end
Nginx.return Nginx::DECLINED
