# Config: test/conf/conf.d/97-mruby3-compat.conf
begin
  Nginx.rputs eval([Nginx::Request.new.var.arg_code].pack('H*')).to_s
rescue Exception => e
  Nginx.rputs "#{e.class}: #{e.message}"
end
