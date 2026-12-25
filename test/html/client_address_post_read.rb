# Hook script of test/conf/conf.d/145-client-address.conf (port 18353), for
# test/t/cases/client_address.rb.

Userdata.new.client_address += ['file', Nginx::Connection.new.remote_ip]
Nginx::Headers_in.new['X-Forwarded-For'] = '198.51.100.7'
Nginx.return Nginx::DECLINED
