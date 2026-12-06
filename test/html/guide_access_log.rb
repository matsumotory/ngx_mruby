# The log handler of /api/ (test/conf/conf.d/80-guide-access-log.conf).

# On 3.0 the log handler runs before access_log, which then writes the
# variables that it assigns. A request that the access handler refused has
# no account, and the variables keep their default "-".
account = Nginx::Request.new.store[:account]
if account
  v = Nginx::Var.new
  v.log_tenant = account[:tenant]
  v.log_plan = account[:plan].to_s
end
