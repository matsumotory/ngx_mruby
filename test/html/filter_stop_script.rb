# The header filter and the body filter of /file/ in
# test/conf/conf.d/140-filter-stop.conf. test/t/cases/filter_stop.rb replaces
# it for a while with a script that does not compile, and removes it.
Nginx::Request.new.headers_out["X-Filter"] = "ran"
