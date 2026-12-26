# The log handler of /v1/messages (test/conf/conf.d/101-guide-observability.conf).

# The mruby log handlers run first in the log phase, before the handler of
# ngx_otel_module, which reads the span attributes from these variables. A
# stream that ended before an event keeps the default "-" of its variable.
store = Nginx::Request.new.store
v = Nginx::Var.new
v.response_model = store[:response_model].to_s if store[:response_model]
v.usage_input_tokens = store[:input_tokens].to_s if store[:input_tokens]
v.usage_output_tokens = store[:output_tokens].to_s if store[:output_tokens]
