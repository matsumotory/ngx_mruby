# Body reader of the body_reader_* and agent_body_reader scenarios
# (test/soak/nginx.body_reader.conf): reads the usage of the JSON answer of
# the mock (a Messages answer without a stream) with
# Nginx::Filter::Body#json and assigns the tokens to $agent_input_tokens and
# $agent_output_tokens, as agent_event_usage.rb does for the events of a
# stream. An answer without the usage raises: ngx_mruby logs the exception
# at the error level, and that line fails the soak and the measurement.
usage = Nginx::Filter::Body.new.json('usage')
raise 'the body reader found no usage in the answer' unless usage.is_a?(Hash)

v = Nginx::Var.new
v.agent_input_tokens = usage['input_tokens'].to_s
v.agent_output_tokens = usage['output_tokens'].to_s
