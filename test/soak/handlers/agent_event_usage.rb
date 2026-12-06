# Event filter of the event_filter_*, responses_event_filter_50 and
# agent_event_* scenarios (test/soak/nginx.event.conf): reads the usage of
# message_start and message_delta (Messages API) or of a response.* event
# (Responses API) with Nginx::Filter::Event#json and assigns the tokens to
# $agent_input_tokens and $agent_output_tokens. message_delta and
# response.created carry no input tokens; response.created has no usage.
e = Nginx::Filter::Event.new
usage = case e.name
        when 'message_start' then e.json('message', 'usage')
        when 'message_delta' then e.json('usage')
        else e.json('response', 'usage')
        end
if usage
  v = Nginx::Var.new
  v.agent_input_tokens = usage['input_tokens'].to_s if usage['input_tokens']
  v.agent_output_tokens = usage['output_tokens'].to_s
end
