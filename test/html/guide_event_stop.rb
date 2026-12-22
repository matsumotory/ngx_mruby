# Ends the answer at the event that completes a refused word. The end of the
# text before the event is kept in the store, because a word can come in
# several events.
refused = "bluebird"
e = Nginx::Filter::Event.new

unless e.data == "[DONE]"        # the last event of the API is not JSON
  store = Nginx::Request.new.store
  text = store[:tail].to_s + e.json("choices", 0, "delta", "content").to_s

  if text.downcase.include?(refused)
    last = { "id" => e.json("id"), "object" => "chat.completion.chunk",
             "created" => e.json("created"), "model" => e.json("model"),
             "choices" => [{ "index" => 0, "delta" => {}, "finish_reason" => "content_filter" }] }
    e.finish JSON.generate(last), "[DONE]"
  else
    store[:tail] = text.size < refused.size ? text : text[-refused.size..-1]
  end
end
