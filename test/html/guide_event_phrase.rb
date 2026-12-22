# Sends a delta of the text only when as much text as the refused phrase has
# is held after it, so that no part of the phrase reaches the client.
phrase = "project bluebird"
e = Nginx::Filter::Event.new
store = Nginx::Request.new.store
held = (store[:held] ||= [])     # the text and the data of the deltas not sent yet

if e.name == "content_block_stop"
  e.insert(*held.map { |_, data| ["content_block_delta", data] })
  held.clear
else
  held << [e.json("delta", "text").to_s, e.data]   # no text in a delta of another type
  if held.map { |t, _| t }.join.downcase.include?(phrase)
    e.finish(
      ["content_block_stop",
       JSON.generate({ "type" => "content_block_stop", "index" => e.json("index") })],
      ["message_delta",
       JSON.generate({ "type" => "message_delta",
                       "delta" => { "stop_reason" => "refusal", "stop_sequence" => nil,
                                    "stop_details" => { "type" => "refusal", "category" => nil,
                                                        "explanation" => "Stopped by the gateway." } },
                       "usage" => { "output_tokens" => 0 } })],
      ["message_stop", JSON.generate({ "type" => "message_stop" })])
  else
    e.delete
    rest = held.inject(0) { |sum, h| sum + h[0].size }
    while held[0] && (held[0][0].empty? || rest - held[0][0].size >= phrase.size)
      rest -= held[0][0].size
      e.insert ["content_block_delta", held.shift[1]]
    end
  end
end
