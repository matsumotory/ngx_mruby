# Lets only a request for a stream go on: the event filter does not see an
# answer that comes in one JSON body.
stream = begin
           Nginx::Request.new.body_json("stream")
         rescue Nginx::JSONError
           nil
         end
Nginx.return Nginx::HTTP_BAD_REQUEST unless stream == true
