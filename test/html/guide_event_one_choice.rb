# Lets only a request for a stream with one choice go on: the event filter does
# not see an answer that comes in one JSON body, and its code reads the first
# choice of each chunk.
request = Nginx::Request.new
stream, choices = begin
                    [request.body_json("stream", reject_case_variants: true),
                     request.body_json("n", reject_case_variants: true)]
                  rescue Nginx::JSONError
                    nil
                  end
Nginx.return Nginx::HTTP_BAD_REQUEST unless stream == true && (choices.nil? || choices == 1)
