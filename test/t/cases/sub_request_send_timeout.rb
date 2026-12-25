# Nginx::Async::HTTP.sub_request for a subrequest that takes longer than
# send_timeout: the time of the subrequest is not a part of the response to the
# client, and the request gets its whole response.
# Config: test/conf/conf.d/154-sub-request-send-timeout.conf (port 18339,
# server name sub-request-send-timeout).

t = SimpleTest.new "ngx_mruby test: a subrequest that takes longer than send_timeout"

leaf = '200 OK|leaf||EOF'
expected = {
  '/content' => ['the output of a content handler', "200 OK|content got slow|#{leaf}"],
  '/content_status' => ['the status of a content handler', "403 Forbidden|a page|#{leaf}"],
  # nginx closes the connection after a 500
  '/content_exception' => ['an exception in a content handler', '500 Internal Server Error|a page|none|||EOF'],
  '/rewrite' => ['the output of a rewrite handler', "200 OK|rewrite got slow|#{leaf}"],
  '/access' => ['the output of an access handler', "200 OK|access got slow|#{leaf}"],
  '/declined_to_return' => ['a return after a rewrite handler', "200 OK|return|#{leaf}"],
  '/declined_to_content' => ['a content handler after a rewrite handler', "200 OK|own|#{leaf}"],
  '/redirect' => ['Nginx.redirect to a location that waits for a subrequest', "200 OK|content got half|#{leaf}"],
  '/rest_declined' => ['a page with an include, later than the rest of send_timeout', "200 OK|[leaf]|#{leaf}"],
  '/rest_redirect' => ['Nginx.redirect to a page with an include, later than the rest of send_timeout',
                       "200 OK|[leaf]|#{leaf}"],
}

# all of them at the same time, in 2 seconds
answers = {}
paths = expected.keys.map { |path| "18339#{path}" }
`REQUEST_HOST=sub-request-send-timeout ruby test/t/cases/_redirect_client.rb /leaf #{paths.join(' ')}`.split("\n").each do |line|
  request, answer = line.split("\t", 2)
  answers[request.sub('18339', '')] = answer
end

expected.each do |path, (name, answer)|
  t.assert('subrequest and send_timeout', name) do
    t.assert_equal answer, answers[path]
  end
end

t.report
