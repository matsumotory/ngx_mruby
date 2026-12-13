# The content handler of test/conf/conf.d/105-match-state.conf. The last match
# ($~, $1, $& and Regexp.last_match) and $? belong to the request: each
# location below prints what its handler reads at a given point.
# Cases: test/t/cases/match_state.rb.

request = Nginx::Request.new

# What the request has as its last match, without a match of its own
state = lambda do
  last = Regexp.last_match
  [$~ && $~[0], $1, $&, last && last[1]].inspect
end

# Waits until the block is true, 1 ms at a time and at most 5 seconds
wait_until = lambda do |condition|
  5000.times do
    break if condition.call
    Nginx::Async.sleep 1
  end
end

case request.uri
when '/match_state/fresh'
  # no match in this request
  Nginx.rputs state.call

when '/match_state/match'
  request.args =~ /id=(\w+)/
  Nginx.rputs state.call

when '/match_state/way'
  # one of the methods that match, and the last match after a wait. The blocks
  # raise because the last match is nil after a #gsub, #sub or #scan that has
  # gone through the text.
  text = 'id=way'
  re = /(\w+)=/
  case way = request.args
  when 'regexp_match' then re.match(text)
  when 'regexp_eqq' then re === text
  when 'string_match' then text.match(re)
  when 'string_eq_tilde' then text =~ re
  when 'string_index' then text.index(re)
  when 'string_aref' then text[re]
  when /split\z/ then text.send(way, re, 2)
  else
    begin
      text.send(way, re) { raise way }
    rescue => e
      raise unless e.message == way
    end
  end
  Nginx::Async.sleep 1
  Nginx.rputs [$~ && $~[0], $1].inspect

when '/match_state/reset'
  $match_state_first = $match_state_second = nil
  Nginx.rputs 'reset'

when '/match_state/first'
  # matches, and waits until the request of /second has matched
  start = state.call
  request.args =~ /id=(\w+)/
  $match_state_first = true
  wait_until.call(-> { $match_state_second })
  Nginx.rputs "start=#{start} after the wait=#{state.call}"

when '/match_state/second'
  # matches while the request of /first waits, and waits until that one has
  # ended
  wait_until.call(-> { $match_state_first })
  start = state.call
  request.args =~ /id=(\w+)/
  $match_state_second = true
  Nginx::Async.sleep 200
  Nginx.rputs "start=#{start} after the wait=#{state.call}"

when '/match_state/no_match_before_the_wait'
  # no match before the wait, during which the request of /second matches
  $match_state_first = true
  wait_until.call(-> { $match_state_second })
  before = state.call
  request.args =~ /id=(\w+)/
  Nginx::Async.sleep 1
  Nginx.rputs "after the wait=#{before} after a match and a wait=#{state.call}"

when '/match_state/failed_match'
  # a match that fails sets $~ to nil for the request
  request.args =~ /id=(\w+)/
  request.args =~ /nothing=(\w+)/
  Nginx::Async.sleep 1
  Nginx.rputs state.call

when '/match_state/parent'
  # A handler runs one subrequest: Nginx::Async::HTTP.sub_request is not
  # available after the response of a subrequest has resumed it. args names
  # the location of the child.
  child, id = request.args.split('&')
  id =~ /id=(\w+)/
  Nginx::Async::HTTP.sub_request "/match_state/#{child}", 'id=child'
  Nginx.rputs "child=#{Nginx::Async::HTTP.last_response.body} parent=#{state.call}"

when '/match_state/raise'
  request.args =~ /id=(\w+)/
  raise 'raised after a match'

when '/match_state/raise_after_wait'
  request.args =~ /id=(\w+)/
  Nginx::Async.sleep 1
  raise "raised after a match and a wait: #{$1}"

when '/match_state/mirrored'
  # waits until the request that it mirrors ends, which ends this handler
  request.args =~ /id=(\w+)/
  $match_state_mirrored = 'waits'
  Nginx::Async.sleep 10000
  $match_state_mirrored = 'resumed'
  Nginx.rputs 'resumed'

when '/match_state/slow'
  Nginx::Async.sleep 1000
  Nginx.rputs 'slow'

when '/match_state/mirrored_state'
  Nginx.rputs "mirrored=#{$match_state_mirrored}"

when '/match_state/log_read'
  # what the last log handler of /log_after_rputs or /phases read
  Nginx.rputs $match_state_log.to_s
  $match_state_log = nil

when '/match_state/live_objects'
  # the objects that the GC finds alive, after a full GC
  GC.start
  counts = ObjectSpace.count_objects
  Nginx.rputs (counts[:TOTAL] - counts[:FREE]).to_s

when '/match_state/method'
  # a match of a method that the handler calls is the request's, too
  def match_state_of_a_method(text)
    text =~ /id=(\w+)/
  end
  match_state_of_a_method(request.args)
  Nginx::Async.sleep 1
  Nginx.rputs state.call

when '/match_state/command'
  # The child ends while close waits for it: nginx's handler of SIGCHLD takes
  # the status of a child that ends earlier, and $? would stay nil.
  IO.popen("sleep 0.3; exit #{request.args}").close
  before = $?.exitstatus
  if request.sub_request?
    Nginx.rputs before.to_s
  else
    Nginx::Async::HTTP.sub_request '/match_state/command', '4'
    Nginx.rputs "child=#{Nginx::Async::HTTP.last_response.body} before the wait=#{before} after the wait=#{$?.exitstatus}"
  end

when '/match_state/command_fresh'
  Nginx.rputs $?.inspect

# mruby-onig-regexp lets a script keep it from setting the global variables:
# Regexp.last_match still gives the last match.
when '/match_state/only_last_match'
  Regexp.set_global_variables = false
  start = state.call
  request.args =~ /id=(\w+)/
  Nginx::Async.sleep 1
  Nginx.rputs "start=#{start} after the wait=#{state.call}"

when '/match_state/only_last_match_parent'
  request.args =~ /id=(\w+)/
  Nginx::Async::HTTP.sub_request '/match_state/match', 'id=child'
  Nginx.rputs "child=#{Nginx::Async::HTTP.last_response.body} parent=#{state.call}"

when '/match_state/set_global_variables'
  Regexp.set_global_variables = true
  Nginx.rputs Regexp.set_global_variables?.inspect

when '/match_state/cleared'
  # the variables that the script clears, and a match after that
  request.args =~ /id=(\w+)/
  Regexp.clear_global_variables
  cleared = [$~, $1]
  request.args =~ /id=(\w+)/
  matched = state.call
  Nginx.remove_global_variable '$~'
  removed = [$~, $1]
  request.args =~ /id=(\w+)/
  Nginx.rputs "cleared=#{cleared.inspect} matched=#{matched} removed=#{removed.inspect} matched=#{state.call}"

when '/match_state/assigned'
  match = /id=(\w+)/.match(request.args)
  $~ = nil
  nothing = [$~, $1]
  $~ = match
  groups = []
  'ab'.gsub(/(\w)/) { groups << $1; $~ = nil; '' }
  nothing << groups
  $~ = match
  Regexp.last_match = match
  Nginx::Async.sleep 1
  Nginx.rputs "nil=#{nothing.inspect} a match=#{state.call}"
end
