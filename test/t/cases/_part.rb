# frozen_string_literal: true

# The case files of one part of the suite, for TEST_SH_PART of test.sh
# ("TEST_SH_PART" in docs/test/README.md):
#
#   ruby test/t/cases/_part.rb K/N         # checks K/N, prints nothing
#   ruby test/t/cases/_part.rb K/N DIR     # the case files of DIR of part K
#
# The cases are those that test.sh runs: every *.rb of DIR whose name does not
# start with "_". They are split into N groups by their weight, the heaviest
# first, each into the lightest group at that point (the first of equals), so
# that every case is in exactly one group and the groups take about the same
# time. test/ci/part_test.sh checks this.
module SuitePart
  # Seconds under valgrind, in the cell of nginx 1.31.11 with the static module:
  # the longer time of CI runs 52143310207 and 51989598969. Only the cases that
  # took 10 seconds or more are listed. The longer time, because the time of a
  # case depends on what ran before it in the same nginx, which changes with the
  # parts: with the same code, mcp_checks.rb took 650 seconds in part 2 of 2 and
  # 1249 in part 1 of 2. In the first run, part 1 of 2 reached the limit of the
  # job in signature_remote_keys.rb: the times of that case and of the cases
  # after it in that part are from the second run. event_change.rb (1379 seconds
  # there) and mcp_checks.rb (1249) send fewer requests under valgrind since these
  # runs: their weights are the times with the share that is left of their time,
  # 582 of 1133 seconds and 434 of 534, measured in a container on linux/arm64.
  # hash_many_names.rb had not got an nginx of its own then: the collections of
  # the cases after it no longer go through the heap that it leaves behind.
  # These cases keep the weights from before.
  WEIGHTS = {
    'mcp_checks.rb' => 1015,
    'event_change.rb' => 708,
    'shared_dict.rb' => 419,
    'signature_http_message.rb' => 362,
    'signature_remote_keys.rb' => 324,
    'signature.rb' => 250,
    'mcp_tool_profiles.rb' => 224,
    'event_filter.rb' => 126,
    'mcp_tool_authorization.rb' => 124,
    'rack_env.rb' => 85,
    'number_strings.rb' => 79,
    'mcp_gateway.rb' => 71,
    'regexp_bounds.rb' => 58,
    'sub_request_options.rb' => 56,
    'response_framing.rb' => 55,
    'filter_stop.rb' => 38,
    'hash_many_names.rb' => 38,
    'home_gateway.rb' => 38,
    'http2_http3.rb' => 37,
    'request_body_later.rb' => 34,
    'gem_digest_secure_random.rb' => 22,
    'headers_all.rb' => 21,
    'guide_signed_agents.rb' => 20,
    'guides.rb' => 20,
    'request_body_limit.rb' => 18,
    'core_ext.rb' => 17,
    'async_resume_result.rb' => 14,
    'gc_wide_arrays.rb' => 14,
    'match_state.rb' => 14,
    'request_header_fields.rb' => 14,
    'upstream_first_byte_timeout.rb' => 14,
    'onig_regexp_cve.rb' => 13,
    'workers.rb' => 13,
    'body_json.rb' => 12,
    'const_lookup.rb' => 11,
    'request_body_variable.rb' => 11
  }.freeze
  DEFAULT_WEIGHT = 5
  # The weight of test/t/ngx_mruby.rb and the start of nginx, which part 1 runs
  # before its cases.
  MAIN_WEIGHT = 56

  def self.parse(spec)
    match = /\A([1-9][0-9]*)\/([1-9][0-9]*)\z/.match(spec)
    part, parts = match && match.captures.map(&:to_i)
    abort "_part.rb: TEST_SH_PART must be K/N with 1 <= K <= N, not #{spec.inspect}" unless match && part <= parts
    [part, parts]
  end

  def self.cases(dir)
    Dir.children(dir).select { |name| name.end_with?('.rb') && !name.start_with?('_') }.sort
  end

  def self.split(names, parts)
    groups = Array.new(parts) { [] }
    loads = Array.new(parts, 0)
    loads[0] = MAIN_WEIGHT
    names.sort_by { |name| [-WEIGHTS.fetch(name, DEFAULT_WEIGHT), name] }.each do |name|
      lightest = loads.index(loads.min)
      groups[lightest] << name
      loads[lightest] += WEIGHTS.fetch(name, DEFAULT_WEIGHT)
    end
    groups.map(&:sort)
  end
end

if $PROGRAM_NAME == __FILE__
  abort 'usage: ruby test/t/cases/_part.rb K/N [DIR]' unless (1..2).cover?(ARGV.size)
  part, parts = SuitePart.parse(ARGV[0])
  puts SuitePart.split(SuitePart.cases(ARGV[1]), parts)[part - 1] if ARGV[1]
end
