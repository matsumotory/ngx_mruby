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
  # Seconds under valgrind in the nightly run 51829159893, which ran the suite in
  # two parts: the cases of part 1/2 from its job of nginx 1.30.9 with the
  # dynamic module (160233783377), the only one that ran that part to its end, and
  # the cases of part 2/2 from a job of nginx 1.31.11 with the dynamic module
  # (160233783311). These two runners had about the same speed, compared with the
  # times of the cases on one machine. Other runners are up to two times slower,
  # so the weights say how the cases compare, not how long a job takes. Only the
  # cases that took 10 seconds or more are listed. event_change.rb (1071 seconds
  # there) and mcp_checks.rb (550) send fewer requests under valgrind since that
  # run: their weights are these times with the share that is left of their time,
  # 582 of 1133 seconds and 434 of 534, measured in a container on linux/arm64.
  WEIGHTS = {
    'event_change.rb' => 550,
    'mcp_checks.rb' => 447,
    'signature_remote_keys.rb' => 228,
    'shared_dict.rb' => 212,
    'signature_http_message.rb' => 192,
    'mcp_tool_profiles.rb' => 145,
    'signature.rb' => 128,
    'event_filter.rb' => 82,
    'mcp_tool_authorization.rb' => 65,
    'rack_env.rb' => 56,
    'response_framing.rb' => 51,
    'number_strings.rb' => 46,
    'regexp_bounds.rb' => 39,
    'sub_request_options.rb' => 36,
    'mcp_gateway.rb' => 35,
    'request_body_later.rb' => 33,
    'filter_stop.rb' => 29,
    'http2_http3.rb' => 27,
    'hash_many_names.rb' => 20,
    'gem_digest_secure_random.rb' => 17,
    'guides.rb' => 17,
    'request_body_limit.rb' => 16,
    'core_ext.rb' => 13,
    'upstream_first_byte_timeout.rb' => 13,
    'async_resume_result.rb' => 12,
    'gc_wide_arrays.rb' => 11,
    'guide_signed_agents.rb' => 11,
    'headers_all.rb' => 11,
    'request_body_variable.rb' => 11,
    'workers.rb' => 11,
    'body_json.rb' => 10,
    'match_state.rb' => 10
  }.freeze
  # The others: 249 seconds for 153 cases.
  DEFAULT_WEIGHT = 2
  # The weight of test/t/ngx_mruby.rb and the start of nginx, which part 1 runs
  # before its cases, at the speed of the runners above.
  MAIN_WEIGHT = 35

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
