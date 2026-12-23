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
  # Seconds under valgrind, in the cell of nginx 1.31.11 with the static module
  # (CI run 51270130107). Only the cases that took 10 seconds or more there are
  # listed, without core_ext.rb: its symbol test is smaller since that run, so
  # it counts as the default until a run of CI has measured it.
  WEIGHTS = {
    'event_change.rb' => 1052,
    'shared_dict.rb' => 236,
    'signature_remote_keys.rb' => 226,
    'signature_http_message.rb' => 195,
    'signature.rb' => 120,
    'event_filter.rb' => 116,
    'mcp_tool_authorization.rb' => 51,
    'sub_request_options.rb' => 42,
    'mcp_gateway.rb' => 35,
    'request_body_later.rb' => 30,
    'http2_http3.rb' => 26,
    'guide_signed_agents.rb' => 18,
    'gem_digest_secure_random.rb' => 18,
    'guides.rb' => 17,
    'workers.rb' => 16,
    'upstream_first_byte_timeout.rb' => 14,
    'onig_regexp_cve.rb' => 14,
    'async_resume_result.rb' => 14,
    'match_state.rb' => 12,
    'body_json.rb' => 11
  }.freeze
  DEFAULT_WEIGHT = 5
  # The weight of test/t/ngx_mruby.rb and the start of nginx, which part 1 runs
  # before its cases.
  MAIN_WEIGHT = 42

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
