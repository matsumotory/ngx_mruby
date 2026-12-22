t = SimpleTest.new "ngx_mruby test: $~ in the block of String#gsub and #scan (test/conf/conf.d/112-regexp-block-match-data.conf)"

BLOCK_MATCH_DATA_PORT = 18276

# The lines of test/html/regexp_block_match_data.rb, with the values that
# CRuby gives for the same code: in the block of String#gsub, #gsub! and
# #scan, $~ and Regexp.last_match have the groups of the match that the block
# is called for, and a $~ that the block keeps has them afterwards too.
BLOCK_MATCH_DATA_LINES = [
  'gsub, $~[n]: "1a2b3c"',
  'gsub, $~[0]: "<a1><b2><c3>"',
  'gsub, $~[:name]: "1a2b3c"',
  'gsub, captures and to_a: [["a", "1"], ["a1", "a", "1"], ["b", "2"], ["b2", "b", "2"], ["c", "3"], ["c3", "c", "3"]]',
  'gsub, named_captures: ["1", "2", "3"]',
  'gsub, last_match: "1a2b3c"',
  'gsub!, $~[n]: "1a2b3c"',
  'scan, $~[n]: ["1a", "2b", "3c"]',
  'scan, $~[:name]: ["1", "2", "3"]',
  'scan, last_match: [["a", "1", ["a", "1"]], ["b", "2", ["b", "2"]], ["c", "3", ["c", "3"]]]',
  'without a group: [["a", nil, []], ["b", nil, []], ["c", nil, []]]',
  'a group of some matches: [["a", nil], ["b", nil], [nil, "1"], ["c", nil]]',
  'a lookbehind: "a<1>b<2>"',
  'a multibyte string: true',
  'the default of a Hash: "1a2b3c"',
  'gsub, empty matches: ["-a--b-", [["", 0], ["x", 1], ["", 2], ["", 3]]]',
  'scan, empty matches: [["", 0], ["x", 1], ["", 2], ["", 3]]',
  'an empty match at the end, a block: ["", nil]',
  'an empty match at the end, a String: ["", nil]',
  'kept by gsub: [["a", "1", 0, "", "b2c3"], ["b", "2", 2, "a1", "c3"], ["c", "3", 4, "a1b2", ""]]',
  'kept by scan: [["a", [1, 2], "a1"], ["b", [3, 4], "b2"], ["c", [5, 6], "c3"]]',
  'kept, then other matches: [["a", "b", "c"], "z"]',
  'kept across GC: ["a1", "b2", "c3"]',
  'kept from many matches: [["a", "1", 0], ["b", "2", 50], ["a", "1", 100], ["b", "2", 150]]',
  'a gsub in the block: "A1B2"',
  'the same regexp in the block: ["a1", "q7", "r8", "b2", "q7", "r8"]',
  'a match in the block: "azbz"',
  'an exception in the block: ["a", "b", "stop", "b"]',
  'break: ["b", "b"]',
].freeze

t.assert('regexp block match data', '$~ in the block of #gsub, #gsub! and #scan, with the values of CRuby') do
  res = HttpRequest.new.get base(BLOCK_MATCH_DATA_PORT) + '/match_data'
  t.assert_equal 200, res.code
  t.assert_equal BLOCK_MATCH_DATA_LINES, res['body'].split("\n")
end

t.report
