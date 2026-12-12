t = SimpleTest.new "ngx_mruby test: $1, $& and the other match variables (test/conf/conf.d/104-regexp-match-variables.conf)"

MATCH_VARIABLES_PORT = 18235

# The lines of test/html/regexp_match_variables.rb, with the values that
# CRuby gives for the same code. No line reads $~[n] in the block of
# String#gsub or #scan: mruby-onig-regexp keeps the groups of the first match
# there for the later ones.
MATCH_VARIABLES_LINES = [
  '$~: ["/v1/chat", "v1", "chat", nil]',
  '$&: "/v1/chat"',
  '$`: "ab"',
  "$': \"?k=1\"",
  '$+: "chat"',
  '$1 $2 $3: ["v1", "chat", nil]',
  '$9 $10 $11: ["i", "j", "k"]',
  'a group that took no part: ["a", nil]',
  'an empty group: ["", "ab"]',
  'in a String: "v1-chat"',
  'a byte string: [0]',
  'no match: [nil, nil, nil, nil, nil, nil]',
  '$~ = nil: [nil, nil]',
  '$~ = a match: ["/v1/chat", "v1"]',
  'Regexp#match: "v1"',
  'Regexp#match with a position: ["2", "a1"]',
  'Regexp#match with a block: ["v1", "v1"]',
  'String#match: "chat"',
  'Regexp#===: "v1"',
  'match? keeps them: [true, true, "b"]',
  'Regexp.last_match: ["v1", "v1"]',
  'String#[]: "v1"',
  'String#index: "c"',
  'a named group: ["2026", "2026", "12", "12"]',
  'flags: "v1"',
  'an interpolated literal: "v1"',
  'a Regexp in a literal: "1"',
  'if: "chat"',
  '&&: "1"',
  'while: ["a", "b"]',
  'case/when: "chat"',
  'case/when without a match: [nil, nil]',
  'case/in: "v1"',
  'a block reads them: ["v1"]',
  'a match in a block: "v1"',
  'a method: "q"',
  'eval: "v1"',
  'sub with a block: "<chat:v1>?k=1"',
  'sub, then $1: ["/v1/chat", "v1"]',
  'sub! with a block: "abbc"',
  'gsub with a block: "abbc"',
  "gsub with $` and $': \"[|bc][a|c][ab|]\"",
  'gsub! with a block: "aBc"',
  'a match in the block of gsub: "1a2b"',
  'gsub without a match: [nil, nil]',
  'scan with a block: ["b", "b"]',
  'gsub, several matches: "1a2b"',
  'gsub!, several matches: "1a2b"',
  'gsub, $& of each match: "<a1><b2>"',
  'gsub, $+ of each match: "12"',
  'gsub, $10 of each match: "jt"',
  'gsub with a lookbehind: "a<1>b<2>"',
  'gsub, a group of some matches: [["a", nil], ["b", nil], [nil, "1"], ["c", nil]]',
  'gsub, empty matches: "[|]a[|]b[|]"',
  'gsub, named groups: "12/2026 01/2027"',
  'gsub, a multibyte string: true',
  'gsub, the positions in $~: "a<1>b<2>"',
  "scan, several matches: [[\"a1\", \"a\", \"1\", \"1\", \"\", \"b2\"], [\"b2\", \"b\", \"2\", \"2\", \"a1\", \"\"]]",
  'a new String at each read: "b"',
  'constants: [true, true]',
].freeze

t.assert('match variables', 'each variable after each way to match, with the values of CRuby') do
  res = HttpRequest.new.get base(MATCH_VARIABLES_PORT) + '/match_variables'
  t.assert_equal 200, res.code
  t.assert_equal MATCH_VARIABLES_LINES, res['body'].split("\n")
end

t.assert('match variables', '$1 in a content handler') do
  res = HttpRequest.new.get base(MATCH_VARIABLES_PORT) + '/first/a'
  t.assert_equal [200, 'a'], [res.code, res['body']]
  res = HttpRequest.new.get base(MATCH_VARIABLES_PORT) + '/first/'
  t.assert_equal [200, 'no match: nil'], [res.code, res['body']]
end

t.assert('match variables', '$1 in mruby_set, access and output body filter handlers') do
  res = HttpRequest.new.get base(MATCH_VARIABLES_PORT) + '/phases/models/list'
  t.assert_equal 200, res.code
  t.assert_equal 'models:list', res['x-access']
  t.assert_equal 'body=<models>', res['body']
end

t.report
