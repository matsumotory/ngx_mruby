t = SimpleTest.new "ngx_mruby test: matches of the empty text in String#gsub and #scan (test/conf/conf.d/112-regexp-block-match-data.conf)"

EMPTY_MATCH_PORT = 18276

# The lines of test/html/regexp_empty_match.rb. They are the values that CRuby
# gives, except the lines of a part, which ends inside of a character: CRuby
# raises ArgumentError for such a String, and here a part gives what a String
# of its own with the same bytes gives.
EMPTY_MATCH_LINES = [
  'scan, after a multibyte character: [["1"], ["2"]]',
  'scan, before each of three: 3',
  'scan with a block: ["12", "2"]',
  'scan, a multibyte character after others: 1',
  'scan, a boundary: 2',
  'scan, each position: [4, 4, 1]',
  'gsub, after a multibyte character: true',
  'gsub, each position: true',
  'a part, equal to its copy: true',
  'a part, scan: [42, 42]',
  'a part, scan with a block: 42',
  'a part, gsub: [83, 83]',
  'a part, gsub with a block: true',
].freeze

t.assert('regexp empty match', 'matches of the empty text in #gsub and #scan') do
  res = HttpRequest.new.get base(EMPTY_MATCH_PORT) + '/empty_match'
  t.assert_equal 200, res.code
  t.assert_equal EMPTY_MATCH_LINES, res['body'].split("\n")
end

t.report
