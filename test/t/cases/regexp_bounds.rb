# Regular expressions of mrbgems/mruby-onig-regexp. The script
# test/html/regexp_bounds.rb has what each check does. Config:
# test/conf/conf.d/141-regexp-bounds.conf (port 18393). The nginx of the suite
# has one worker, so that the requests share its mrb_state.

t = SimpleTest.new "ngx_mruby test: regular expressions (test/conf/conf.d/141-regexp-bounds.conf)"

def regexp_bounds(check)
  res = HttpRequest.new.get base(18393) + '/?' + check
  [res.code, res['body']]
end

t.assert('regexp bounds', 'the match variables after a String#split that raised') do
  t.assert_equal [200, '["alice", "alice", "alice", true]'], regexp_bounds('match')
  t.assert_equal [200, 'ArgumentError'], regexp_bounds('split-raises')
  t.assert_equal [200, '[nil, nil, nil]'], regexp_bounds('no-match')
  t.assert_equal [200, '["alice", "alice", "alice", true]'], regexp_bounds('match')
  t.assert_equal [200, '[nil, nil, nil]'], regexp_bounds('no-match')
  t.assert_equal [200, '[["a", "1", "b", "2", "c"], OnigMatchData, nil]'], regexp_bounds('split')
end

t.assert('regexp bounds', 'the expressions with a value in them that a worker keeps') do
  t.assert_equal [200, '[6000, true, true, 0, true]'], regexp_bounds('compiled')
  t.assert_equal [200, 'true'], regexp_bounds('compiled-long')
end

t.assert('regexp bounds', 'a String that ends inside of a character') do
  t.assert_equal [200, '"aaax" "aaa<1>" "aaax" 1 [4, ""] ["ab", ""] [1]'], regexp_bounds('truncated-character')
end

t.assert('regexp bounds', 'the end of a String that ends inside of a character') do
  t.assert_equal [200, '40 40 40 40 40'], regexp_bounds('last-character')
end

t.assert('regexp bounds', 'String#match and #match? with a String') do
  code, body = regexp_bounds('string-pattern')
  t.assert_equal 200, code
  t.assert_equal ['["order-42", "order", "42"]', '"2"', '[6, "42"]', '["42", "order-"]', 'nil', 'RegexpError',
                  'true', 'false', 'true', 'RegexpError', 'TypeError'], body.to_s.split("\n")
end

# With mruby-encoding, or with MRB_UTF8_STRING, in the build_config.rb of the
# suite, this tests the positions of such a build.
t.assert('regexp bounds', 'String#sub and #gsub with a Hash, after characters of several bytes') do
  t.assert_equal [200, '"1<3>2<3>1" "2" "<0><0><0>"'], regexp_bounds('hash-replacement')
end

t.assert('regexp bounds', 'String#split of a String with a NUL') do
  t.assert_equal [200, '[[97, 0, 98], [99, 0]] 3'], regexp_bounds('nul')
end

t.assert('regexp bounds', 'an expression that ends inside of a character') do
  t.assert_equal [200, 'nil nil'], regexp_bounds('truncated-pattern')
end

t.assert('regexp bounds', 'the name of a group from a part of a String') do
  t.assert_equal [200, '"b" 1 [1, 2] IndexError IndexError'], regexp_bounds('group-name')
end

t.assert('regexp bounds', 'the options of an expression from a part of a String') do
  t.assert_equal [200, '0 1'], regexp_bounds('options')
end

t.assert('regexp bounds', 'an expression with an escaped slash or with white space inside another one') do
  code, body = regexp_bounds('inside')
  t.assert_equal 200, code
  t.assert_equal <<~'TEXT'.split("\n"), body.to_s.split("\n")
    [0, 0, nil, "(?-mix:\\Aa\\/b\\z)", "/\\Aa\\/b\\z/"]
    [0, 0, 0, "(?-mix:[\\/]a\\/)", "/[\\/]a\\//"]
    [0, 0, 0, "(?x-mi:a\tb\r\n c)", "/a\\tb\\r\\n c/x"]
    [0, 0, 0, "(?x-mi:a # \\/\n b)", "/a # \\/\\n b/x"]
    [0, 0, 0, "(?-mix:(?x: a\n b))", "/(?x: a\\n b)/"]
    [0, 0, 0, "(?x-mi:a\\\nb\\ c)", "/a\\nb\\ c/x"]
    [0, 0, 0, "(?-mix:a\n\tb)", "/a\\n\\tb/"]
    [0, 0, 0, "(?-mix:\\U\\\\)", "/\\U\\\\/"]
  TEXT
end

t.assert('regexp bounds', 'an expression whose source is a part of a String') do
  code, body = regexp_bounds('source')
  t.assert_equal 200, code
  t.assert_equal ['["(?-mix:(?i:A))", "/(?i:A)/", true, 0, nil, nil]',
                  '["(?-mix:(?i)A)", "/(?i)A/", true, 0, nil, nil]',
                  '["(?-mix:(?i:A\\\\000b))", "/(?i:A\\\\000b)/", true, 0, nil, nil]'], body.to_s.split("\n")
end

t.assert('regexp bounds', 'a text with a part of a character, in a search without case') do
  t.assert_equal [200, "nil nil nil 2 0 1\nnil nil nil nil 0 1\nnil nil nil nil 0 1"], regexp_bounds('incomplete-character')
end

t.assert('regexp bounds', 'a search over the limit of its steps') do
  code, body = regexp_bounds('over-the-limit')
  t.assert_equal 200, code
  lines = body.to_s.split("\n")
  t.assert_equal 14, lines.size
  t.assert_equal([], lines.reject { |line| line.end_with?(': RegexpError') })
  t.assert_equal [200, "gsub: RegexpError\nscan: RegexpError\nsplit: RegexpError\nsub: 16119"], regexp_bounds('one-limit-for-a-call')
  t.assert_equal [200, "any: RegexpError\natomic: RegexpError\ngroup: RegexpError\nbehind: RegexpError\nnested: RegexpError"], regexp_bounds('other-loops')
end

t.assert('regexp bounds', 'calls of a group and comparisons with a group take steps') do
  code, body = regexp_bounds('ways-down-the-stack')
  t.assert_equal 200, code
  t.assert_equal ['call: RegexpError', 'look-ahead in a call: RegexpError', 'atomic group in a call: RegexpError',
                  'loop with an empty round: RegexpError', 'group: RegexpError', 'group without case: RegexpError'], body.to_s.split("\n")
  t.assert_equal [200, '40 10'], regexp_bounds('calls-and-groups-within-the-limit')
end

t.assert('regexp bounds', 'searches within the limit, and other limits') do
  t.assert_equal [200, '[20000, 220000, nil, 20000]'], regexp_bounds('within-the-limit')
  t.assert_equal [200, '["RegexpError", "nil", "ArgumentError", "TypeError", 100000000, 5, 100000000]'], regexp_bounds('step-limit')
end

t.assert('regexp bounds', 'a search in the code of mruby_set that takes more steps than the limit') do
  got = ['aaa', 'aab', "#{'a' * 40}b"].map do |args|
    res = HttpRequest.new.get base(18393) + '/set?' + args
    res.code == 200 ? [200, res['body']] : res.code
  end
  t.assert_equal [[200, '[found]'], [200, '[none]'], 500], got
end

t.report
