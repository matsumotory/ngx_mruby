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

t.report
