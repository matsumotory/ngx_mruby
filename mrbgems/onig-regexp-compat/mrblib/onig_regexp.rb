# The compiler of mruby 4.1 compiles $&, $`, $', $+ and $1 onward to these
# methods of $~, which its own mruby-regexp defines. The MatchData of
# mruby-onig-regexp does not have them, so each of these names would raise
# NoMethodError after a match.
#
# They cut the text out of the matched String at the current positions of the
# groups. String#gsub and #scan of mruby-onig-regexp search again and again
# with one MatchData: its positions follow each match, but #to_a and #[] keep
# the Strings of the first match. With the positions, the block of these
# methods reads the groups of the match that it is called for, as in CRuby.
# $+ is the last group of the expression, also when that group took no part
# in the match, and the whole match when there is no group, as
# mruby-onig-regexp sets it.
class OnigMatchData
  def __group(n)
    return nil if n >= size
    from = self.begin(n)
    from < 0 ? nil : string.byteslice(from, self.end(n) - from)
  end

  def __pre_match
    from = self.begin(0)
    from < 0 ? nil : string.byteslice(0, from)
  end

  def __post_match
    to = self.end(0)
    to < 0 ? nil : string.byteslice(to, string.bytesize - to)
  end

  def __last_group
    __group(size - 1)
  end
end
