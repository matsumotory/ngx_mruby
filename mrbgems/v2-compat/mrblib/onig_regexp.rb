# The compiler of mruby 4.1 compiles $&, $`, $', $+ and $1 onward to these
# methods of $~, which its own mruby-regexp defines. The MatchData of
# mruby-onig-regexp does not have them, so each of these names would raise
# NoMethodError after a match. The values are those that mruby-onig-regexp
# gives to the global variables of the same names.
if Object.const_defined?(:OnigMatchData)
  class OnigMatchData
    def __group(n)
      to_a[n]
    end

    def __pre_match
      pre_match
    end

    def __post_match
      post_match
    end

    def __last_group
      to_a[-1]
    end
  end
end
