# Regression handler for the onigmo regexp fix bundled with
# mrbgems/mruby-onig-regexp (CVE-2026-110264). The first pattern has more than
# 32767 bounded repeats and the second more than 32767 optional groups under a
# star: the repeat id and the null-check id (a 16-bit MemNumType) overflow while
# onigmo compiles them. onigmo 6.2.0 built the regexp anyway (unsafe to match);
# the bundled onigmo rejects such a pattern at compile with a RegexpError.
#
# The handler compiles each pattern and labels it "rejected" when OnigRegexp.new
# raises RegexpError and "compiled" otherwise. With the bundled onigmo the body
# is "rejected,rejected"; with onigmo 6.2.0 both compile and the body is
# "compiled,compiled".
patterns = [
  '(?:foobar){0,100}' * 100000,       # too many range repeats
  '(?:(?:foo)?|(?:bar)?)*' * 100000,  # too many null checks
]
results = patterns.map do |source|
  begin
    OnigRegexp.new(source)
    'compiled'
  rescue RegexpError
    'rejected'
  end
end
Nginx.rputs results.join(',')
