# Regression handler for the onigmo regexp fix bundled with
# mrbgems/mruby-onig-regexp (CVE-2026-110264). The first pattern has too many
# range repeats and the second too many null checks: onigmo 6.2.0 overflowed
# the offset type while compiling either one and wrote past the allocation
# (AddressSanitizer reports a heap-buffer-overflow, and a worker can end on
# it). The bundled onigmo rejects such a pattern with a RegexpError instead.
#
# The handler compiles each pattern, catches the RegexpError and answers
# "rejected,rejected", so a response at all shows that the worker stayed up
# and that compiling the pattern no longer overflows.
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
