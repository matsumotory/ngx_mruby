# Hook script of test/conf/conf.d/141-regexp-bounds.conf (port 18393), for
# test/t/cases/regexp_bounds.rb. The query names one check, whose value the
# response has.

def regexp_raised
  yield.inspect
rescue => e
  e.class.to_s
end

value =
  case Nginx::Request.new.args
  when 'split-raises'
    # an Array has at most 131072 elements
    GC.disable
    begin
      regexp_raised { ('a,' * 131_073).split(/,/) }
    ensure
      GC.enable
    end
  when 'match'
    'user/alice' =~ %r{\Auser/(\w+)\z}
    [$1, $~ && $~[1], Regexp.last_match && Regexp.last_match[1], Regexp.set_global_variables?].inspect
  when 'no-match'
    [$~, $1, Regexp.last_match].inspect
  when 'split'
    parts = 'a1b2c'.split(/(\d)/)
    [parts, $~.class, Regexp.last_match].inspect
  end
Nginx.rputs value
