# Scripts that were written for mruby 3.3, which ngx_mruby 2.x bundled up to
# 2.7.21, behave the same with the bundled mruby (mrbgems/mruby3-compat).
# Config: test/conf/conf.d/97-mruby3-compat.conf (port 18240). Every expected
# value is what v2.7.21 answers.

t = SimpleTest.new "ngx_mruby test: scripts written for mruby 3.3"

MRUBY3_COMPAT_PORT = 18240

def mruby3_compat_get(path)
  HttpRequest.new.get("#{base(MRUBY3_COMPAT_PORT)}#{path}")
end

def mruby3_compat_eval(code)
  mruby3_compat_get("/eval?code=#{code.unpack('H*')[0]}")["body"]
end

# [what, the code, what v2.7.21 answers]
mruby3_compat_cases = [
  # The strings of inspect and to_s
  ['Hash#inspect', '{:a=>1, "b"=>[nil, {1=>2.5}], nil=>:c}.inspect', '{:a=>1, "b"=>[nil, {1=>2.5}], nil=>:c}'],
  ['Hash#to_s', '"#{{a: 1}} #{"%s" % {b: 2}}"', '{:a=>1} {:b=>2}'],
  ['Hash#inspect of a Hash that holds itself', 'h = {}; h[:h] = h; h.inspect', '{:h=>{...}}'],
  ['Set#inspect', 'Set.new([1, "a", Set.new([:b])]).inspect', '#<Set: {1, "a", #<Set: {:b}>}>'],
  ['Set#to_s of an empty Set', 'Set.new.to_s', '#<Set: {}>'],
  ['Exception#inspect', 'begin; raise ArgumentError, "boom"; rescue => e; e.inspect; end', 'boom (ArgumentError)'],
  ['Exception#inspect without a message', 'RuntimeError.new.inspect', 'RuntimeError'],
  ['String#inspect', '"\xe3\x82\x8b\\\\xAB\n\xff".inspect', '"\xe3\x82\x8b\\\\xAB\n\xff"'],
  ['String#dump', '"\xAB".dump', '"\xab"'],
  ['Symbol#inspect', ':"\xAB b".inspect', ':"\xab b"'],
  ['Float#to_s', '[0.1 + 0.2, 1.1 * 3, 100.0, 1.0e20, 1.5e-7, 123456789.125, -0.0].join(" ")', '0.3 3.3 100.0 1.0e+20 1.5e-07 123456789.125 -0.0'],
  ['Float#inspect', '[2.0 / 3].inspect', '[0.666666666666667]'],
  ['Float in JSON', 'JSON.generate({"a" => 0.1 + 0.2})', '{"a":0.3}'],
  ['Complex holds Float', 'Complex(1, 2).inspect', '(1.0+2.0i)'],
  ['NoMethodError#message', 'begin; nil.mruby3_compat_nothing; rescue NoMethodError => e; [e.message, e.name.inspect, e.args.inspect].join(" "); end', "undefined method 'mruby3_compat_nothing' :mruby3_compat_nothing []"],
  ['NoMethodError#message of super', 'class M3Super; def m; super; end; end; begin; M3Super.new.m; rescue NoMethodError => e; e.message; end', "no superclass method 'm'"],

  # Visibility
  ['a method after private', 'class M3Priv; def initialize(a); @a = a; end; private; def a; @a; end; protected; def b; 2; end; end; o = M3Priv.new(1); r = [o.a, o.b]; o.initialize(3); (r << o.a).join(",")', '1,2,3'],
  ['private with the names of methods', 'class M3Priv2; def a; 1; end; private :a, :nothing; private "x", [:a]; private def b; 2; end; end; [M3Priv2.new.a, M3Priv2.new.b, M3Priv2.instance_methods(false).sort].join(",")', '1,2,a,b'],
  ['a method of Kernel with a receiver', '["a".sprintf("%d", 5), Object.new.Integer("3"), Kernel.format("%s", 1), "x".catch(:a) { |t| 4 }].join(",")', '5,3,1,4'],
  ['Module#remove_const with a receiver', 'M3_GONE = 1; Object.remove_const(:M3_GONE); Object.const_defined?(:M3_GONE)', 'false'],
  ['a method of Kernel that a script defines', 'module Kernel; alias m3_usleep usleep; def usleep(*a); a.empty? ? "mine" : m3_usleep(*a); end; end; [usleep, Kernel.usleep].join(",")', 'mine,mine'],

  # Module
  ['append_features of a module', 'module M3App; def self.append_features(c); $m3 = c.to_s; super; end; def m; 1; end; end; class M3AppC; include M3App; end; [$m3, M3AppC.new.m].join(",")', 'M3AppC,1'],
  ['prepend_features of a module', 'module M3Pre; def self.prepend_features(c); $m3 = c.to_s; super; end; def m; 1; end; end; class M3PreC; prepend M3Pre; def m; 2; end; end; [$m3, M3PreC.new.m].join(",")', 'M3PreC,1'],
  ['extend_object of a module', 'module M3Ext; def self.extend_object(o); $m3 = o; super; end; def m; 1; end; end; o = "x".dup; o.extend(M3Ext); [$m3, o.m].join(",")', 'x,1'],
  ['the hooks of include, prepend and extend', 'module M3Hook; def self.included(c); $m3 << "i#{c}"; end; def self.prepended(c); $m3 << "p#{c}"; end; def self.extended(o); $m3 << "e#{o}"; end; end; $m3 = []; class M3HookC; include M3Hook; prepend M3Hook; end; "o".dup.extend(M3Hook); $m3.join(",")', 'iM3HookC,pM3HookC,eo'],
  ['FileTest is a class', 'class FileTest; def self.m3; 1; end; end; [FileTest.class, FileTest.m3, FileTest.exist?("/")].join(",")', 'Class,1,true'],

  # Numbers
  ['bit operations on a Float', '[1.5 & 1, 1.5 | 2, 1.5 ^ 3, ~1.5, 1.5 << 1, -1.5 << 1, 8.0 >> 1, -8.0 >> 1, 1.5 << 40, 1.5 >> -1, 1e20 >> 32, 1e20 >> 33].join(" ")', '1 3 2 -2 3 -3 4 -1 1649267441664 3 23283064365 0'],
  ['bit operations with a Float', '[5 & 1.5, 5 | 2.5, 6.allbits?(2.0)].join(" ")', '1 7 true'],
  ['allbits?, anybits? and nobits? on a Float', '[1.5.allbits?(1), 1.5.anybits?(2), 1.5.nobits?(2), 6.allbits?(2)].join(" ")', 'true false true true'],
  ['Integer#step to a Float', '[1.step(3.0).to_a, 1.step(2.0, 0.5).to_a, 1.step(5, 2).to_a].inspect', '[[1.0, 2.0, 3.0], [1.0, 1.5, 2.0], [1, 3, 5]]'],
  ['Range#size of Float', '[(1.0..2.5).size, (1.0...3.0).size, (1..10).size].join(",")', '2,2,10'],
  ['a seeded Random', 'r = Random.new(42); [r.rand(100), r.rand(100), r.rand, r.bytes(3).bytes].join(" ")', '17 21 0.862997711170465 160 145 150'],
  ['srand', 'srand(5); [rand(100), rand(100), Random.rand(10), srand(6)].join(" ")', '79 98 7 548259947'],
  ['shuffle and sample with a seeded Random', '[[1, 2, 3, 4, 5].shuffle(random: Random.new(1)), [1, 2, 3, 4, 5].sample(random: Random.new(1)), [1, 2, 3, 4, 5].sample(3, random: Random.new(7))].inspect', '[[4, 2, 5, 3, 1], 1, [1, 3, 5]]'],

  ['Complex#fdiv of zero', '[Complex(1, 2).fdiv(0), Complex(1, 2).fdiv(4)].join(" ")', 'Infinity+Infinity*i 0.25+0.5i'],

  # Strings
  ['sprintf with a % at the end', '[sprintf("100%"), sprintf("%d%", 5), "%d%%" % 6, "%s%" % "a"].join(" ")', '100% 5% 6% a%'],
  ['String#valid_encoding?', '["a", "\xff"].map { |s| s.valid_encoding? }.join(",")', 'true,true'],
  ['String#strip and a NUL byte', '["\0 a ".strip, " \0a".lstrip, "a\0".rstrip, " a \0".strip, (s = " \0a "; s.strip!; s)].inspect', '["\x00 a", "\x00a", "a", "a", "\x00a"]'],
  ['String#chars', '"aあい".chars.size', '3'],
  ['String#concat', '["a".concat("b", "c"), "a".concat].join(",")', 'abc,a'],

  # Collections
  ['Array#sort keeps the order of equal elements', 'a = []; 40.times { |i| a << [i % 3, i] }; b = a.sort { |x, y| x[0] <=> y[0] }; b == a.sort_by { |x| x[0] * 100 + x[1] }', 'true'],
  ['Array#sort', '[[3, 1, 2].sort, %w(b a).sort, [3, 1, 2].sort { |x, y| y <=> x }, [2, 1.5].sort].inspect', '[[1, 2, 3], ["a", "b"], [3, 2, 1], [1.5, 2]]'],
  ['Array#concat', '[[1].concat([2], [3]), [1].concat].inspect', '[[1, 2, 3], [1]]'],
  ['Hash#merge without an argument', 'h = {a: 1}; [h.merge, h.update, h.merge!].inspect', '[{:a=>1}, {:a=>1}, {:a=>1}]'],
  ['Hash#default_proc= with a Method', 'class M3Call; def call(h, k); "#{k}!"; end; end; h = {}; h.default_proc = M3Call.new; h[:a]', 'a!'],
  ['nil as the level of Array#flatten', 'a = [1, [2, [3]]]; [a.flatten(nil), a.flatten(1), a.dup.flatten!(nil), [1].flatten!(nil), {a: [1]}.flatten(nil)].inspect', '[[1, 2, 3], [1, 2, [3]], [1, 2, 3], nil, [:a, 1]]'],
  ['nil as the number of Array#last', '[[1, 2].last(nil), [1, 2].last(1), [1, 2].last, [].last].inspect', '[[], [2], 2, nil]'],
  ['nil as the separator of Set#join', '[Set.new([1, 2]).join(nil), Set.new([1, 2]).join("-"), Set.new([1, 2]).join].join(",")', '12,1-2,12'],
  ['Set#flatten_merge', 'Set.new([1]).flatten_merge(Set.new([2, Set.new([3])])).to_a.inspect', '[1, 2, 3]'],

  # Symbols and files
  ['more than 4096 symbols', 's = "m3_symbol_0000"; a = []; 4200.times { a << s.succ!.to_sym }; [a.size, a[0], a[-1]].inspect', '[4200, :m3_symbol_0001, :m3_symbol_4200]'],
  ['nil as the directory of File.expand_path', '[File.expand_path("/a/../b", nil), File.expand_path("c", "/a")].join(",")', '/b,/a/c'],

  # The compiler
  ['a constant in a method', 'class M3Const; def m; LIMIT = 3; end; end; M3Const.new.m; M3Const::LIMIT', '3'],
  ['a constant with :: in a method', 'begin; eval("def m; Object::M3_X = 1; end"); "accepted"; rescue SyntaxError; "SyntaxError"; end', 'SyntaxError'],
  ['# and the name of a variable in a string', '@m3 = 1; $m3 = 2; "a#@m3 b#$m3 c#@@m3 #{@m3}#@m3" ', 'a#@m3 b#$m3 c#@@m3 1#@m3'],
  ['# and $ at the end of a regular expression', '[/^#$/ =~ "#", "a # b\n#\n".gsub(/#$/, "x")].inspect', '[0, "a # b\nx\n"]'],
  ['next, redo and retry in code that does not run', '(next if false); (redo if false); (retry if false); 1', '1']
]

mruby3_compat_cases.each do |what, code, expected|
  t.assert('mruby 3.3', what) do
    t.assert_equal expected, mruby3_compat_eval(code)
  end
end

# Evaluates a file of the html directory in a handler.
def mruby3_compat_file(name)
  mruby3_compat_eval("eval(File.open('#{html_path(name)}') { |f| f.read }); nil")
end

# Runs nginx -t on a configuration that names a file of the html directory.
def mruby3_compat_nginx_t(name)
  location = "location / { mruby_content_handler #{html_path(name)}; }"
  nginx_t("http { server { listen 18241; #{location} } }")
end

t.assert('mruby 3.3', 'a script file with the syntax of mruby 3.3') do
  expected = ['10', '3', 'Ticket #@id, 5, #$id, #@@id', '0,1,2', 'a#@id,b#@id,c', '#@id 5'].join("\n")
  t.assert_equal expected, mruby3_compat_file('mruby3_compat_syntax.rb')
  t.assert_true mruby3_compat_nginx_t('mruby3_compat_syntax.rb').include?('test is successful')
end

# EUC-JP, with and without a magic comment. mruby 3.3 reads the bytes.
t.assert('mruby 3.3', 'a script file that is not UTF-8') do
  ['', "# coding: euc-jp\n", "# -*- coding: shift_jis -*-\n"].each do |magic|
    File.open(html_path('mruby3_compat_bytes.rb'), 'w') do |f|
      f.write "#{magic}# \xa4\xa2\ns = \"\xa4\xa2\xff\"\nNginx.rputs s.bytes.join(',')\n"
    end
    t.assert_equal '164,162,255', mruby3_compat_file('mruby3_compat_bytes.rb')
    t.assert_true mruby3_compat_nginx_t('mruby3_compat_bytes.rb').include?('test is successful')
  end
end

t.assert('mruby 3.3', 'the line of an exception in error.log') do
  # Only what the request adds: the whole log, at debug level, can be longer
  # than MRB_STR_LENGTH_MAX.
  path = File.join(ENV['NGINX_INSTALL_DIR'], 'logs', 'error.log')
  size = File.size(path)
  t.assert_equal 500, mruby3_compat_get('/log').code
  log = File.open(path) do |f|
    f.seek(size)
    f.read
  end
  t.assert_true log.include?('error: mruby3 compat log (ArgumentError)')
end

# Code in the configuration is compiled when nginx reads it.
t.assert('mruby 3.3', 'nginx -t reads code with the syntax of mruby 3.3') do
  code = 'def mruby3_compat; LIMIT = 1; "#@a" =~ /#$/; end; mruby3_compat'
  out = nginx_t("http { mruby_init_code '#{code}'; }")
  t.assert_true out.include?('test is successful')
end

t.report
