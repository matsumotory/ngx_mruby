# Scripts that were written for mruby 3.3, which ngx_mruby 2.x bundled up to
# 2.7.22, behave the same with the bundled mruby (mrbgems/mruby3-compat).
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
  ['Exception#message calls to_s', 'class M3Error < StandardError; def to_s; "code 4"; end; end; begin; raise M3Error, "given"; rescue => e; [e.message, e.to_s, e.inspect].join(", "); end', 'code 4, code 4, given (M3Error)'],
  ['String#inspect', '"\xe3\x82\x8b\\\\xAB\n\xff".inspect', '"\xe3\x82\x8b\\\\xAB\n\xff"'],
  ['String#dump', '"\xAB".dump', '"\xab"'],
  ['Symbol#inspect', ':"\xAB b".inspect', ':"\xab b"'],
  ['Float#to_s', '[0.1 + 0.2, 1.1 * 3, 100.0, 1.0e20, 1.5e-7, 123456789.125, -0.0].join(" ")', '0.3 3.3 100.0 1.0e+20 1.5e-07 123456789.125 -0.0'],
  ['Float#to_s with an exponent', '[-1.0e20, 1.25e20, -2.5e-10, 1.0e-5, 1.0e15, 1.0e14, 1.0e16, 123456789012345680.0, -1.0e-300].join(" ")', '-1.0e+20 1.25e+20 -2.5e-10 1.0e-05 1.0e+15 100000000000000.0 1.0e+16 1.23456789012346e+17 -1.0e-300'],
  ['Float#inspect', '[2.0 / 3].inspect', '[0.666666666666667]'],
  ['Float#inspect with an exponent', '[1.0e20, -1.5e-7].inspect', '[1.0e+20, -1.5e-07]'],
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
  ['Array.new with a block and without', '[Array.new(3) { |i| i * 2 }, Array.new(0) { 1 }, Array.new(2), Array.new(2, 5), Array.new([1]), Array.new].inspect', '[[0, 2, 4], [], [nil, nil], [5, 5], [1], []]'],
  ['Array.new with a negative size', '[proc { Array.new(-1) }, proc { Array.new(-1) { 1 } }].map { |m| begin; m.call; rescue ArgumentError => e; e.message; end }.inspect', '["negative array size", "negative array size"]'],
  ['Array.new of a subclass', 'class M3Ary < Array; def initialize(n); super(n) { |i| i.to_s }; end; end; [M3Ary.new(2), M3Ary.new(2).class].inspect', '[["0", "1"], M3Ary]'],
  ['Array#index and #delete with a block', 'a = [3, 4, 3]; [a.index { |x| x == 4 }, a.index(9), a.index(4), a.delete(9) { :none }, a.delete(3) { :none }, a.delete(9), a].inspect', '[1, nil, 1, :none, 3, nil, [4]]'],
  ['find and sort_by of a subclass of Array with its own each', 'class M3Each < Array; def each; super { |x| yield x * 10 }; end; end; a = M3Each.new([3, 1, 2]); [a.find { |x| x > 10 }, a.sort_by { |x| x }].inspect', '[30, [10, 20, 30]]'],
  ['find and each in the [] of a subclass of Array', 'class M3List < Array; def [](n); n.is_a?(Integer) ? :int : find { |x| x == n }; end; end; a = M3List.new(["a", "b"]); r = []; a.each { |x| r << x }; a.reverse_each { |x| r << x }; [a["b"], r, a.fetch(1), a.index { |x| x == "b" }, a.map! { |x| x + "1" }, a.class].inspect', '["b", ["a", "b", "b", "a"], "b", 1, ["a1", "b1"], M3List]'],
  ['the methods of a Hash with a [] of its own', 'class M3Headers < Hash; def [](key); super(key.to_s.downcase); end; end; h = M3Headers.new; h["Host"] = "a"; h["accept"] = "b"; [h.transform_values { |v| v }, h.transform_keys { |k| k.upcase }, h.merge({ "Host" => "c" }) { |k, o, n| [o, n] }, h.fetch("Host"), h.dig("Host"), h >= { "Host" => "a" }, h.to_proc.call("Host")].inspect', '[{"Host"=>"a", "accept"=>"b"}, {"HOST"=>"a", "ACCEPT"=>"b"}, {"Host"=>["a", "c"], "accept"=>"b"}, "a", "a", true, "a"]'],
  ['a Hash with a [] of its own as the argument', 'class M3Headers < Hash; def [](key); super(key.to_s.downcase); end; end; h = M3Headers.new; h["Host"] = "a"; h["accept"] = "b"; [{ "Host" => "c" }.merge(h) { |k, o, n| [o, n] }, { "Host" => "a" } <= h].inspect', '[{"Host"=>["c", "a"], "accept"=>"b"}, true]'],
  ['a [] that uses the methods of Hash', 'class M3Table < Hash; def [](k); r = [dig(k), transform_values { |v| v }.fetch(k), to_proc.call(k), merge({ k => 0 }) { |_, o, _| o }.fetch(k)]; r.uniq.size == 1 ? r.first : r; end; end; h = M3Table.new; h[:a] = 1; [h[:a], h.fetch(:a)].inspect', '[1, 1]'],
  ['a [] that uses Array#combination', 'class M3Pick < Array; def [](i); r = []; combination(1) { |x| r << x.first }; r.at(i); end; end; a = M3Pick.new([5, 6]); r = []; a.combination(1) { |x| r << x }; [a[1], r].inspect', '[6, [[5], [6]]]'],
  ['a [] of a module and of an object', 'module M3Aref; def [](key); :aref; end; end; class M3Included < Array; include M3Aref; end; class M3Prepended < Hash; prepend M3Aref; end; a = [1, 2]; def a.[](i); :aref; end; b = [3]; b.extend(M3Aref); h = M3Prepended.new; h[:a] = 1; [M3Included.new([1]).map { |x| x }, a.map { |x| x }, b.map { |x| x }, h.dig(:a)].inspect', '[[1], [1, 2], [3], 1]'],
  ['a [] of a class with a method_added of its own', 'class M3Added < Array; def self.names; @names ||= []; end; def self.method_added(name); names << name; end; def [](i); find { |x| x == i } && :aref; end; def a; end; end; [M3Added.names, M3Added.new([1]).map { |x| x }].inspect', '[[:[], :a], [1]]'],
  # A method_added or singleton_method_added that a script defines for all classes or objects
  ['a singleton_method_added in Object', '$m3 = []; class Object; def singleton_method_added(n); $m3 << [is_a?(Module) ? to_s : self.class.to_s, n]; end; end; begin; class M3SmaA < Array; def self.e; end; end; a = []; def a.b; end; h = {}; def h.c; end; s = "x".dup; def s.d; end; class M3SmaH < Hash; def self.f; end; end; class M3SmaS < String; def self.g; end; end; a2 = [1, 2]; def a2.[](i); :x; end; [$m3, a2.map { |x| x }].inspect; ensure; class Object; remove_method :singleton_method_added; end; end', '[[["M3SmaA", :e], ["Array", :b], ["Hash", :c], ["String", :d], ["M3SmaH", :f], ["M3SmaS", :g], ["Array", :[]]], [1, 2]]'],
  ['a method_added in Module', 'class Module; alias m3_method_added method_added; def method_added(n); $m3 << [to_s, n] if $m3; end; end; $m3 = []; begin; class M3MaA < Array; def a; end; def [](i); :x; end; end; class M3MaH < Hash; def b; end; end; class M3MaS < String; def c; end; end; class M3MaO; def d; end; end; [$m3, M3MaA.new([1, 2]).map { |x| x }].inspect; ensure; $m3 = nil; class Module; alias method_added m3_method_added; remove_method :m3_method_added; end; end', '[[["M3MaA", :a], ["M3MaA", :[]], ["M3MaH", :b], ["M3MaS", :c], ["M3MaO", :d]], [1, 2]]'],
  ['a method_added of Object for all classes', '$m3 = []; class Object; def self.method_added(n); $m3 << [to_s, n]; end; end; begin; class M3Ma2A < Array; def a; end; def [](i); :x; end; end; class M3Ma2H < Hash; def b; end; end; class M3Ma2S < String; def c; end; end; [$m3, M3Ma2A.new([1, 2]).map { |x| x }].inspect; ensure; class << Object; remove_method :method_added; end; end', '[[["M3Ma2A", :a], ["M3Ma2A", :[]], ["M3Ma2H", :b], ["M3Ma2S", :c]], [1, 2]]'],
  ['a method_added of a subclass that calls super', 'class Module; alias m3_method_added method_added; def method_added(n); $m3 << [:module, to_s, n] if $m3; end; end; $m3 = []; begin; class M3Ma3A < Array; def self.method_added(n); $m3 << [:own, n]; super; end; def a; end; def [](i); :x; end; end; [$m3, M3Ma3A.new([1, 2]).map { |x| x }].inspect; ensure; $m3 = nil; class Module; alias method_added m3_method_added; remove_method :m3_method_added; end; end', '[[[:own, :a], [:module, "M3Ma3A", :a], [:own, :[]], [:module, "M3Ma3A", :[]]], [1, 2]]'],
  # Called by an alias name. v2.7.21 recorded :x and :y twice each; the
  # value is that of Ruby, which records each once.
  ['a hook of Array called by an alias', 'module M3MaAlias; def method_added(n); $m3 << [to_s, n] if $m3; super; end; end; Module.prepend(M3MaAlias); class Object; def singleton_method_added(n); $m3 << [self.class.to_s, n] if $m3; super; end; end; class << Array; alias m3_ma2 method_added; end; class Array; alias m3_sma2 singleton_method_added; end; $m3 = []; begin; Array.send(:m3_ma2, :x); [].send(:m3_sma2, :y); $m3.inspect; ensure; $m3 = nil; class << Array; remove_method :m3_ma2; end; class Array; remove_method :m3_sma2; end; class Object; remove_method :singleton_method_added; end; module M3MaAlias; remove_method :method_added; end; end', '[["Array", :x], ["Array", :y]]'],
  ['a method_added of a subclass called by an alias', 'class Module; alias m3_method_added method_added; def method_added(n); $m3 << [:module, to_s, n] if $m3; end; end; class M3Ma4A < Array; def self.method_added(n); $m3 << [:own, n] if $m3; super; end; end; class << M3Ma4A; alias m3_ma3 method_added; end; $m3 = []; begin; M3Ma4A.send(:m3_ma3, :z); $m3.inspect; ensure; $m3 = nil; class Module; alias method_added m3_method_added; remove_method :m3_method_added; end; end', '[[:own, :z], [:module, "M3Ma4A", :z]]'],
  ['a [] that is defined in Array again', 'class Array; alias m3_aref []; def [](*args); :aref; end; end; begin; r = [4, 5].map { |x| x }; ensure; class Array; alias [] m3_aref; end; end; [r, r[1]].inspect', '[[4, 5], 5]'],
  ['the Method of a [] of a script', 'class M3Method < Hash; def [](key, other = 1); end; end; m = M3Method.instance_method(:[]); n = M3Method.new.method(:[]); [m.arity, m.parameters, n.arity, n.owner].inspect', '[-2, [[:req, :key], [:opt, :other]], -2, M3Method]'],
  ['Array#fill from behind the end', '[[1].fill(0, 2), [1].fill(5) { 0 }, [].fill(0, 1, 2)].inspect', '[[1], [1], [nil, 0, 0]]'],
  ['Array#fill with a Range', '[[].fill(0, 0..4), [].fill(0...3) { |i| i * i }, [1, 2].fill(0, 1..3), [1].fill(0, 2..3), [1, 2, 3].fill(0, -2..5), [1, 2, 3].fill(5..6) { |i| i }, [1, 2, 3].fill(0, 1...2)].inspect', '[[0, 0, 0, 0, 0], [0, 1, 4], [1, 0, 0, 0], [1, nil, 0, 0], [1, 0, 0, 0, 0, 0], [1, 2, 3, nil, nil, 5, 6], [1, 0, 3]]'],
  ['Array#fill with a negative length', '[[1, 2].fill(0, 9, -1), [1, 2].fill(9, -1) { 0 }, [1, 2, 3].fill(0, 1, -2), [1, 2, 3].fill(0, -1, -2), [1, 2].fill(0, 2), [1, 2].fill(0, 3, 1)].inspect', '[[1, 2], [1, 2], [1, 2, 3], [1, 2, 3], [1, 2], [1, 2, nil, 0]]'],
  ['Array#uniq with a block for a subclass', 'class M3Uniq < Array; end; a = M3Uniq.new([1, 2, 3]).uniq { |x| x % 2 }; [a, a.class].inspect', '[[1, 2], Array]'],
  ['nil as the level of Array#flatten', 'a = [1, [2, [3]]]; [a.flatten(nil), a.flatten(1), a.dup.flatten!(nil), [1].flatten!(nil), {a: [1]}.flatten(nil)].inspect', '[[1, 2, 3], [1, 2, [3]], [1, 2, 3], nil, [:a, 1]]'],
  ['nil as the number of Array#last', '[[1, 2].last(nil), [1, 2].last(1), [1, 2].last, [].last].inspect', '[[], [2], 2, nil]'],
  ['nil as the separator of Set#join', '[Set.new([1, 2]).join(nil), Set.new([1, 2]).join("-"), Set.new([1, 2]).join].join(",")', '12,1-2,12'],
  ['Set#flatten_merge', 'Set.new([1]).flatten_merge(Set.new([2, Set.new([3])])).to_a.inspect', '[1, 2, 3]'],
  ['an Array in Set#join', '[Set[[1, 2], 3].join(","), Set[[1, [2]]].join].inspect', '["1,2,3", "12"]'],
  # The elements of a Set are in the order in which they were added.
  ['the order of a Set', 's = Set.new(%w[alpha beta gamma delta epsilon zeta]); r = []; s.each { |x| r << x[0] }; [s.to_a, s.first, s.first(2), s.join(","), r.join, [*s].last].inspect', '[["alpha", "beta", "gamma", "delta", "epsilon", "zeta"], "alpha", ["alpha", "beta"], "alpha,beta,gamma,delta,epsilon,zeta", "abgdez", "zeta"]'],
  ['the order of a Set of 1000 elements', 'a = []; 1000.times { |i| a << "k#{i * 7919 % 1000}" }; Set.new(a).to_a == a', 'true'],
  ['the order of a Set after changes', 's = Set[10, 3, 77, 2, 55, 1]; s << 3; s.delete(10); s << 10; s.merge([9, 2, 8]); s.delete_if { |x| x == 55 }; [s, s.dup << 4, s.size].inspect', '[#<Set: {3, 77, 2, 1, 10, 9, 8}>, #<Set: {3, 77, 2, 1, 10, 9, 8, 4}>, 7]'],
  ['the order of the results of Set', 's = Set[9, 8, 7, 6, 5, 4]; t = Set[4, 5, 6, 1, 2]; [s | t, s - t, s & t, s ^ t, s.dup.map! { |x| x * 10 }, s.classify { |x| x % 2 }, s.partition { |x| x > 6 }, Set[9, Set[8, Set[7, 6]], 5].flatten].inspect', '[#<Set: {9, 8, 7, 6, 5, 4, 1, 2}>, #<Set: {9, 8, 7}>, #<Set: {4, 5, 6}>, #<Set: {9, 8, 7, 1, 2}>, #<Set: {90, 80, 70, 60, 50, 40}>, {1=>#<Set: {9, 7, 5}>, 0=>#<Set: {8, 6, 4}>}, [[9, 8, 7], [6, 5, 4]], #<Set: {9, 8, 7, 6, 5}>]'],
  ['a String in a Set', 'a = "abc".dup; s = Set[a]; a << "d"; [s.include?("abc"), s.include?("abcd"), s.first.frozen?].inspect', '[true, false, true]'],
  ['a subclass of Set with instance variables', 'class M3Set < Set; attr_reader :name; def initialize(name, elems); @name = name; super(elems); end; end; s = M3Set.new("n", [2, 1]); [s.name, s, s.dup.name, (Set[1] & [1]).instance_variable_set(:@a, 5)].inspect', '["n", #<M3Set: {2, 1}>, "n", 5]'],
  ['a subclass of Set with its own add and include?', 'class M3Set2 < Set; def add(x); super(x.to_s); end; end; class M3Set3 < Set; def include?(x); super(x.to_s); end; end; [M3Set2[1, 2], M3Set2.new([3]).merge([4]), Set["1", "2"] <= M3Set3["1", "2", "3"], M3Set3["1"].add?(1), (M3Set2[1] & Set["1"]).class].inspect', '[#<M3Set2: {"1", "2"}>, #<M3Set2: {"3", "4"}>, true, nil, Set]'],
  ['Set#<=>', '[Set[1] <=> Set[1, 2], Set[1, 2] <=> Set[1], Set[1] <=> Set[1], Set[1] <=> Set[2]].inspect', '[-1, 1, 0, nil]'],
  # 17 Sets in each other: mruby 4.1 takes 16. A build with AddressSanitizer allows
  # only 128 calls in each other, which 21 Sets need.
  ['Set#flatten of many levels', 's = Set[0]; 16.times { |i| s = Set[s, i + 1] }; r = Set[1]; r << r; [s.flatten.size, begin; r.flatten; rescue ArgumentError => e; e.message; end].inspect', '[17, "tried to flatten recursive Set"]'],
  ['a block of Set that waits', 'f = Fiber.new { Set.new([3, 2, 1]) { |x| Fiber.yield x; x * 2 }.each { |x| Fiber.yield x }; :end }; Array.new(7) { f.resume }.inspect', '[3, 2, 1, 6, 4, 2, :end]'],
  # Not as in v2.7.21, but as in mruby 4.1 and Ruby: the order has no influence on
  # Set#hash, a Set is equal to one of a subclass, reset returns the Set, and
  # flatten! does not change a frozen one. The methods that mruby 4.1 added are
  # there.
  ['Set#hash and ==', 'h = {}; 40.times { |i| h[Set[i, i + 1]] = i }; [h[Set[4, 3]], Set[1, 2].hash == Set[2, 1].hash, Class.new(Set)[1] == Set[1], Set[1, 2].eql?(Set[2, 1])].inspect', '[3, true, true, true]'],
  ['Set#reset', 'a = [1]; s = Set[a]; a << 2; r = s.reset; [r.equal?(s), r, s.include?([1, 2]), begin; s.freeze.reset; rescue FrozenError; :frozen; end].inspect', '[true, #<Set: {[1, 2]}>, true, :frozen]'],
  ['Set#flatten!', 's = Set[3, Set[2, 1]]; r = s.flatten!; f = Set[1, Set[2]].freeze; [r.equal?(s), s, s.flatten!, begin; f.flatten!; rescue FrozenError; :frozen; end, f.size, Set[1].freeze.flatten!].inspect', '[true, #<Set: {3, 2, 1}>, nil, :frozen, 2, nil]'],
  ['the methods of Set that mruby 4.1 added', '[Set[1].add_all(3, 2), Set[1, 2, 3].delete_all(3, 1), Set[1, 2].include_all?(1, 3), Set[1, 2].include_any?(1, 3)].inspect', '[#<Set: {1, 3, 2}>, #<Set: {2}>, false, true]'],

  ['the names of the keywords in Proc#parameters', 'class M3Par; def m(e:, f: 1, **g, &h); end; end; [lambda { |a, b = 1, *c, d, e:, f: 1, **g, &h| }.parameters, M3Par.new.method(:m).parameters].inspect', '[[[:req, :a], [:opt, :b], [:rest, :c], [:req, :d], [:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]], [[:key, :e], [:key, :f], [:keyrest, :g], [:block, :h]]]'],

  # Symbols and files
  ['more than 4096 symbols', 's = "m3_symbol_0000"; a = []; 4200.times { a << s.succ!.to_sym }; [a.size, a[0], a[-1]].inspect', '[4200, :m3_symbol_0001, :m3_symbol_4200]'],
  ['nil as the directory of File.expand_path', '[File.expand_path("/a/../b", nil), File.expand_path("c", "/a")].join(",")', '/b,/a/c'],

  # The compiler
  ['a heredoc of more than 65535 bytes', 'l = "abcdefghi\\n" * 7000; r = [eval("<<A\\n" + l + "A\\n"), eval("<<-A\\n" + l + "  A\\n"), eval("<<\'A\'\\n" + l + "A\\n"), eval("<<A\\n\\#{1}\\n" + l + "\\#{2}\\nA\\n")]; [r.map { |s| s.size }, r[0] == l, r[1] == l, r[2] == l, r[3] == "1\\n" + l + "2\\n"].inspect', '[[70000, 70000, 70000, 70004], true, true, true, true]'],
  ['a constant in a method', 'class M3Const; def m; LIMIT = 3; end; end; M3Const.new.m; M3Const::LIMIT', '3'],
  ['a constant with :: in a method', 'begin; eval("def m; Object::M3_X = 1; end"); "accepted"; rescue SyntaxError; "SyntaxError"; end', 'SyntaxError'],
  ['# and the name of a variable in a string', '@m3 = 1; $m3 = 2; "a#@m3 b#$m3 c#@@m3 #{@m3}#@m3" ', 'a#@m3 b#$m3 c#@@m3 1#@m3'],
  ['# and $ at the end of a regular expression', '[/^#$/ =~ "#", "a # b\n#\n".gsub(/#$/, "x")].inspect', '[0, "a # b\nx\n"]'],
  ['next, redo and retry in code that does not run', '(next if false); (redo if false); (retry if false); 1', '1'],
  ['break, next and redo outside of a loop', '[proc { eval("break") }, proc { eval("next") }, proc { eval("redo") }, proc { eval("def m3_brk; break 4; end; m3_brk") }].map { |m| begin; m.call; rescue LocalJumpError => e; e.message; end }.join(", ")', 'unexpected break, unexpected next, unexpected redo, unexpected break'],
  ['return in the body of a class', 'class M3Ret; $m3 = [1]; return 5; $m3 << 2; end; $m3.inspect', '[1]'],
  ['next in begin with rescue outside of a loop', 'class M3Next; def m(x); begin; raise "x" if x; next 5; rescue; next 6; end; 7; end; end; [M3Next.new.m(false), M3Next.new.m(true)].join(",")', '5,6'],
  ['a return that Ruby calls void', 'class M3Void; def m(c); x = if c; return 1; else; return 2; end; x; end; def n; x = begin; return 3; ensure; $m3 = 4; end; x; end; end; o = M3Void.new; [o.m(true), o.m(false), o.n, $m3].join(",")', '1,2,3,4'],

  # `begin ... else ... end` without rescue: the value of the expression is that of `else`
  ['else without rescue', 'x = begin; 1; else; 2; end; x', '2'],
  ['else without rescue between other values', '[1, (begin; 2; else; 3; end), 4].inspect', '[1, 3, 4]'],
  ['else without rescue in a block', '[1, 2, 3].map { |x| begin; x; else; x * 2; end }.inspect', '[2, 4, 6]'],
  ['else without rescue as the value of a method', 'class M3Else; def m; begin; 1; else; 2; end; end; end; M3Else.new.m', '2'],
  ['an exception before else without rescue', 'class M3Deny; def m; begin; raise "denied"; else; :ok; end; end; end; begin; M3Deny.new.m; rescue => e; e.message; end', 'denied'],
  ['else without rescue and with ensure', 'r = []; v = [1, (begin; r << 1; 2; else; r << 2; 3; ensure; r << 3; end), 4]; [v, r].inspect', '[[1, 3, 4], [1, 2, 3]]'],
  ['an exception before else with ensure', 'r = []; begin; begin; raise "x"; else; r << 1; ensure; r << 2; end; rescue => e; r << e.message; end; r.inspect', '[2, "x"]'],
  ['an exception through an ensure without statements', 'class M3Ensure; def m; raise "x"; ensure; end; def n; [1].each { raise "y" }; ensure; end; end; %w[m n].map { |name| begin; M3Ensure.new.__send__(name); rescue => e; e.message; end }.join', 'xy'],
  ['else without rescue and without statements', '[[1, (begin; 2; else; end), 4], [1, (begin; else; 3; end), 4], [1, (begin; else; end), 4]].inspect', '[[1, nil, 4], [1, 3, 4], [1, nil, 4]]'],
  ['else with rescue', '[1, (begin; 2; rescue; 3; else; 4; end), (begin; raise "x"; rescue; 5; else; 6; end), 7].inspect', '[1, 4, 5, 7]'],

  # What the parser of mruby 4.1 gives another meaning
  ['a named group of a regular expression and a method', 'class M3Host; def host; "method"; end; def m; /(?<host>b)/ =~ "abc"; [host, $~[:host]].join(","); end; end; M3Host.new.m', 'method,b'],
  ['a method it in a block', 'class M3It; def it; 9; end; def m; [1, 2].map { it }; end; end; M3It.new.m.join(",")', '9,9'],
  ['a range and a regular expression as a condition', '[(1 if 1..3), (2 if /a/), (3 if !(1..3)), (4 unless /#{1}/)].inspect', '[1, 2, nil, nil]'],
  ['a regular expression that the engine refuses', 'class M3Reg; def m; /[]/; end; end; begin; M3Reg.new.m; rescue RegexpError; "RegexpError"; end', 'RegexpError'],
  ['# shareable_constant_value', "# shareable_constant_value: literal\nM3_SHARE = [1]; M3_SHARE.frozen?", 'false']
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

t.assert('mruby 3.3', 'Nginx::Async in the blocks of Array.new, index and delete') do
  { '' => '[[0, 1], 1, :none]', 'new' => '["part 1"]', 'index' => '0', 'delete' => '"part 1"' }.each do |part, value|
    res = mruby3_compat_get("/async?part=#{part}")
    t.assert_equal 200, res.code
    t.assert_equal value, res['body']
  end
end

t.assert('mruby 3.3', 'next in begin with rescue ends the code of a handler') do
  res = mruby3_compat_get('/next')
  t.assert_equal 200, res.code
  t.assert_equal 'rescued', res['body']
end

# test/mrbgems/mruby3-compat-ext is in the test build of build_config.rb. A
# build_config.rb of 2.7.22 does not have it.
if Object.const_defined?(:Mruby3CompatExt)
  t.assert('mruby 3.3', 'a C function that is declared with fewer arguments than it reads') do
    t.assert_equal [[1], [1, 2], [1, 2, 3]], [[1], [1, 2], [1, 2, 3]].map { |a| Mruby3CompatExt.list(*a) }
    t.assert_raise(ArgumentError) { Mruby3CompatExt.list }
    t.assert_raise(ArgumentError) { Mruby3CompatExt.nothing(1) }
  end

  t.assert('mruby 3.3', 'an object of C data whose class does not say so') do
    boxes = [1, 2].map { |n| Mruby3CompatExt::Box.new(n) }
    t.assert_equal [1, 2], boxes.map { |box| box.value }
    t.assert_equal Mruby3CompatExt::Box, boxes[0].class
  end

  t.assert('mruby 3.3', 'the macros for frozen objects') do
    s = 'x'.dup
    t.assert_equal [false, true, false], Mruby3CompatExt.freeze_flag(s)
    t.assert_equal 'xy', s << 'y'
  end
else
  puts 'mruby3_compat: skipped: the test build has no mruby3-compat-ext mrbgem'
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

# Every public method of Array, Hash and String, for a subclass whose [] raises
# and for one without a [] of its own
t.assert('mruby 3.3', 'no method of Array, Hash and String calls the [] of a subclass') do
  lines = `./mruby/build/test/bin/mruby ./test/t/cases/_mruby3_compat_aref.rb 2>&1`.split("\n")
  t.assert_true lines.last.to_i > 300
  t.assert_equal [], lines[0..-2]
end

# A hook or a [] that a script gives its name with `alias`. Each code runs in a
# process of its own, and prints what the mruby of 2.7.22 printed, except for
# `obj[key]` in the last one, which gives what the [] of the script returns.
[
  ['method_added', <<-'RUBY', ['[["M3AliasA", :a], ["M3AliasA", :[]], ["M3AliasH", :b], ["M3AliasS", :c]]', '[1, 2]']],
    class Module; def m3_log(n); $m3 << [to_s, n] if $m3; end; alias method_added m3_log; end
    $m3 = []
    class M3AliasA < Array; def a; end; def [](i); :x; end; end
    class M3AliasH < Hash; def b; end; end
    class M3AliasS < String; def c; end; end
    p $m3, M3AliasA.new([1, 2]).map { |x| x }
  RUBY
  ['singleton_method_added', <<-'RUBY', ['[["M3AliasB", :e], ["Array", :b], ["Array", :[]], ["Hash", :c], ["String", :d]]', '[1]']],
    $m3 = []
    class Object; def m3_log(n); $m3 << [is_a?(Module) ? to_s : self.class.to_s, n]; end; alias singleton_method_added m3_log; end
    class M3AliasB < Array; def self.e; end; end
    a = [1]; def a.b; end; def a.[](i); :x; end
    h = {}; def h.c; end
    s = "x".dup; def s.d; end
    p $m3, a.map { |x| x }
  RUBY
  ['method_added of a subclass', <<-'RUBY', ['[:a, :[]]', '[1]']],
    $m3 = []
    class M3AliasC < Array
      class << self; def m3_log(n); $m3 << n; end; alias method_added m3_log; end
      def a; end
      def [](i); :x; end
    end
    p $m3, M3AliasC.new([1]).map { |x| x }
  RUBY
  ['[]', <<-'RUBY', ['"m3_at 0"', '"m3_at 5"', '[1, 2]']]
    class M3AliasD < Array; def m3_at(i = 0); "#{__method__} #{i}"; end; alias [] m3_at; alias to_s []; end
    d = M3AliasD.new([1, 2])
    p "#{d}", d[5], d.map { |x| x }
  RUBY
].each do |name, code, expected|
  t.assert('mruby 3.3', "an alias as #{name}") do
    t.assert_equal expected, `./mruby/build/test/bin/mruby -e '#{code}' 2>&1`.split("\n")
  end
end

# The compiler stops at 256 levels. nginx -t runs in a process of its own.
t.assert('mruby 3.3', 'an expression with 100000 operators or calls') do
  ["x = #{'1 + ' * 100_000}1", "x = [1]#{'.dup' * 100_000}"].each do |code|
    File.open(html_path('mruby3_compat_long.rb'), 'w') { |f| f.write code }
    t.assert_true mruby3_compat_nginx_t('mruby3_compat_long.rb').include?('too complex expression')
  end
end

# Code in the configuration is compiled when nginx reads it.
t.assert('mruby 3.3', 'nginx -t reads code with the syntax of mruby 3.3') do
  code = 'def mruby3_compat; LIMIT = 1; "#@a" =~ /#$/; end; mruby3_compat'
  out = nginx_t("http { mruby_init_code '#{code}'; }")
  t.assert_true out.include?('test is successful')
end

t.report
