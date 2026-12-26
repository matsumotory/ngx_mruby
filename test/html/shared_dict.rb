# Hook script of test/conf/conf.d/99-shared-dict.conf (port 18174), for
# test/t/cases/shared_dict.rb. The argument t names the group of operations;
# each line of the response is "LABEL: RESULT", with the class and the
# message of an exception as the result.
out = []
try = lambda do |label, &block|
  result = begin
    block.call.inspect
  rescue => e
    "#{e.class}: #{e.message}"
  end
  out << "#{label}: #{result}"
end
clear = lambda do |dict|
  dict.keys("", 1_000_000).each { |key| dict.delete(key) }
end

d = Nginx::SharedDict["sd_main"]
full = Nginx::SharedDict["sd_full"]
evict = Nginx::SharedDict["sd_evict"]

case Nginx::Var.new.arg_t
when "values"
  clear.call(d)
  try.call("missing") { d.get("k") }
  try.call("set String") { d.set("k", "v") }
  try.call("get String") { d.get("k") }
  try.call("a new String each time") { d.get("k").equal?(d.get("k")) }
  a = d.get("k")
  a << "changed"
  try.call("the entry after the String changed") { d.get("k") }
  try.call("set Integer") { d.set("k", -42) }
  try.call("get Integer") { d.get("k") }
  try.call("set Float") { d.set("k", 1.5) }
  try.call("get Float") { d.get("k") }
  try.call("set largest Integer") { d.set("k", 9223372036854775807) }
  try.call("get largest Integer") { d.get("k") }
  try.call("set empty String") { d.set("k", "") }
  try.call("get empty String") { d.get("k") }
  try.call("set bytes") { d.set("k", "\x00\xff\xe3\x81\x82") }
  try.call("get bytes") { d.get("k").bytes }
  try.call("size") { d.size }
  try.call("delete") { d.delete("k") }
  try.call("delete again") { d.delete("k") }
  try.call("get deleted") { d.get("k") }
  try.call("size after delete") { d.size }
  try.call("values that grow and shrink") do
    [0, 1, 512, 513, 5000, 100_000, 10, 511, 513, 1024, 0, 70_000].map do |n|
      value = "x" * n
      d.set("k", value)
      d.get("k") == value && d.size == 1
    end.uniq
  end
  try.call("a number over a String and back") do
    d.set("k", "y" * 100)
    d.set("k", 7)
    n = d.incr("k")
    d.set("k", "z" * 100)
    [n, d.get("k") == "z" * 100]
  end
  clear.call(d)

when "add"
  clear.call(d)
  try.call("a missing key") { [d.add("k", "first"), d.get("k")] }
  try.call("a key with an entry") { [d.add("k", "second"), d.get("k")] }
  try.call("a longer and a shorter value") { [d.add("k", "x" * 5000), d.add("k", ""), d.get("k")] }
  try.call("a value of another class") { [d.add("k", 1), d.get("k")] }
  try.call("Integer and Float") { [d.add("i", -42), d.add("f", 1.5), d.get("i"), d.get("f")] }
  try.call("an entry whose value is 0") { [d.set("zero", 0), d.add("zero", 1), d.get("zero")] }
  try.call("size") { d.size }
  try.call("after delete") { [d.delete("k"), d.add("k", "third"), d.get("k")] }
  try.call("the entry stays as set and incr leave it") { [d.set("i", 7), d.incr("i"), d.add("i", 1), d.get("i")] }
  try.call("nil value") { d.add("none", nil) }
  try.call("Symbol value of a key with an entry") { d.add("k", :v) }
  try.call("value above the largest Integer") { d.add("none", 2**70) }
  try.call("ttl 0") { d.add("none", 1, 0) }
  try.call("empty key") { d.add("", 1) }
  try.call("Symbol key") { d.add(:none, 1) }
  try.call("one argument") { d.add("none") }
  try.call("four arguments") { d.add("none", 1, 1, 1) }
  try.call("nothing was added") { [d.get("none"), d.size] }
  clear.call(d)
  # The time to live is that of the call that made the entry.
  try.call("with a ttl") { [d.add("short", 1, 0.05), d.add("long", 1, 100), d.add("always", 1)] }
  try.call("the ttl of an entry does not change") { [d.add("short", 2, 100), d.add("long", 2, 0.05), d.add("always", 2, 0.05)] }
  Nginx::Async.sleep 150
  try.call("after the ttl") { [d.get("short"), d.get("long"), d.get("always")] }
  try.call("an expired entry is missing") do
    d.set("short", "old", 0.02)
    Nginx::Async.sleep 60
    [d.add("short", "new"), d.get("short")]
  end
  clear.call(d)
  6.times { |i| d.set("x#{i}", i, 0.02) }
  d.set("k", 1)
  Nginx::Async.sleep 60
  try.call("removes 2 expired entries each time") { [d.size, d.add("k", 2), d.size, d.add("new", 1), d.size] }
  clear.call(d)

when "incr"
  clear.call(d)
  try.call("create with 1") { d.incr("n") }
  try.call("add 1") { d.incr("n") }
  try.call("add delta") { d.incr("n", 10) }
  try.call("add negative") { d.incr("n", -2) }
  try.call("create with delta") { d.incr("m", 5) }
  try.call("create false of a missing key") { d.incr("none", 1, create: false) }
  try.call("the missing key") { d.get("none") }
  try.call("create false of a key") { d.incr("m", 2, create: false) }
  try.call("create nil with a ttl") { d.incr("none", 1, 10, create: nil) }
  try.call("create true") { d.incr("yes", 3, nil, create: true) }
  try.call("no keyword given by **{}") { d.incr("splat", 1, **{}) }
  try.call("Integer and Float") { d.incr("m", 0.5) }
  try.call("Float and Integer") { d.incr("m", 1) }
  try.call("create with Float") { d.incr("f", 0.25) }
  try.call("largest") { d.set("big", 9223372036854775807) }
  try.call("overflow") { d.incr("big") }
  try.call("the entry after the overflow") { d.get("big") }
  try.call("negative at the largest") { d.incr("big", -1) }
  big = 9223372036854775807 + 1
  small = -9223372036854775808
  try.call("smallest") { d.set("small", small) && d.get("small") == small }
  try.call("underflow") { d.incr("small", -1) }
  try.call("set above the largest") { d.set("small", big) }
  try.call("set below the smallest") { d.set("small", small - 1) }
  try.call("delta above the largest") { d.incr("small", big) }
  try.call("delta above the largest of a missing key") { d.incr("none", 2**70) }
  try.call("the entries after them") { [d.get("small") == small, d.get("none")] }
  try.call("Integer and largest delta") { d.incr("small", 9223372036854775807) }
  try.call("String entry") { d.set("s", "1") }
  try.call("incr of String") { d.incr("s") }
  try.call("the entry after the TypeError") { d.get("s") }
  try.call("set replaces it") { d.set("s", 1) && d.incr("s") }
  clear.call(d)

when "errors"
  clear.call(d)
  try.call("unknown name") { Nginx::SharedDict["nothing"] }
  try.call("name that is no String") { Nginx::SharedDict[:sd_main] }
  try.call("same object") { Nginx::SharedDict["sd_main"].equal?(Nginx::SharedDict["sd_main"]) }
  try.call("class") { d.class }
  try.call("new") { Nginx::SharedDict.new }
  try.call("allocate") { Nginx::SharedDict.allocate.class }
  try.call("dup") { d.dup.get("k") }
  try.call("FullError") { Nginx::SharedDict::FullError.superclass }
  try.call("Symbol key") { d.get(:k) }
  try.call("nil key") { d.set(nil, 1) }
  try.call("Integer key") { d.incr(1) }
  try.call("delete key") { d.delete(1.0) }
  try.call("empty key") { d.get("") }
  try.call("empty key of set") { d.set("", 1) }
  try.call("empty key of incr") { d.incr("") }
  try.call("empty key of delete") { d.delete("") }
  try.call("long key") { d.get("k" * 65_536) }
  try.call("longest key") { d.set("k" * 65_535, 1) && d.get("k" * 65_535) }
  try.call("delete longest key") { d.delete("k" * 65_535) }
  try.call("nil value") { d.set("k", nil) }
  try.call("true value") { d.set("k", true) }
  try.call("Symbol value") { d.set("k", :v) }
  try.call("Array value") { d.set("k", []) }
  try.call("nil delta") { d.incr("k", nil) }
  try.call("String delta") { d.incr("k", "1") }
  [0, -1, 0.0, 0.0009, -0.5, "1", true, 0.0 / 0.0, 1.0 / 0.0, 9223372036854775807, 1e30].each do |ttl|
    try.call("set ttl #{ttl.inspect}") { d.set("k", 1, ttl) }
    try.call("incr ttl #{ttl.inspect}") { d.incr("k", 1, ttl) }
  end
  try.call("a Hash for the ttl") { d.incr("k", 1, { :create => false }) }
  try.call("unknown keyword") { d.incr("k", 1, other: 1) }
  try.call("keyword of set") { d.set("k", 1, create: false) }
  try.call("no argument") { d.get }
  try.call("too many arguments") { d.get("k", 1) }
  try.call("keys prefix") { d.keys(1) }
  try.call("keys limit") { d.keys("", -1) }
  try.call("keys limit type") { d.keys("", "1x") }
  try.call("nothing was set") { [d.get("k"), d.size] }
  try.call("set after the errors") { d.set("k", 1, 0.001) && d.set("k", 2) && d.get("k") }
  clear.call(d)

when "ttl"
  clear.call(d)
  d.set("short", "v", 0.05)
  d.set("float", 1.5, 0.0501)
  d.set("long", "v", 100)
  d.set("replaced", 1, 0.05)
  d.set("replaced", 2)
  d.set("shortened", 1, 100)
  d.set("shortened", 2, 0.05)
  d.incr("counter", 1, 0.05)
  d.incr("counter", 1, 100)
  d.set("untouched", 1, 0.05)
  try.call("before") { [d.get("short"), d.get("float"), d.get("long"), d.get("replaced"), d.get("shortened"), d.get("counter"), d.size] }
  try.call("keys before") { d.keys.sort }
  Nginx::Async.sleep 150
  try.call("size counts what no operation removed") { d.size }
  try.call("after") { [d.get("short"), d.get("float"), d.get("long"), d.get("replaced"), d.get("shortened"), d.get("counter")] }
  try.call("get removed the expired ones it met") { d.size }
  try.call("keys") { d.keys.sort }
  try.call("keys removed the expired one it met") { d.size }
  try.call("delete of an expired entry") do
    d.set("e", 1, 0.02)
    Nginx::Async.sleep 60
    [d.delete("e"), d.size]
  end
  try.call("incr creates again") do
    d.incr("e", 5, 0.02)
    Nginx::Async.sleep 60
    [d.incr("e", 1, create: false), d.incr("e", 1), d.get("e")]
  end
  try.call("set of an expired entry") do
    d.set("e", "old", 0.02)
    Nginx::Async.sleep 60
    [d.set("e", "n"), d.get("e")]
  end
  clear.call(d)
  6.times { |i| d.set("x#{i}", i, 0.02) }
  Nginx::Async.sleep 60
  try.call("set and incr remove 2 expired entries each") do
    sizes = [d.size]
    d.set("new", 1)
    sizes << d.size
    d.incr("new")
    sizes << d.size
    d.incr("none", 1, create: false)
    sizes << d.size
  end
  clear.call(d)

when "keys"
  clear.call(d)
  names = (0...1500).map { |i| "p:#{i}" }
  names.each { |name| d.set(name, 1) }
  100.times { |i| d.set("q:#{i}", 1) }
  try.call("the default limit") { d.keys("p:").size }
  try.call("all of a prefix") { d.keys("p:", 2000).sort == names.sort }
  try.call("another prefix") { d.keys("q:").sort == (0...100).map { |i| "q:#{i}" }.sort }
  try.call("a longer prefix") { d.keys("p:14").sort == names.select { |n| n.start_with?("p:14") }.sort }
  try.call("every key") { d.keys("", 10_000).size }
  try.call("limits") { [0, 1, 255, 256, 257, 1599, 1600, 1601].map { |n| d.keys("", n).uniq.size } }
  try.call("no match") { d.keys("none") }
  try.call("no match of a long prefix") { d.keys("p:" * 40_000) }
  clear.call(d)
  try.call("empty") { [d.keys, d.size] }
  ["a\0b", "a\0c", "a", "\0", "\xff\xfe", "あ"].each_with_index { |key, i| d.set(key, i) }
  try.call("bytes") { ["a\0b", "a\0c", "a", "\0", "\xff\xfe", "あ"].map { |key| d.get(key) } }
  try.call("keys of bytes") { d.keys.map { |key| key.bytes }.sort }
  try.call("prefix of bytes") { d.keys("a\0").sort.map { |key| key.bytes } }
  clear.call(d)
  # ngx_murmur_hash2 gives the same hash for both
  d.set("user:1252", 1)
  d.set("user:498806", 2)
  try.call("keys with the same hash") do
    [[d.get("user:1252"), d.get("user:498806")], d.keys("user:").sort,
     [d.delete("user:1252"), d.get("user:1252"), d.get("user:498806")]]
  end
  clear.call(d)
  long = (0...5).map { |i| (97 + i).chr * 65_535 }
  long.each { |key| d.set(key, 1) }
  try.call("keys that fill the buffer") { d.keys.sort == long }
  try.call("the second of them") { d.keys("b").size }
  clear.call(d)

when "full"
  clear.call(full)
  n = 0
  error = begin
    loop do
      full.set("k#{n}", "x" * 1000)
      n += 1
    end
  rescue Nginx::SharedDict::FullError => e
    e
  end
  try.call("raised") { [error.class, error.message, error.is_a?(RuntimeError)] }
  try.call("more than 300 entries of 1000 bytes in 1m") { n > 300 && full.size == n }
  try.call("the first one is still there") { full.get("k0") == "x" * 1000 }
  try.call("set in place") { full.set("k0", "y" * 1000) && full.get("k0") == "y" * 1000 }
  try.call("set of a longer value") { full.set("k0", "z" * 1500) }
  try.call("the value before it") { full.get("k0") == "y" * 1000 }
  try.call("incr of a missing key with a long key") { full.incr("i" * 1500) }
  try.call("the missing key") { full.get("i" * 1500) }
  try.call("add of a missing key") { full.add("new", "n" * 1000) }
  try.call("add of a key with an entry") { [full.add("k0", "n" * 1000), full.get("k0") == "y" * 1000] }
  try.call("a number over a value") { full.set("k1", 1) && full.incr("k1") }
  try.call("a value that can never fit") { full.set("huge", "h" * 2_000_000) }
  try.call("no entry is gone") { full.size == n }
  try.call("room after delete") { full.delete("k2") && full.set("again", "x" * 1000) }
  clear.call(full)
  try.call("expired entries make room") do
    count = 0
    begin
      loop do
        full.set("t#{count}", "x" * 1000, 0.05)
        count += 1
      end
    rescue Nginx::SharedDict::FullError
    end
    Nginx::Async.sleep 100
    before = full.size
    full.set("later", "x" * 20_000)
    # gone are the 2 expired entries that every set removes, and those that
    # made room for the value
    [before == count, full.get("later").size, full.size < count - 2]
  end
  clear.call(full)
  try.call("empty") { full.size }

when "evict"
  # Entries of 5000 bytes: with pages of 64 KB, 8 of them are a page, so that
  # the removal of 30 gives whole pages.
  clear.call(evict)
  evict.set("kept", "k" * 5000)
  evict.set("idle", "i" * 5000)
  evict.incr("counter", 1)
  2000.times do |i|
    evict.set("e#{i}", "x" * 5000)
    evict.get("kept") if i % 10 == 0
    evict.incr("counter") if i % 10 == 5
  end
  try.call("the last ones") { [evict.get("e1999").size, evict.get("e1998").size] }
  try.call("the first ones") { [evict.get("idle"), evict.get("e0")] }
  try.call("the ones in use") { [evict.get("kept").size, evict.get("counter")] }
  try.call("size") { evict.size < 300 && evict.size > 60 }
  try.call("an entry that grows keeps its place") do
    evict.set("kept", "K" * 9000)
    evict.get("kept") == "K" * 9000
  end
  try.call("add removes the least recently used entries") do
    evict.get("e1999")
    before = evict.keys("e").size
    added = (0...40).map { |i| evict.add("a#{i}", "x" * 5000) }.uniq
    [added, evict.keys("e").size < before, evict.get("e1999").size]
  end
  (0...40).each { |i| evict.delete("a#{i}") }
  size = evict.size
  try.call("what can never fit") { evict.set("huge", "h" * 2_000_000) }
  try.call("removes nothing") { evict.size == size }
  try.call("what does not fit after the bounded removals") { evict.set("wide", "w" * 900_000) }
  try.call("removes at most 30") { size - evict.size }
  try.call("the entry that should grow stays") do
    evict.set("kept", "L" * 900_000) rescue evict.get("kept") == "K" * 9000
  end
  try.call("set after it") { evict.set("e", "x") && evict.get("e") }
  clear.call(evict)
  try.call("the only entry") do
    evict.set("only", "o" * 600_000)
    again = begin
      evict.set("only", "p" * 700_000)
    rescue Nginx::SharedDict::FullError => e
      e.class
    end
    [again, evict.get("only") == "o" * 600_000]
  end
  clear.call(evict)
  try.call("empty") { evict.size }

when "expired"
  full = Nginx::SharedDict["sd_expired"]
  evict = Nginx::SharedDict["sd_expired_evict"]
  # Fills a zone with counters, which take 256 bytes each with a key of this
  # length, and gives them times to live that end in another order than the
  # order in which nginx allocated them, so that the entries that expired
  # first are spread over the pages of the zone and the memory of a few of
  # them is of no use for a larger entry.
  counter = "c" * 60
  fill = lambda do |dict|
    n = 0
    begin
      loop do
        dict.incr("#{counter}#{n}", 1, 10)
        n += 1
      end
    rescue Nginx::SharedDict::FullError
    end
    n = dict.size
    dict.keys("c", 100_000).each_with_index { |key, i| dict.set(key, 1, 0.02 + (i * 7919 % 97) / 1000.0) }
    Nginx::Async.sleep 250
    n
  end
  # The first attempt, and whether it removed more entries than one
  # operation does while it holds the mutex once (256). 2 are those that
  # every set and incr remove.
  first = lambda do |dict, n, &block|
    result = begin
      block.call
    rescue Nginx::SharedDict::FullError => e
      e.class
    end
    removed = n - dict.size + (result == Nginx::SharedDict::FullError ? 0 : 1)
    [n > 1000, result, removed > 258]
  end
  [300, 60_000].each do |size|
    clear.call(full)
    n = fill.call(full)
    try.call("set of #{size} bytes") do
      first.call(full, n) { full.set("new", "x" * size) && full.get("new") == "x" * size }
    end
  end
  clear.call(full)
  n = fill.call(full)
  try.call("set of a longer value of an entry") do
    # 256 bytes as well: it fits after the 2 expired entries that it removes
    full.set("old", "o" * 100)
    n += 1
    result = first.call(full, n) { full.set("old", "x" * 5000) && full.get("old") == "x" * 5000 }
    result[0, 2] + [full.size > 0, result[2]]
  end
  clear.call(full)
  n = fill.call(full)
  try.call("incr of a long key") { first.call(full, n) { full.incr("i" * 1500, 7) } }
  clear.call(full)
  try.call("a value that can never fit removes no expired entry but 2") do
    n = fill.call(full)
    result = begin
      full.set("huge", "h" * 2_000_000)
    rescue Nginx::SharedDict::FullError => e
      e.class
    end
    [result, n - full.size]
  end
  clear.call(full)

  # With evict, the expired entries go before any live one, also when there
  # are more of them than the 30 live ones that a call removes at most. The
  # live ones are used longest ago. The counters leave less than 200000 bytes
  # of the zone with pages of 4 KB to 64 KB.
  clear.call(evict)
  live = (0...10).map { |i| "live#{i}" }
  live.each { |key| evict.set(key, "v" * 100) }
  1400.times { |i| evict.incr("#{counter}#{i}", 1, 10) }
  evict.keys("c", 100_000).each_with_index { |key, i| evict.set(key, 1, 0.02 + (i * 7919 % 97) / 1000.0) }
  Nginx::Async.sleep 250
  try.call("evict") do
    n = evict.size
    evict.set("new", "x" * 200_000)
    [n > 1000, evict.get("new").size, live.map { |key| evict.get(key) == "v" * 100 }.uniq]
  end
  clear.call(evict)

when "gc"
  clear.call(d)
  try.call("results survive the GC") do
    50.times { |i| d.set("g#{i}", "v" * (i * 40)) }
    ok = 0
    20.times do
      keys = d.keys("g")
      GC.start
      ok += 1 if keys.size == 50 && keys.all? { |key| d.get(key).size == key[1..-1].to_i * 40 }
    end
    ok
  end
  clear.call(d)
end

Nginx.rputs out.join("\n")
