# The String methods of mrbgems/mruby-onig-regexp in an mruby with
# MRB_UTF8_STRING, for test/t/cases/mruby_utf8_string.rb, which runs this
# script with that mruby and compares what it prints: the results first, then
# what the methods take for a text of twice the length.

# U+3042 and U+3044 have three bytes each.
A = "\xe3\x81\x82"
I = "\xe3\x81\x84"

# The parts of a text before and after a match, longer and shorter than what a
# String holds without memory of its own
[[A * 20, I * 20], [A, I], ['', '']].each do |before, after|
  match = /-/.match("#{before}-#{after}")
  p [match.pre_match == before, match.post_match == after, match.pre_match.size, match.post_match.size, match[0]]
end
p "#{A * 20}-#{I * 20}-#{A}".split(/-/).map { |part| part.size }
p "#{A * 20}-#{I * 20}-#{A}".scan(/[^-]+/).map { |part| part.size }
p "#{A * 20}-#{I * 20}-#{A}".sub(/-.*-/) { |part| part.size.to_s } == "#{A * 20}22#{A}"

# The key of a replacement is the text of the match, wherever it is.
marks = { A => 'a', '-' => '+' }
p ["#{A}-#{A}".gsub(/./, marks), "#{A * 3}-".sub(/-/, marks) == "#{A * 3}+", "#{I}-#{A}".gsub(/[^-]/, marks)]

# A text, a part of it and what a script makes of them change on their own.
text = "#{A * 20}-#{I * 20}".freeze
match = /-/.match(text)
part = match.post_match
part << 'x'
part[0] = 'y'
p [part == "y#{I * 19}x", match.post_match == I * 20, text == "#{A * 20}-#{I * 20}", part.frozen?]
text = "#{A * 20}-#{I * 20}"
parts = text.scan(/[^-]+/)
text[0] = 'z'
text << 'x'
p [parts == [A * 20, I * 20], text == "z#{A * 19}-#{I * 20}x"]

# The parts of a binary String have the characters of UTF-8.
p "#{A * 20}-#{I}".b.scan(/[^-]+/).map { |part| part.size }

# The name of a group, which is a part of a longer text
name = 'n' * 40
match = /a(?<#{name}>b)/.match('ab')
part = "#{name}-#{A}".split(/-/).first
begin
  p [match[part], match.begin(part), match.end(part), match.offset(part)]
rescue IndexError => e
  p e.class
end

# The options of an expression, also a part of a longer text: "n" has no option
options = "#{name}-ixm".split(/-/).first
p [Regexp.new('b', options), Regexp.new('b', options + 'i')].map { |regexp| regexp.options & 7 }

# The source of an expression, a part of a longer text that a match gave: the
# text of the expression, and another expression with it inside
[A * 20, "#{A * 20}\0#{I}"].each do |name|
  source = "(?i:#{name}x)"
  regexp = Regexp.new(/\A\((.*)\)\z/.match("(#{source})")[1])
  p [regexp.to_s == Regexp.new(source).to_s, regexp.inspect == Regexp.new(source).inspect, regexp == Regexp.new(source),
     "-#{name}X" =~ /\A-#{regexp}\z/, '-zz' =~ /-#{regexp}/]
end

# String#byteindex counts bytes, and the expression sees the text before the
# position.
text = "#{A}ab"
place = [text.byteindex(/b/), text.byteindex(/b/, 3), $~.pre_match == "#{A}a", text.byteindex(/b/, -1)]
place << text.byteindex(/\Aa/, 3) << text.byteindex(/(?<=a)b/, 4) << text.byteindex(/z/) << text.byteindex(/b/, 9)
begin
  place << text.byteindex(/a/, 1)
rescue StandardError => error
  place << error.class
end
p place

METHODS = {
  'gsub' => ->(text) { text.gsub(/ /, '') },
  'gsub with a group' => ->(text) { text.gsub(/( )/, '\1') },
  'gsub with a Hash' => ->(text) { text.gsub(/ /, { ' ' => '+' }) },
  'gsub with a block' => ->(text) { text.gsub(/ /) { |_| $~.end(0).to_s } },
  'scan' => ->(text) { text.scan(/ /) },
  'scan with a group' => ->(text) { text.scan(/( )/) },
  'scan with a block' => ->(text) { text.scan(/ /) { |_| $~.offset(0) } },
  'split' => ->(text) { text.split(/ /) },
  'match and post_match' => ->(text) { text = match.post_match while (match = / /.match(text)) },
  '=~ and post_match' => ->(text) { text = $~.post_match while text =~ / / },
  'match from a position' => lambda { |text|
    pos = 0
    pos = match.end(0) while (match = / /.match(text, pos))
  }
}

# The bytes of the Strings that a call makes, all of which stay without the GC
def bytes_of(method, text)
  GC.start
  GC.disable
  before = ObjectSpace.memsize_of_all(String)
  method.call(text)
  ObjectSpace.memsize_of_all(String) - before
ensure
  GC.enable
end

def shortest_time
  (1..3).map do
    GC.start
    start = Time.now
    yield
    Time.now - start
  end.min
end

METHODS.each do |name, method|
  # 1000 and 2000 matches
  short, long = [1000, 2000].map { |n| bytes_of(method, "#{A} " * n) }
  p "bytes of #{name}: #{long <= short * 3 ? 'in proportion' : "#{short}, then #{long}"}"
end

METHODS.each do |name, method|
  # 8000 matches in one text, and in 80 texts
  text = "#{A} " * 8000
  part = "#{A} " * 100
  one = shortest_time { method.call(text) }
  many = shortest_time { 80.times { method.call(part) } }
  p "time of #{name}: #{one <= many * 5 ? 'in proportion' : "#{one} in one text, #{many} in 80 texts"}"
end
