# Stores keys in a Hash of more than 16 entries and in a Set of more than 224
# elements, and looks them up by other objects that are equal to them. The
# answer has a line for each pair of keys: its name, whether the Hash and the
# Set find the second key, and whether they find a key that is not equal to it.
class HashEqualWord
  attr_reader :word
  def initialize(word)
    @word = word
  end

  def hash
    @word.downcase.hash
  end

  def eql?(other)
    other.is_a?(HashEqualWord) && @word.downcase == other.word.downcase
  end
end

class HashEqualText < String
  def hash
    downcase.hash
  end

  def eql?(other)
    other.is_a?(HashEqualText) && downcase == other.downcase
  end
end

# An Array with a `hash` of its own, and one whose `each` decides what it is.
class HashEqualFirst < Array
  def hash
    first.hash
  end

  def eql?(other)
    other.is_a?(HashEqualFirst) && first == other.first
  end
end

class HashEqualBag < Array
  def each(&block)
    sort.to_a.each(&block)
  end

  def sort
    [].concat(self).sort
  end

  def eql?(other)
    other.is_a?(HashEqualBag) && sort == other.sort
  end
end
HashEqualMember = Struct.new(:name, :level) unless Object.const_defined?(:HashEqualMember)
HashEqualOther = Struct.new(:name, :level) unless Object.const_defined?(:HashEqualOther)

entries = (0...17).map { |i| ["name#{i}", i] }
moved = [entries[16]] + entries[1..15] + [entries[0]]
holder = ['holder']
holder << holder
pairs = {
  'array' => [['a', 1], ['a', 1], ['a', 1.0]],
  'nested' => [['a', ['b', [nil, true]], :c], ['a', ['b', [nil, true]], :c], ['a', ['b', [nil, false]], :c]],
  'flat' => [['a', ['b']], ['a', ['b']], [['a'], 'b']],
  'numbers' => [[2**70, 1.5, -1], [2**70, 1.5, -1], [2**70 + 1, 1.5, -1]],
  'zero' => [[0.0], [-0.0], [0]],
  'empty' => [[], [], [[]]],
  'struct' => [HashEqualMember.new('a', [1]), HashEqualMember.new('a', [1]), HashEqualOther.new('a', [1])],
  'hash' => [{ 'a' => ['b'] }, { 'a' => ['b'] }, { 'a' => ['c'] }],
  'hash_moved' => [Hash[entries], Hash[moved], Hash[entries[0..15]]],
  'object' => [[HashEqualWord.new('Word')], [HashEqualWord.new('word')], [HashEqualWord.new('words')]],
  'text' => [[HashEqualText.new('Text')], [HashEqualText.new('text')], [HashEqualText.new('texts')]],
  'array_hash' => [HashEqualFirst.new(['a', 1]), HashEqualFirst.new(['a', 2]), HashEqualFirst.new(['b', 1])],
  'array_each' => [HashEqualBag.new(%w[a b]), HashEqualBag.new(%w[b a]), HashEqualBag.new(%w[a c])],
  'itself' => [holder, holder, ['holder']],
}

GC.disable
begin
  lines = pairs.map do |name, (key, equal, other)|
    table = {}
    (1..20).each { |i| table["filler#{i}"] = i }
    table[key] = :found
    set = Set.new((1..300).map { |i| "filler#{i}" })
    set << key
    "#{name}:#{table[equal].inspect},#{set.include?(equal)},#{table[other].inspect},#{set.include?(other)}"
  end
ensure
  GC.enable
end
# What `hash` gives to a script is the same in every process.
lines << "values:#{[['a', 1], ['a', ['b', nil]], { 'a' => 1 }, HashEqualMember.new('a', 1)].map(&:hash).join(',')}"
Nginx.rputs lines.join("\n")
