# Stores keys in a Hash of more than 16 entries and in a Set of more than 224
# elements, and looks them up by other objects that are equal to them. The
# answer has a line for each pair of keys: its name, whether the Hash and the
# Set find the second key, and whether they find a key that is not equal to it;
# or the exception that the lookups raised. Then a line for each two kinds of
# keys that are equal to each other: how many of 200 keys of one kind a Hash
# finds by keys of the other kind, and how many Array#uniq leaves of both.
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

# An object and a Struct that are equal to each other when their words are.
module HashEqualByWord
  def hash
    word.downcase.hash
  end

  def eql?(other)
    other.is_a?(HashEqualByWord) && word.downcase == other.word.downcase
  end
end

class HashEqualWordObject
  include HashEqualByWord
  attr_reader :word
  def initialize(word)
    @word = word
  end
end
unless Object.const_defined?(:HashEqualWordStruct)
  HashEqualWordStruct = Struct.new(:word) { include HashEqualByWord }
  # A Struct that is equal to an Array of its members. Its `hash` is the one of
  # that Array.
  HashEqualList = Struct.new(:name, :level) do
    def eql?(other)
      to_a == other.to_a
    end
  end
end

# An element whose `hash` writes to the Hash that holds it: the first one adds
# an entry, the second one puts equal contents in place of the ones there.
class HashEqualNoted < HashEqualWord
  attr_writer :holder
  def hash
    @holder['noted'] ||= super
  end
end

class HashEqualRenewed < HashEqualWord
  attr_writer :holder
  def hash
    @holder.replace(@holder.dup)
    super
  end
end
hash_equal_holder = lambda do |element|
  element.holder = { 'first' => 1, 'element' => element, 'last' => 2 }
end

# In a lambda, whose variables go away with it: the methods of HashEqualList
# and HashEqualWordStruct above keep the variables of the script itself, and
# thousands of objects would stay in the heap for the cases that follow.
hash_equal_lines = lambda do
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
    'noted' => %w[Word word words].map { |word| hash_equal_holder.call(HashEqualNoted.new(word)) },
    'renewed' => %w[Word word words].map { |word| hash_equal_holder.call(HashEqualRenewed.new(word)) },
  }
  words = (1..200).map { |i| "Word#{i}" }
  kinds = {
    'object_struct' => [
      words.map { |word| [HashEqualWordObject.new(word)] },
      words.map { |word| [HashEqualWordStruct.new(word.downcase)] },
    ],
    'list_array' => [words.map { |word| [HashEqualList.new(word, 1)] }, words.map { |word| [[word, 1]] }],
  }

  GC.disable
  begin
    lines = pairs.map do |name, (key, equal, other)|
      begin
        table = {}
        (1..20).each { |i| table["filler#{i}"] = i }
        table[key] = :found
        set = Set.new((1..300).map { |i| "filler#{i}" })
        set << key
        "#{name}:#{table[equal].inspect},#{set.include?(equal)},#{table[other].inspect},#{set.include?(other)}"
      rescue => e
        "#{name}:#{e.class} #{e.message}"
      end
    end
    kinds.each do |name, (keys, equal)|
      table = {}
      equal.each_with_index { |key, i| table[key] = i }
      found = 0
      keys.each_with_index { |key, i| found += 1 if table[key] == i }
      lines << "#{name}:#{found},#{(keys + equal).uniq.size}"
    end
  ensure
    GC.enable
  end
  lines
end
lines = hash_equal_lines.call
# What `hash` gives to a script is the same in every process.
lines << "values:#{[['a', 1], ['a', ['b', nil]], { 'a' => 1 }, HashEqualMember.new('a', 1)].map(&:hash).join(',')}"
Nginx.rputs lines.join("\n")
