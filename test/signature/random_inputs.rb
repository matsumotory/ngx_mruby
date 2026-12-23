# frozen_string_literal: true

# Random bytes, and shortened and changed copies of good texts, for the
# base64url and JSON checks and the reader of Structured Fields of
# mrbgems/signature (CRuby 3.0 or later).
# docs/test/README.md, "Random inputs for Nginx::Signature".
#
#   ruby test/signature/random_inputs.rb [COUNT [SEED]]
#
# Builds test/signature/random_inputs.c with AddressSanitizer and
# UndefinedBehaviorSanitizer (CC names another compiler than cc), gives it
# COUNT inputs (default: 200000), and compares each answer with the one of the
# readers in this file, which were written from RFC 4648, 7515, 8259 and 9651
# and share no code with the gem. Exits with 1 when an answer differs or a
# sanitizer reports something. The same SEED gives the same inputs.

require 'open3'
require 'strscan'
require 'tmpdir'

COUNT = Integer(ARGV[0] || 200_000, 10)
SEED = Integer(ARGV[1] || Random.new_seed % 1_000_000, 10)
RANDOM = Random.new(SEED)
BATCH = 20_000
FORMS = %w[base64url JSON dictionary item].freeze

def pick(list)
  list[RANDOM.rand(list.size)]
end

# The bytes in hexadecimal, or "-".
def reference_base64url(text)
  return '-' if text.match?(/[^A-Za-z0-9_-]/n)

  bytes = text.tr('-_', '+/').unpack1('m')
  [bytes].pack('m0').tr('+/', '-_').delete('=') == text ? bytes.unpack1('H*') : '-'
end

# A reader of one JSON object with the rules of sig_json_check.
class ReferenceJSON
  class Bad < StandardError; end

  ESCAPES = { '"' => '"', '\\' => '\\', '/' => '/', 'b' => "\b", 'f' => "\f", 'n' => "\n", 'r' => "\r", 't' => "\t" }.freeze

  # The line that random_inputs.c prints.
  def self.answer(text)
    text = text.dup.force_encoding('UTF-8')
    return '-' unless text.valid_encoding?

    object = new(text).read
    return '+' unless object.key?('kid')

    object['kid'].is_a?(String) ? "+=#{object['kid'].unpack1('H*')}" : '+false'
  rescue Bad
    '-'
  end

  def initialize(text)
    @s = StringScanner.new(text)
  end

  def read
    space
    bad unless @s.check(/\{/)
    object = value(0)
    space
    bad unless @s.eos?
    object
  end

  private

  def bad
    raise Bad
  end

  def space
    @s.skip(/[ \t\n\r]*/)
  end

  def value(depth)
    if @s.skip(/\{/) then object(depth + 1)
    elsif @s.skip(/\[/) then array(depth + 1)
    elsif @s.check(/"/) then string
    elsif @s.skip(/-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null/) then 0
    else bad
    end
  end

  def object(depth)
    bad if depth > 32
    members = {}
    space
    return members if @s.skip(/\}/)

    loop do
      name = string
      bad if members.key?(name) || name.include?("\0")
      space
      bad unless @s.skip(/:/)
      space
      members[name] = value(depth)
      space
      return members if @s.skip(/\}/)

      bad unless @s.skip(/,/)
      space
    end
  end

  def array(depth)
    bad if depth > 32
    space
    return [] if @s.skip(/\]/)

    loop do
      value(depth)
      space
      return [] if @s.skip(/\]/)

      bad unless @s.skip(/,/)
      space
    end
  end

  def string
    raw = @s.scan(/"(?:[^"\\\u0000-\u001f]|\\["\\\/bfnrt]|\\u[0-9a-fA-F]{4})*"/) || bad
    result = raw[1..-2].gsub(/\\u[dD][89abAB]\h{2}\\u[dD][c-fC-F]\h{2}|\\u\h{4}|\\./) do |escape|
      units = escape.scan(/\\u(\h{4})/).flatten.map { |unit| unit.to_i(16) }
      case units.size
      when 0 then ESCAPES.fetch(escape[1])
      when 1
        bad if units[0].between?(0xd800, 0xdfff)
        [units[0]].pack('U')
      else [0x10000 + ((units[0] - 0xd800) << 10) + units[1] - 0xdc00].pack('U')
      end
    end
    result.b
  end
end

# A reader of Structured Fields (RFC 9651) with the limits of the gem, which
# gives the serialized form.
class ReferenceFields
  class Bad < StandardError; end
  class Limit < StandardError; end

  KEY = /[a-z*][a-z0-9_\-.*]*/.freeze

  # The lines that random_inputs.c prints for a Dictionary and an Item.
  def self.answers(text)
    %i[dictionary item].map do |kind|
      raise Limit if text.bytesize > 8192

      new(text).public_send(kind)
    rescue Bad
      '-'
    rescue Limit
      'limit'
    end
  end

  def initialize(text)
    @s = StringScanner.new(text)
    @s.skip(/ */)
  end

  def dictionary
    members = {}
    seen = 0
    until @s.eos?
      name = @s.scan(KEY) || bad
      value = if !@s.skip(/=/) then "?1#{params}"
              elsif @s.skip(/\(/) then inner_list
              else bare + params
              end
      raise Limit if (seen += 1) > 32

      # a name that comes again keeps its place in a Hash
      members[name] = value
      @s.skip(/[ \t]*/)
      break if @s.eos?

      @s.skip(/,[ \t]*/) || bad
      bad if @s.eos?
    end
    "+#{members.map { |name, value| "#{hex(name)}=#{hex(value)}" }.join(',')}"
  end

  def item
    @value = nil
    text = bare
    value = @value
    text += params
    @s.skip(/ */)
    bad unless @s.eos?
    "+#{hex(text)}#{"=#{hex(value)}" if value}"
  end

  private

  def bad
    raise Bad
  end

  def hex(text)
    text.unpack1('H*')
  end

  def inner_list
    items = []
    loop do
      @s.skip(/ */)
      break if @s.skip(/\)/)

      items << bare + params
      bad unless @s.check(/[ )]/)
      raise Limit if items.size > 32
    end
    "(#{items.join(' ')})#{params}"
  end

  def params
    list = {}
    seen = 0
    while @s.skip(/; */)
      name = @s.scan(KEY) || bad
      value = @s.skip(/=/) ? bare : '?1'
      raise Limit if (seen += 1) > 16

      list[name] = value
    end
    list.map { |name, value| value == '?1' ? ";#{name}" : ";#{name}=#{value}" }.join
  end

  def bare
    case @s.peek(1)
    when /[-0-9]/n then number
    when '"' then string
    when /[A-Za-z*]/n then @s.scan(%r{[A-Za-z0-9!\#$%&'*+\-.^_`|~:/]+})
    when ':' then bytes
    when '?' then @s.scan(/\?[01]/) || bad
    when '@' then date
    when '%' then display
    else bad
    end
  end

  def number
    text = @s.scan(/-?[0-9]+(?:\.[0-9]*)?/) || bad
    integer, fraction = text.delete('-').split('.', 2)
    bad unless fraction ? integer.size <= 12 && fraction.size.between?(1, 3) : integer.size <= 15
    return text.to_i.to_s unless fraction

    value = "#{integer.to_i}.#{fraction.sub(/0+\z/, '')}"
    value += '0' if value.end_with?('.')
    text.start_with?('-') && value != '0.0' ? "-#{value}" : value
  end

  def date
    @s.skip(/@/)
    bad unless @s.check(/[-0-9]/)
    text = number
    bad if text.include?('.')
    "@#{text}"
  end

  def string
    text = @s.scan(/"[^"\\]*(?:\\["\\][^"\\]*)*"/n) || bad
    bad if text.match?(/[^ -~]/n)
    @value = text[1..-2].gsub(/\\(.)/, '\1')
    text
  end

  def bytes
    text = (@s.scan(%r{:[A-Za-z0-9+/]*={0,2}:}) || bad)[1..-2]
    data = text.delete('=')
    bad if data.size % 4 == 1 || (data.empty? && !text.empty?)
    @value = data.unpack1('m')
    ":#{[@value].pack('m0')}:"
  end

  def display
    text = @s.scan(/%"(?:[ !\#$&-~]|%[0-9a-f]{2})*"/) || bad
    value = text[2..-2].gsub(/%(..)/) { [Regexp.last_match(1)].pack('H2') }
    bad unless value.dup.force_encoding('UTF-8').valid_encoding?
    "%\"#{value.gsub(/[^ -~]|[%"]/n) { |c| format('%%%02x', c.ord) }}\""
  end
end

NAMES = %w[alg kid typ a b c n1 n2].freeze
STRINGS = ['', 'a', 'kid', 'é', '日本', "\u{1f600}", '\\n', '\\"', '\\\\', '\\u0061', '\\u00e9', '\\ud83d\\ude00', '\\u0000', '\\/',
           '\\u006bid'].freeze
NUMBERS = %w[0 -0 1 12 -3 0.5 1e9 -1.25E-3 123456789012345678901234567890 1e999].freeze

def white
  RANDOM.rand(6).zero? ? pick([' ', "\t", "\n", "\r", '  ']) : ''
end

def good_value(depth)
  case RANDOM.rand(depth > 3 ? 4 : 7)
  when 0 then "\"#{Array.new(RANDOM.rand(4)) { pick(STRINGS) }.join}\""
  when 1 then pick(NUMBERS)
  when 2 then pick(%w[true false null])
  when 3 then pick(%w[{} []])
  when 4 then "[#{Array.new(RANDOM.rand(5)) { white + good_value(depth + 1) + white }.join(',')}]"
  else good_object(depth + 1)
  end
end

def good_object(depth)
  names = NAMES.sample(RANDOM.rand(NAMES.size + 1), random: RANDOM)
  names += Array.new(RANDOM.rand(30)) { |i| "m#{i}" } if RANDOM.rand(8).zero?
  members = names.map { |name| %(#{white}"#{name.sub('a', RANDOM.rand(4).zero? ? '\\u0061' : 'a')}"#{white}:#{white}#{good_value(depth)}#{white}) }
  "{#{members.join(',')}}"
end

# From one level less than allowed to one level more.
def nested
  levels = 30 + RANDOM.rand(4)
  RANDOM.rand(2).zero? ? "{\"a\":#{'[' * levels}#{']' * levels}}" : "#{'{"":' * levels}0#{'}' * levels}"
end

def digits(from, to)
  Array.new(from + RANDOM.rand(to - from + 1)) { RANDOM.rand(10) }.join
end

def good_bare
  case RANDOM.rand(9)
  when 0 then "#{pick(['', '-'])}#{digits(1, 15)}"
  when 1 then "#{pick(['', '-'])}#{digits(1, 12)}.#{digits(1, 3)}"
  when 2..3 then "\"#{Array.new(RANDOM.rand(5)) { pick(['a', '@path', ' ', '\\"', '\\\\', '~']) }.join}\""
  when 4 then pick(%w[a *b/c tok:en A!#$%&'*+-.^_`|~])
  when 5 then ":#{[RANDOM.bytes(RANDOM.rand(9))].pack('m0').sub(/=+\z/) { |padding| pick([padding, padding, '', '=']) }}:"
  when 6 then pick(%w[?0 ?1])
  when 7 then "@#{pick(['', '-'])}#{digits(1, 15)}"
  else "%\"#{Array.new(RANDOM.rand(5)) { pick(['a', ' ', '%25', '%22', '%c3%bc', '%f0%9f%98%80', '%41', '%00']) }.join}\""
  end
end

def good_params
  count = RANDOM.rand(12).zero? ? 14 + RANDOM.rand(5) : [0, RANDOM.rand(5) - 1].max
  Array.new(count) { |i| ";#{pick(['', '', ' '])}#{pick(['a', 'b*', "p#{i}", "p#{i}"])}#{"=#{good_bare}" if RANDOM.rand(4) > 0}" }.join
end

# A Dictionary, now and then around the limits of its size.
def good_dictionary
  count = RANDOM.rand(20).zero? ? 30 + RANDOM.rand(5) : 1 + RANDOM.rand(4)
  members = Array.new(count) do |i|
    name = pick(['a', '*b', "sig#{i}", "sig#{i}"])
    case RANDOM.rand(count > 9 ? 2 : 5)
    when 0 then name + good_params
    when 1..2 then "#{name}=#{good_bare}#{good_params}"
    else
      items = RANDOM.rand(20).zero? ? 30 + RANDOM.rand(5) : RANDOM.rand(5)
      "#{name}=(#{pick(['', ' '])}#{Array.new(items) { good_bare + good_params }.join(pick([' ', '  ']))}#{pick(['', ' '])})#{good_params}"
    end
  end
  members.join(pick([',', ', ', " \t,\t "]))
end

def good
  case RANDOM.rand(20)
  when 0..5 then white + good_object(0) + white
  when 6 then nested
  when 7..13 then good_dictionary
  when 14..16 then good_bare + good_params
  else [RANDOM.bytes(RANDOM.rand(40))].pack('m0').tr('+/', '-_').delete('=')
  end.b
end

# One to four changes of a good text.
def changed(text)
  text = text.dup
  (1 + RANDOM.rand(4)).times do
    at = RANDOM.rand(text.bytesize + 1)
    case RANDOM.rand(7)
    when 0 then text = text.byteslice(0, at)
    when 1 then text = text.byteslice(at..-1)
    when 2 then text.setbyte(at, RANDOM.rand(256)) if at < text.bytesize
    when 3 then text.setbyte(at, text.getbyte(at) ^ (1 << RANDOM.rand(8))) if at < text.bytesize
    when 4 then text[at, 0] = pick(%w[{ } [ ] , : " \\ \\u \\ud800 0 - . e a = + / ( ) ; ? @ %] + ["\0", "\xff", "\xed\xa0\x80", ' ']).b
    when 5 then text[at, RANDOM.rand(4)] = ''.b
    else text[at, 0] = text.byteslice(RANDOM.rand(text.bytesize + 1), RANDOM.rand(12)).to_s
    end
  end
  text
end

def input
  case RANDOM.rand(10)
  when 0 then RANDOM.bytes(RANDOM.rand(64))
  when 1..3 then good
  else changed(good)
  end
end

Dir.mktmpdir do |dir|
  command = File.join(dir, 'random_inputs')
  system(ENV.fetch('CC', 'cc'), '-g', '-O1', '-Wall', '-Wextra', '-Wno-missing-field-initializers',
         '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
         '-o', command, File.join(__dir__, 'random_inputs.c'), exception: true)
  puts "seed #{SEED}"
  accepted = Hash.new(0)
  limited = Hash.new(0)
  different = 0
  (COUNT.to_f / BATCH).ceil.times do |batch|
    inputs = Array.new([BATCH, COUNT - batch * BATCH].min) { input }
    out, status = Open3.capture2(command, stdin_data: inputs.map { |i| [i.bytesize].pack('V') + i }.join, binmode: true)
    abort "#{status} in the inputs #{batch * BATCH} and later" unless status.success?

    answers = out.split("\n", -1).each_slice(FORMS.size)
    inputs.zip(answers) do |text, answer|
      expected = [reference_base64url(text), ReferenceJSON.answer(text), *ReferenceFields.answers(text)]
      FORMS.zip(expected) do |form, result|
        accepted[form] += 1 unless ['-', 'limit'].include?(result)
        limited[form] += 1 if result == 'limit'
      end
      next if expected == answer

      different += 1
      puts "#{text.inspect}: #{answer.inspect}, expected #{expected.inspect}" if different <= 10
    end
  end
  puts "#{COUNT} inputs, #{FORMS.map { |form| "good #{form} #{accepted[form]}" }.join(', ')}, " \
       "beyond a limit #{limited.values.sum}, #{different} different answers"
  exit 1 unless different.zero?
end
