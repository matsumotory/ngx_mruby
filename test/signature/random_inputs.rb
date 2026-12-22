# frozen_string_literal: true

# Random bytes, and shortened and changed copies of good texts, for the
# base64url and JSON checks of mrbgems/signature (CRuby 3.0 or later).
# docs/test/README.md, "Random inputs for Nginx::Signature".
#
#   ruby test/signature/random_inputs.rb [COUNT [SEED]]
#
# Builds test/signature/random_inputs.c with AddressSanitizer and
# UndefinedBehaviorSanitizer (CC names another compiler than cc), gives it
# COUNT inputs (default: 200000), and compares each answer with the one of the
# readers in this file, which were written from RFC 4648, 7515 and 8259 and
# share no code with the gem. Exits with 1 when an answer differs or a
# sanitizer reports something. The same SEED gives the same inputs.

require 'open3'
require 'strscan'
require 'tmpdir'

COUNT = Integer(ARGV[0] || 200_000, 10)
SEED = Integer(ARGV[1] || Random.new_seed % 1_000_000, 10)
RANDOM = Random.new(SEED)
BATCH = 20_000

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

def good
  case RANDOM.rand(10)
  when 0..5 then white + good_object(0) + white
  when 6 then nested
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
    when 4 then text[at, 0] = pick(%w[{ } [ ] , : " \\ \\u \\ud800 0 - . e a = + /] + ["\0", "\xff", "\xed\xa0\x80", ' ']).b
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
  different = 0
  (COUNT.to_f / BATCH).ceil.times do |batch|
    inputs = Array.new([BATCH, COUNT - batch * BATCH].min) { input }
    out, status = Open3.capture2(command, stdin_data: inputs.map { |i| [i.bytesize].pack('V') + i }.join, binmode: true)
    abort "#{status} in the inputs #{batch * BATCH} and later" unless status.success?

    answers = out.split("\n", -1).each_slice(2)
    inputs.zip(answers) do |text, (base64url, json)|
      expected = [reference_base64url(text), ReferenceJSON.answer(text)]
      accepted['base64url'] += 1 unless expected[0] == '-'
      accepted['JSON'] += 1 unless expected[1] == '-'
      next if expected == [base64url, json]

      different += 1
      puts "#{text.inspect}: #{[base64url, json].inspect}, expected #{expected.inspect}" if different <= 10
    end
  end
  puts "#{COUNT} inputs, good base64url #{accepted['base64url']}, good JSON #{accepted['JSON']}, #{different} different answers"
  exit 1 unless different.zero?
end
