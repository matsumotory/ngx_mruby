# The checks of test/t/cases/http_parser_messages.rb. The mruby of the test
# build runs this file, because the default build of nginx does not take
# mruby-http. The argument names one check, whose value the script prints.

value =
  case ARGV[0]
  when 'encode'
    # all the bytes of the String have their form in the result
    encoded = HTTP::URL.encode("a\0b c\xFF~" + 'x' * 200_000)
    [encoded.size, encoded[0, 11], encoded[11..-1] == 'x' * 200_000].inspect
  when 'decode'
    HTTP::URL.decode('a%00b+c%FF~%4').bytes.join(' ')
  end
puts value
