# Hook script of test/conf/conf.d/140-http-parser-messages.conf (port 18392),
# for test/t/cases/http_parser_messages.rb. The query names one check, whose
# value the response has.

value =
  case Nginx::Request.new.args
  when 'encode'
    # all the bytes of the String have their form in the result
    encoded = HTTP::URL.encode("a\0b c\xFF~" + 'x' * 200_000)
    [encoded.size, encoded[0, 11], encoded[11..-1] == 'x' * 200_000].inspect
  when 'decode'
    HTTP::URL.decode('a%00b+c%FF~%4').bytes.join(' ')
  end
Nginx.rputs value
