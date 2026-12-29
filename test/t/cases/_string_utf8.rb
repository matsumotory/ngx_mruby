# Prints what String methods give for letters of three bytes. mruby runs it in a
# build with MRB_UTF8_STRING, and the Ruby of the suite runs it as well:
# mruby_utf8_string.rb compares the two. A String is shown by its bytes.
def show(value)
  value.is_a?(String) ? "#{value.bytes.inspect} #{value.size}" : value.inspect
end

def result
  value = yield
  value.is_a?(Array) ? value.map { |v| show(v) }.join(', ') : show(value)
rescue StandardError => error
  error.class.inspect
end

a = "あ"
s = "あいう"

p "sub: #{[s.sub("い", "x"), s.sub("う", ""), s.sub("え", "x"), "あ-い".sub("-", "う")].map { |v| show(v) }.join(', ')}"
p "sub with a block: #{result { "あいあい".sub("い") { |m| m * 2 } }}"
p "sub with an empty pattern: #{result { s.sub("", "-") }}"
p "sub with a reference: #{result { [s.sub("い", "[\\0]"), s.sub("い", "\\`"), s.sub("い", "\\'")] }}"
p "sub!: #{result { t = s.dup; [t.sub!("い", "x"), t, t.sub!("え", "x")] }}"
p "gsub: #{result { [s.gsub("い", "x"), "あああ".gsub("あ", "いい"), "aあbあ".gsub("あ", "-"), "ああa-z".gsub("a", "b")] }}"
p "gsub with a block: #{result { "あいあい".gsub("い") { |m| m * 2 } }}"
p "gsub with an empty pattern: #{result { s.gsub("", "-") }}"
p "gsub!: #{result { t = "あいあ"; t = t.dup; [t.gsub!("あ", "x"), t, t.gsub!("え", "x")] }}"
p "gsub at the end: #{result { ["あいう".gsub("う", "xyz"), "あ".gsub("あ", ""), "あx".gsub("x", "い")] }}"
p "strip: #{result { ["あい ".strip, " あい\t\n".strip, "あ".strip, "  ".strip, "\u3000あ\u3000".strip] }}"
p "lstrip and rstrip: #{result { ["  あい ".lstrip, " あい  ".rstrip, "あ\0 ".rstrip] }}"
p "strip!: #{result { t = " あ "; t = t.dup; [t.strip!, t, t.strip!] }}"
p "delete_prefix: #{result { [s.delete_prefix("あ"), s.delete_prefix("い"), s.delete_prefix(""), s.delete_prefix(s)] }}"
p "delete_suffix: #{result { [s.delete_suffix("う"), s.delete_suffix("い"), s.delete_suffix(""), s.delete_suffix(s)] }}"
p "delete_prefix! and delete_suffix!: #{result { t = s.dup; [t.delete_prefix!("あ"), t.delete_suffix!("う"), t, t.delete_suffix!("え")] }}"
p "insert: #{result { [s.dup.insert(1, "x"), s.dup.insert(0, a), s.dup.insert(3, a), s.dup.insert(-1, "x"), s.dup.insert(-2, "x"), s.dup.insert(-4, "x")] }}"
p "insert too far: #{result { s.dup.insert(4, "x") }}, #{result { s.dup.insert(-5, "x") }}"
p "width: #{result { ["%5s|" % a, "%-5s|" % a, "%2s|" % s, "%5s|%5s|" % [a, "ab"]] }}"
p "precision: #{result { ["%.1s|" % s, "%.2s|" % s, "%.9s|" % s, "%5.1s|" % s, "%-5.2s|" % s] }}"
p "a character: #{result { ["%c|" % a, "%c|" % "x"] }}"
p "a pattern that is no String: #{["あ", :a, nil, 1, ["a"]].map { |v| result { "あa".gsub(v, "x") } }.join(', ')}"
p "sub! and gsub! with an expression: #{result { t = "あ-あ-".dup; [t.sub!(/-/, "+"), t, t.gsub!(/あ/, "い"), t, t.sub!(/z/, ""), t.gsub!(/z/, "")] }}"
