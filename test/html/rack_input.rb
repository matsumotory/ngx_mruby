# What a Rack application reads from env["rack.input"], and the StringIO of
# mrbgems/mruby-stringio behind it (test/t/cases/rack_input.rb).

# The value of the block, or the class of what it raised.
result = lambda do |&block|
  begin
    block.call
  rescue => e
    e.class
  end
end

app = Proc.new do |env|
  input = env["rack.input"]
  results =
    case env["PATH_INFO"]
    when "/rack_input/read"
      [input.getc, input.gets(chomp: true), input.gets(1), input.read, input.read(1)]
    when "/rack_input/arguments"
      # Text of the request in place of a length, then an Integer in place of
      # the buffer, then a write that would end past the largest Integer. The
      # body is still there after them.
      [
        result.call { input.read(env["QUERY_STRING"]) },
        result.call { input.read(3, 12345) },
        result.call { input.seek(2**63 - 3); input.write("zzzzzzzz") },
        result.call { input.rewind; input.read },
      ]
    when "/rack_input/stringio"
      text = "abc".dup
      StringIO.new(text, "w")
      lines = StringIO.new
      lines.puts(["a", "b"])
      lines.close
      [
        StringIO.open("ab").read,
        StringIO.open("ab") { |io| io.read(1) },
        text,
        lines.string,
        result.call { lines.close },
        result.call { StringIO.new.string = nil },
      ]
    end
  [200, {"Content-Type" => "text/plain"}, results.map { |value| "#{value.inspect}\n" }]
end

run app
