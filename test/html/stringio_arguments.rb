# Calls StringIO with a number of the request (test/t/cases/stringio_arguments.rb).

# The value of the block, or the class of what it raised.
result = lambda do |&block|
  begin
    block.call
  rescue => e
    e.class
  end
end

# The lines that the block gets. It raises after 100 of them, so that a loop
# that would not end answers as well.
lines = lambda do |&block|
  got = []
  block.call(lambda do |line|
    raise "more than 100 lines" if got.size >= 100
    got << line
  end)
  got
end

app = Proc.new do |env|
  input = env["rack.input"]
  n = env["QUERY_STRING"].to_i
  results =
    case env["PATH_INFO"]
    when "/stringio/lines"
      text = input.read
      # readlines of an object that takes no more than 100 calls of its gets
      guarded = StringIO.new(text)
      calls = 0
      guarded.define_singleton_method(:__gets) do |*args|
        raise "more than 100 lines" if (calls += 1) > 100
        super(*args)
      end
      input.rewind
      [
        result.call { lines.call { |add| input.each(n) { |line| add.call(line) } } },
        result.call { lines.call { |add| StringIO.new(text).each_line("\n", n) { |line| add.call(line) } } },
        result.call { guarded.readlines(n) },
      ]
    when "/stringio/gets"
      [
        input.gets("\n", n),
        result.call { input.gets("\n", n.to_s) },
        result.call { input.gets([n]) },
        input.gets("\n", nil),
      ]
    when "/stringio/read"
      text = input.read
      input.pos = n
      own = [input.read(100, input.string), input.string]
      strio = StringIO.new(text.dup)
      strio.pos = 100 + n
      buffer = "buffer".dup
      [own, result.call { [strio.read(0, buffer), buffer] }]
    when "/stringio/closed"
      strio = StringIO.new(input.read)
      strio.close
      kept = nil
      StringIO.open("abc".dup) { |io| kept = io }
      [
        result.call { strio.eof? },
        result.call { kept.reopen("de".dup); kept.read },
      ]
    end
  [200, {"Content-Type" => "text/plain"}, results.map { |value| "#{value.inspect}\n" }]
end

run app
