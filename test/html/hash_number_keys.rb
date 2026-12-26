# The keys of this Hash are numbers, or Arrays that hold one; the arguments of
# the request say which. The keys of two groups of the same size are stored and
# read back by equal keys, and Array#uniq removes the duplicates of an Array of
# them. The answer is "keys found,unique keys,milliseconds" of each group.
hash_number_measure = lambda do |keys, again, rounds|
  started = Time.now
  table = {}
  keys.each_with_index { |key, i| table[key] = i }
  rounds.times { again.each { |key| table[key] } }
  unique = (keys + again).uniq.size
  milliseconds = ((Time.now - started) * 1000).to_i
  found = 0
  again.each_with_index { |key, i| found += 1 if table[key] == i }
  [found, unique, milliseconds]
end

# Two groups of 2048 Integers of 352 bits: the bytes of names.
large = lambda do
  same = ['']
  parts = [['H8aa', 'l9On'], ['q2aa', 'mCCn']] + [['p2aa', 'lCCn']] * 9
  parts.each { |a, b| same = same.map { |s| s + a } + same.map { |s| s + b } }
  others = (0...same.size).map { |i| i.to_s.rjust(same[0].size, '0') }
  [same, others].map { |names| names.map { |name| name.reverse.unpack('H*')[0].to_i(16) } }
end

# Two groups of 2048 Floats. Those of the first one have one of 64 values in
# their first six bytes, and one of 32 values in the other two.
floats = lambda do
  first = %w[
    bfffa492325d 544285873f98 7a839a8bd62d aef3f94111f7 1449c73e9152 746600ad84b4 cb145fc2fff0 a43dfe212972
    c66ab820bebd c7d48c5ccf03 0c5f66d379e2 4f17d0143b84 663632c0cfa0 ee23b87069dd 4593d6c2e590 448572db66ed
    b590cbf668ef cfff1abc6e99 796a6f2ff890 c38af12f8ddb 6554d07e7df1 8c34916e398d c3b896980a46 981804beba17
    15f9c3419841 c3cca446cf19 b9eaba7f53c2 c07f3a4d7b9e 338ab823c5ac 90e94e7c6868 f3eb1d426e12 f7e804448402
    4f70c681ba07 7299345e45e5 14d5d33dbd1d 2cd711a89f66 adec0ae53528 fb662e58bf1f 65dd32dd9872 7bcdea774cbe
    08ffdf2f092d 8187d4d57640 ba5765139c76 6b7d11ee7d19 1fa5bc087423 98c495a4dea2 b8a0ce1c79b2 e90259ab8b27
    43761a381bf7 210ad039ac6b cbaee7c7b2e8 70f78208df3f d218cddea3d1 fb079dabc0b5 420b3781a00e bb587157ea1c
    254d5ee97c36 49da81e56b1d d10dddae91af 6972c07411dd 1e1ee496cb5c 7690f524d1d9 43db050c6b43 0dc53e831622
  ]
  last = %w[
    01c5 05eb 0a72 2963 2c59 39e3 3f5d 406a 41e7 44af 4678 4959 51b4 6071 682b 68bc
    691a 6f8e 6fb8 733e 7a70 842d 8467 8544 91ac 9488 9a60 a35f a762 a8f2 aea5 b554
  ]
  same = []
  first.each { |a| last.each { |b| same << [a + b].pack('H*').unpack('E')[0] } }
  [same, (1..same.size).map { |i| i / 8.0 }]
end

# Two groups of 4096 Floats, or of Arrays of one: NaNs, which hold the same
# bytes, and others. A NaN is the same key as itself and no other, and so is an
# Array that holds one, so the keys are read back by the same objects.
nans = lambda do |wrap|
  groups = nil
  lambda do
    groups ||= [['000000000000f87f' * 4096].pack('H*').unpack('E*'), (1..4096).map { |i| i / 8.0 }].map do |numbers|
      wrap ? numbers.map { |number| [number] } : numbers
    end
  end
end

make = {
  # multiples of 2**32
  'multiple' => lambda { [(1..8192).map { |i| i * 2**32 }, (1..8192).to_a] },
  # numbers of 63 bits
  'wide' => lambda { [(1..8192).map { |i| 2**62 + i }, (1..8192).to_a] },
  'float' => floats,
  'nan' => nans.call(false),
  'nan_array' => nans.call(true),
  'large' => large,
  'array' => lambda { large.call.map { |numbers| numbers.map { |number| [number] } } },
}[Nginx::Var.new.args]

# The GC does not run in between: test.sh builds mruby with MRB_GC_STRESS,
# which collects at each allocation.
GC.disable
begin
  groups = make.call
  again = make.call
  rounds = groups[0].size > 2048 ? 1 : 20
  result = [0, 1].map do |i|
    # The shortest of three runs, so that a busy machine does not count.
    (0...3).map { hash_number_measure.call(groups[i], again[i], rounds) }.min_by { |r| r[2] }.join(',')
  end
ensure
  GC.enable
end
Nginx.rputs result.join(';')
