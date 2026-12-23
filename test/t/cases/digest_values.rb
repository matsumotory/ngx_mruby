# Digest and Digest::HMAC of mrbgems/mruby-digest give the values that the
# specifications of the algorithms have as examples, and the same value each
# time that a script asks for it. An OpenSSL can lack RIPEMD-160: OpenSSL 3.0.0
# to 3.0.6 have it in the legacy provider only. Digest::RMD160 raises
# NotImplementedError then, and the worker goes on. Config:
# test/conf/conf.d/161-digest-values.conf (port 18398). Hook script:
# test/html/digest_values.rb.

t = SimpleTest.new "ngx_mruby test: Digest and Digest::HMAC (test/conf/conf.d/161-digest-values.conf)"

digest_names = %w[MD5 RMD160 SHA1 SHA256 SHA384 SHA512]
digest_values = {
  'hexdigest' => [
    '900150983cd24fb0d6963f7d28e17f72',
    '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc',
    'a9993e364706816aba3e25717850c26c9cd0d89d',
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
    '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'
  ],
  'hexdigest-twice' => ['true true true true'] * 6,
  'hmac' => [
    '750c783e6ab0b503eaa86e310a5db738',
    'dda6c0213a485a9e24f4742064a7f033b43c4069',
    'effcdf6ae5eb2fa2d27416d5f184df9c259a7c79',
    '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649',
    '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554' +
    '9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737'
  ],
  'hmac-twice' => ['true true true'] * 6
}

http = HttpRequest.new
worker = http.get(base(18398) + '/worker')['body']

digest_values.each do |check, values|
  got = {}
  http.get(base(18398) + '/?' + check)['body'].to_s.split("\n").each do |line|
    name, value = line.split(' ', 2)
    got[name] = value
  end
  digest_names.each_with_index do |name, i|
    t.assert('Digest and Digest::HMAC', "#{check} #{name}") do
      expected = values[i]
      expected = 'NotImplementedError' if name == 'RMD160' && got[name] == 'NotImplementedError'
      t.assert_equal expected, got[name]
    end
  end
end

t.assert('Digest and Digest::HMAC', 'the worker is the same after all checks') do
  t.assert_equal worker, http.get(base(18398) + '/worker')['body']
end

t.report
