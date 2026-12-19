# The PolarSSL module (Cipher, PKey::EC, Entropy, CtrDrbg), carried out with
# OpenSSL, returns the values the original module did. The handlers run in the
# test nginx (test/conf/conf.d/polarssl_crypto.conf, port 18248);
# test/t/cases/_polarssl_crypto.rb drives them and prints a "key=value" line for
# each result. DES and DES3 are checked against a published known answer and by
# round-trip; the EC key is generated and loaded from a PEM at run time, its
# public point is compared with openssl's and its signature is verified with
# openssl.
t = SimpleTest.new "ngx_mruby test: the PolarSSL module on OpenSSL"

out = {}
`ruby test/t/cases/_polarssl_crypto.rb`.split("\n").each do |line|
  key, value = line.split('=', 2)
  out[key] = value
end
puts out.inspect if out['error']

# The DES test vector of FIPS 81: DES(key=0123456789ABCDEF) of the plaintext
# 4E6F772069732074 is 3FA40E8A984D4815.
DES_KAT = '3FA40E8A984D4815'
# The two-block plaintext the round-trips encrypt and decrypt.
PLAIN = '4E6F7720697320740001020304050607'

t.assert('polarssl_crypto', 'DES-ECB matches the published known answer') do
  t.assert_equal DES_KAT, out['des_ecb']
end

t.assert('polarssl_crypto', 'DES3-ECB with a tripled key equals single DES') do
  t.assert_equal DES_KAT, out['des3_tripled_ecb']
end

t.assert('polarssl_crypto', 'DES-CBC decrypt recovers the plaintext') do
  t.assert_equal PLAIN, out['des_cbc_recovered']
end

t.assert('polarssl_crypto', 'DES3-CBC with a three-key key round-trips') do
  t.assert_equal PLAIN, out['des3_cbc_recovered']
end

t.assert('polarssl_crypto', 'DES3-CBC with a two-key key round-trips') do
  t.assert_equal PLAIN, out['des3_2key_recovered']
end

t.assert('polarssl_crypto', 'the DES-ECB example of the README gives its answer') do
  t.assert_equal '17668DFC7292532D', out['readme_des_ecb']
end

t.assert('polarssl_crypto', 'DES-CBC carries the IV from one update to the next') do
  t.assert_equal 'E5C7CDDE872BF27CBC3E81B5AAA5190C|bc3e81b5aaa5190c', out['cbc_chain']
end

t.assert('polarssl_crypto', 'DES-CBC with no IV uses eight zero bytes, and data not of whole blocks gives NUL bytes') do
  t.assert_equal '3FA40E8A984D4815', out['cbc_no_iv']
  t.assert_equal '00000000000000', out['cbc_7_bytes']
end

t.assert('polarssl_crypto', 'Base64 encodes and decodes') do
  t.assert_equal 'YWJj|eHh4eA==', out['b64_encode']
  t.assert_equal 'true', out['b64_roundtrip']
  t.assert_equal 'abc|ab|""', out['b64_decode']
end

t.assert('polarssl_crypto', 'Entropy#gather succeeds') do
  t.assert_equal 'true', out['entropy']
end

t.assert('polarssl_crypto', 'CtrDrbg keeps the personalization string') do
  t.assert_equal 'ecdsa', out['ctrdrbg_pers']
end

t.assert('polarssl_crypto', 'CtrDrbg.self_test succeeds') do
  t.assert_equal 'true', out['ctrdrbg_selftest']
end

t.assert('polarssl_crypto', 'a generated EC key has a compressed public point') do
  pub = out['ec_gen_pub'].to_s
  t.assert_true(pub.length == 66 && (pub.start_with?('02') || pub.start_with?('03')))
end

t.assert('polarssl_crypto', 'a generated EC key has a private scalar') do
  priv = out['ec_gen_priv'].to_s
  t.assert_true(priv.length.even? && priv.length >= 2 && priv.length <= 64)
end

t.assert('polarssl_crypto', 'a generated EC key signs') do
  sig = out['ec_gen_sig'].to_s
  t.assert_true(sig.length.even? && sig.length >= 2)
end

t.assert('polarssl_crypto', 'a PEM key loads with the same public point as openssl') do
  pub = out['ec_pem_pub'].to_s
  t.assert_true(pub.length == 66 && pub == out['ec_pem_pub_expected'])
end

t.assert('polarssl_crypto', 'a PEM key exposes its private scalar') do
  len = out['ec_pem_priv_len'].to_i
  t.assert_true(len >= 2 && len <= 64)
end

t.assert('polarssl_crypto', 'openssl verifies a signature made with a PEM key') do
  t.assert_equal 'true', out['ec_sign_verify']
end

t.assert('polarssl_crypto', 'an empty host name is rejected') do
  t.assert_true out['host_empty'].to_s.start_with?('raise=') && out['host_empty'].to_s.include?('empty')
end

t.assert('polarssl_crypto', 'a host name with a NUL byte is rejected') do
  t.assert_true out['host_nul'].to_s.start_with?('raise=') && out['host_nul'].to_s.include?('NUL')
end

t.assert('polarssl_crypto', 'a host name that starts with a dot is rejected') do
  t.assert_true out['host_dot'].to_s.start_with?('raise=') && out['host_dot'].to_s.include?('dot')
end

t.assert('polarssl_crypto', 'a trailing dot in the host name is accepted (stripped)') do
  t.assert_equal 'ok', out['host_trailing']
end

t.assert('polarssl_crypto', 'authmode 3 is rejected') do
  t.assert_true out['authmode_3'].to_s.start_with?('raise=')
end

t.assert('polarssl_crypto', 'authmode 4294967296 is rejected (not truncated to 0)') do
  t.assert_true out['authmode_big'].to_s.start_with?('raise=')
end

t.assert('polarssl_crypto', 'authmode SSL_VERIFY_NONE is accepted') do
  t.assert_equal 'ok', out['authmode_none']
end

t.assert('polarssl_crypto', 'an uppercase HTTPS scheme is treated as https (port 443)') do
  t.assert_equal '443', out['scheme_upper_port']
end

t.assert('polarssl_crypto', 'an unsupported scheme is rejected') do
  t.assert_true out['scheme_bad'].to_s.start_with?('raise=') && out['scheme_bad'].to_s.include?('unsupported')
end

t.assert('polarssl_crypto', 'an EC with no key returns the old public_key value') do
  t.assert_equal '00', out['keyless_pub']
end

t.assert('polarssl_crypto', 'an EC with no key returns the old private_key value') do
  t.assert_equal '', out['keyless_priv'].to_s
end

t.assert('polarssl_crypto', 'an EC with no key returns the old sign value') do
  t.assert_equal '-20352', out['keyless_sign']
end

t.assert('polarssl_crypto', 'an https body shorter than Content-Length is rejected') do
  t.assert_true out['trunc_short'].to_s.start_with?('raise=') && out['trunc_short'].to_s.include?('shorter than')
end

t.assert('polarssl_crypto', 'an https body that matches Content-Length is accepted') do
  t.assert_equal 'ok', out['trunc_ok']
end

t.assert('polarssl_crypto', 'a HEAD response is not checked for a body length') do
  t.assert_equal 'ok', out['trunc_head']
end

t.assert('polarssl_crypto', 'a 204 response is not checked for a body length') do
  t.assert_equal 'ok', out['trunc_204']
end

t.assert('polarssl_crypto', 'an empty https response is rejected') do
  t.assert_true out['trunc_empty'].to_s.start_with?('raise=') && out['trunc_empty'].to_s.include?('empty')
end

t.assert('polarssl_crypto', 'an https response cut inside its header is rejected') do
  t.assert_true out['trunc_header'].to_s.start_with?('raise=') && out['trunc_header'].to_s.include?('inside its header')
end

t.assert('polarssl_crypto', 'two Content-Length headers that disagree are rejected') do
  t.assert_true out['cl_two'].to_s.start_with?('raise=') && out['cl_two'].to_s.include?('not one number')
end

t.assert('polarssl_crypto', 'a Content-Length list that disagrees is rejected') do
  t.assert_true out['cl_list'].to_s.start_with?('raise=') && out['cl_list'].to_s.include?('not one number')
end

t.assert('polarssl_crypto', 'two Content-Length headers with the same value are accepted') do
  t.assert_equal 'ok', out['cl_same']
end

t.assert('polarssl_crypto', 'Transfer-Encoding with a Content-Length is not checked against it') do
  t.assert_equal 'ok', out['cl_chunked']
end

t.assert('polarssl_crypto', 'EC#curve of the default curve is the id 14 of POLARSSL_ECP_DP_SECP256K1') do
  t.assert_equal '14', out['ec_curve_default']
  t.assert_equal '14', out['ec_const_k1']
end

t.assert('polarssl_crypto', 'EC::CURVES maps the curve names to their ids') do
  t.assert_equal '3', out['ec_curve_p256']
  t.assert_equal '16', out['ec_curves_size']
end

t.assert('polarssl_crypto', 'an EC key is generated on a curve named by EC::CURVES') do
  t.assert_equal 'true', out['ec_p256_gen']
  t.assert_equal '66', out['ec_p256_pub_len']
end

t.report
