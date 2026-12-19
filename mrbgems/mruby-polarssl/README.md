# mruby-polarssl (bundled, on OpenSSL)

The `PolarSSL` module that scripts of ngx_mruby 2.x use, carried out with the
OpenSSL that nginx links. The gem is one file, `src/polarssl.c`, written for
this repository under its MIT license.

The table below is the API of the module. It was taken from the README of the
mruby-polarssl gem that ngx_mruby 2.7.22 built, and from calling every class,
constant and method on a build of 2.7.22 (mruby 3.3.0, mruby-polarssl at
8b0865024255bf1cf325db3b8c93b46984a7e4f5). The column "v2.7.22" says where the
result there was different; an empty cell means the same result. Hex text in
the results is uppercase.

| # | Name | Arguments | Result |
|---|---|---|---|
| 1 | `PolarSSL::VERSION` | | `"0.0.1"` |
| 2 | `PolarSSL::MallocFailed`, `NetWantRead`, `NetWantWrite`, `CipherError` | | Classes under `StandardError` |
| 3 | `PolarSSL::SSL::Error` | | A class under `RuntimeError` |
| 4 | `PolarSSL::Base64.encode` | a String | The Base64 text, with padding and no line breaks |
| 5 | `PolarSSL::Base64.decode` | a String | The bytes; CR and LF are skipped |
| 6 | `PolarSSL::Entropy.new` | none | An Entropy |
| 7 | `Entropy#gather` | none | `true` |
| 8 | `PolarSSL::CtrDrbg.new` | an Entropy, and a personalization String | A CtrDrbg; another first argument raises `TypeError` |
| 9 | `CtrDrbg#pers` | none | The personalization String, or `nil` |
| 10 | `PolarSSL::CtrDrbg.self_test` | none | `true` |
| 11 | `PolarSSL::SSL.new` | none | An SSL |
| 12 | `SSL::SSL_IS_CLIENT`, `SSL_VERIFY_NONE`, `SSL_VERIFY_OPTIONAL`, `SSL_VERIFY_REQUIRED` | | `0`, `0`, `1`, `2` |
| 13 | `SSL#set_endpoint` | `SSL_IS_CLIENT` | `true` |
| 14 | `SSL#set_authmode` | `0`, `1` or `2` | `true` |
| 15 | `SSL#set_rng` | a CtrDrbg | `true`; another object raises `TypeError` |
| 16 | `SSL#set_socket` | a TCPSocket | `true`; another object raises `TypeError` |
| 17 | `SSL#set_hostname` | a host name or an IP address | `true` |
| 18 | `SSL#set_ca_file` | the path of a PEM file of CAs | `true` |
| 19 | `SSL#set_ca_path` | directories of CAs, separated by `:` | `true` |
| 20 | `SSL#handshake` | none | `true`, or raises `SSL::Error` with the reason; `NetWantRead` or `NetWantWrite` on a socket that is not ready |
| 21 | `SSL#write` | a String | `true` |
| 22 | `SSL#read` | the most bytes to read | A String of at most that many bytes and at most 16,384, the data of one TLS record; `nil` at the end of the data |
| 23 | `SSL#bytes_available` | none | The bytes that can be read without waiting |
| 24 | `SSL#fileno` | none | The descriptor of the socket |
| 25 | `SSL#close_notify` | none | `true` |
| 26 | `SSL#close` | none | `true` |
| 27 | `PolarSSL::PKey::EC::CURVES` | | `"none"` 0, `"secp192r1"` 1, `"secp224r1"` 2, `"secp256r1"` 3, `"secp384r1"` 4, `"secp521r1"` 5, `"bp256r1"` 6, `"bp384r1"` 7, `"bp512r1"` 8, `"m221"` 8, `"m255"` 9, `"m383"` 10, `"m511"` 11, `"secp192k1"` 12, `"secp224k1"` 13, `"secp256k1"` 14 |
| 28 | `PKey::EC::POLARSSL_ECP_DP_*` | | One constant for each name of `CURVES`, with its id (`POLARSSL_ECP_DP_SECP256K1` is 14) |
| 29 | `PolarSSL::PKey::EC.new` | a name of `CURVES` (default `"secp256k1"`), or a private key in PEM or DER | An EC; a String that is neither raises `RuntimeError` "can't parse pem", another object `TypeError` |
| 30 | `EC#curve` | none | The id of the curve; `nil` for an EC made from a key |
| 31 | `EC#entropy`, `EC#ctr_drbg` | none | The Entropy and the CtrDrbg (personalization `"ecdsa"`) that `new` made |
| 32 | `EC#pem` | none | `nil` |
| 33 | `EC#check_pem` | a curve name or a key | Sets `curve`, or loads the key when the argument is not a name of `CURVES` |
| 34 | `EC#alloc` | none | `self`, without its key |
| 35 | `EC#generate_key` | none | `true` with a new key on the curve, or `false` for `none`, `m255`, `m383`, `m511` and an EC made from a key |
| 36 | `EC#load_pem` | a private EC key in PEM or DER | `true`; another String raises `RuntimeError` "can't parse pem" |
| 37 | `EC#public_key` | none | The hex of the compressed public point, or `"00"` with no key |
| 38 | `EC#private_key` | none | The hex of the private value, as long as the curve, or `""` with no key |
| 39 | `EC#sign` | a hash String | The hex of the DER ECDSA signature, or `-20352` with no key |
| 40 | `PolarSSL::Cipher.ciphers` | none | `["DES-CBC", "DES-ECB", "DES3-CBC", "DES3-ECB"]` |
| 41 | `PolarSSL::Cipher.new` | a name of `ciphers` | A Cipher whose `algorithm`, `name`, `mode` and `cipher` are set (`"DES"`, `"CBC"`, `Cipher::DES` for `"DES-CBC"`); another name raises `CipherError` "Cipher not found" |
| 42 | `Cipher#algorithm=` | `"<cipher>-<mode>"` | Sets `algorithm`, `name`, `mode` and `cipher`; a cipher with no class under `Cipher` raises `NameError` |
| 43 | `Cipher#encrypt`, `#decrypt` | none | `self`, with `type` set to `:encrypt` or `:decrypt` |
| 44 | `Cipher#key=`, `#source=`, `#iv=` | hex text | Sets `key`, `source` or `iv` to the text and `bkey`, `bsource` or `biv` to its bytes (`Array#pack("H*")`) |
| 45 | `Cipher#bkey=`, `#bsource=`, `#biv=`, `#padding=` | an object | Sets it |
| 46 | `Cipher#algorithm`, `name`, `mode`, `cipher`, `type`, `key`, `bkey`, `source`, `bsource`, `iv`, `biv`, `padding`, `length`, `final` | none | What was set; `length` and `final` are `nil` |
| 47 | `Cipher#update` | hex text, which replaces the data, or nothing | The result as hex text: `cipher.encrypt` or `cipher.decrypt` of `mode`, `bkey`, `bsource` and `biv`; with no `encrypt` or `decrypt` before, raises `NoMethodError`; with no key, `TypeError` |
| 48 | `PolarSSL::Cipher::DES.new`, `DES3.new` | a mode, `"CBC"` or `"ECB"` | `Cipher.new("DES-<mode>")` or `Cipher.new("DES3-<mode>")` |
| 49 | `Cipher::DES#name`, `DES3#name` | none | `"DES"`, `"DES3"` |
| 50 | `Cipher::DES.encrypt`, `.decrypt` | mode, key, data, IV (bytes) | The bytes, or `nil` for another mode or a key shorter than 8 bytes. ECB: the first 8 bytes of the data. CBC: the whole data, whose length must be a multiple of 8, else as many NUL bytes as it has; the IV String then holds the last ciphertext block, so the next call continues the chain |
| 51 | `Cipher::DES3.encrypt`, `.decrypt` | the same, with a key of 16 or 24 bytes | As `DES`; another key length gives `nil` |

Where v2.7.22 gave another result:

| # | v2.7.22 | Now |
|---|---|---|
| 5 | A text that is not Base64 gave NUL bytes, and `""` gave `"\0"` | `""` |
| 9 | `CtrDrbg.new(entropy)` with no personalization took the one of an earlier call | `nil` |
| 13 | `set_endpoint(1)` returned `true` | Raises `SSL::Error`; only the client is carried out |
| 14 | Any value; 1 and 2 made the handshake fail, since no trusted CA could be set | Only 0, 1 and 2; 1 and 2 verify and raise on a bad certificate; the default verifies |
| 17, 18, 19 | Not defined | New |
| 20 | No certificate check | Checks the chain and the host name (`docs/class_and_method/README.md`) |
| 23, 24 | Ended the process on an SSL with no socket | `0` and `-1` |
| 35, 37, 38 | `generate_key` made a key of another curve from id 9 on, where the mbed TLS that the gem bundled numbers the curves otherwise (secp224k1 for 14, secp192k1 for 13, no key for 12, a Curve25519 key with no private value for 10) | The curve of the name; `false` for 10 (`m383`) |
| 39 | A signing failure returned the error number of mbed TLS | Raises `RuntimeError` |
| 47, 50 | A key, data or IV shorter than the cipher needs read bytes after its end | `nil` for a short key or short ECB data; a short IV is filled up with zero bytes |
| 47 | With no `encrypt` or `decrypt`, raised `NoMethodError` "undefined method ''" | The same class, with a message that says what to call |
