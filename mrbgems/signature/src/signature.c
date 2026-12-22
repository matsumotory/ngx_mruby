/*
// signature.c - Nginx::Signature of ngx_mruby: public keys and signatures
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// The keys and the verification use the EVP API of OpenSSL 3. No function
// that OpenSSL 3 deprecates is used: OPENSSL_API_COMPAT below hides their
// declarations, so a call to one of them does not compile.
//
// mruby leaves a function with longjmp when it raises, so no function here
// calls mruby while it holds an object of OpenSSL that nothing else refers
// to: the functions that make such objects (sig_pkey_*, sig_check) take plain
// C values and call only OpenSSL.
//
// The rules for a token and for the members of a JWK are in
// mrblib/signature.rb, the readers of untrusted text in text.c.
*/

#define OPENSSL_API_COMPAT 30000

#include <openssl/bn.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#if OPENSSL_VERSION_MAJOR < 3
#error "the signature gem of ngx_mruby needs OpenSSL 3.0 or later (EVP_PKEY_fromdata)"
#endif

#include <string.h>

#include <mruby.h>
#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/data.h>
#include <mruby/string.h>

#include "text.h"

/* The keys of one Nginx::Signature::Keys; mrblib/signature.rb has the same
 * number. */
#define SIG_MAX_KEYS 64
#define SIG_RSA_MIN_BITS 2048
#define SIG_RSA_MAX_BITS 8192
/* The exponent of an RSA key: a longer one makes every verification slower,
 * and OpenSSL refuses it for a modulus above 3072 bits. */
#define SIG_RSA_MAX_E_BITS 64
#define SIG_EC_MAX_FIELD 66
#define SIG_ED25519_KEY 32
/* The DER form of an ECDSA signature on P-521: two INTEGERs of at most 67
 * bytes in a SEQUENCE. */
#define SIG_EC_MAX_DER 144

enum { SIG_KEY_RSA, SIG_KEY_P256, SIG_KEY_P384, SIG_KEY_P521, SIG_KEY_ED25519, SIG_KEY_TYPES };

/* The types of keys: the name that mrblib/signature.rb gives (the curve of
 * the JWK, RSA for an RSA key), the name of the curve in OpenSSL, and the
 * bytes of a coordinate. */
static const struct {
  const char *name;
  const char *group;
  size_t field;
} sig_key_types[SIG_KEY_TYPES] = {
    {"RSA", NULL, 0},      {"P-256", SN_X9_62_prime256v1, 32}, {"P-384", SN_secp384r1, 48}, {"P-521", SN_secp521r1, 66},
    {"Ed25519", NULL, SIG_ED25519_KEY},
};

/* The hashes of the algorithms, and their names in OpenSSL. */
enum { SIG_SHA256, SIG_SHA384, SIG_SHA512, SIG_MDS };

static const char *const sig_mds[SIG_MDS] = {SN_sha256, SN_sha384, SN_sha512};

typedef struct {
  const char *name;
  int type;
  /* The hash, SIG_MDS for Ed25519, which has its own. */
  int md;
  int pss;
  /* The signature algorithm of OpenSSL, to see whether the process has it. */
  const char *signature;
} sig_alg;

/* The names of RFC 7518 and RFC 9864. EdDSA is Ed25519 here: the gem has no
 * other key of that algorithm. There is no HMAC and no "none". */
static const sig_alg sig_algs[] = {
    {"RS256", SIG_KEY_RSA, SIG_SHA256, 0, "RSA"},      {"RS384", SIG_KEY_RSA, SIG_SHA384, 0, "RSA"},
    {"RS512", SIG_KEY_RSA, SIG_SHA512, 0, "RSA"},      {"PS256", SIG_KEY_RSA, SIG_SHA256, 1, "RSA"},
    {"PS384", SIG_KEY_RSA, SIG_SHA384, 1, "RSA"},      {"PS512", SIG_KEY_RSA, SIG_SHA512, 1, "RSA"},
    {"ES256", SIG_KEY_P256, SIG_SHA256, 0, "ECDSA"},   {"ES384", SIG_KEY_P384, SIG_SHA384, 0, "ECDSA"},
    {"ES512", SIG_KEY_P521, SIG_SHA512, 0, "ECDSA"},   {"Ed25519", SIG_KEY_ED25519, SIG_MDS, 0, "ED25519"},
    {"EdDSA", SIG_KEY_ED25519, SIG_MDS, 0, "ED25519"},
};

typedef struct {
  EVP_PKEY *pkey;
  int type;
  /* The bytes of a signature in the JWS form. */
  size_t sig_len;
  /* The algorithm that the JWK names, or NULL for every one of its type. */
  const sig_alg *alg;
  /* NULL for a key without an id. */
  char *kid;
  size_t kid_len;
} sig_key;

typedef struct {
  /* Kept for the next verification, and reset after each. */
  EVP_MD_CTX *ctx;
  /* Fetched once for all verifications. NULL for one that the OpenSSL of the
   * process does not provide. */
  EVP_MD *md[SIG_MDS];
  size_t len;
  sig_key keys[SIG_MAX_KEYS];
} sig_keys;

static void sig_keys_free(mrb_state *mrb, void *p)
{
  sig_keys *k = p;
  size_t i;

  if (k == NULL) {
    return;
  }
  for (i = 0; i < k->len; i++) {
    EVP_PKEY_free(k->keys[i].pkey);
    mrb_free(mrb, k->keys[i].kid);
  }
  for (i = 0; i < SIG_MDS; i++) {
    EVP_MD_free(k->md[i]);
  }
  EVP_MD_CTX_free(k->ctx);
  mrb_free(mrb, k);
}

static const struct mrb_data_type sig_keys_type = {"Nginx::Signature::Keys", sig_keys_free};

static sig_keys *sig_keys_get(mrb_state *mrb, mrb_value self)
{
  sig_keys *k = mrb_data_check_get_ptr(mrb, self, &sig_keys_type);

  if (k == NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "uninitialized Nginx::Signature::Keys");
  }
  return k;
}

static const sig_alg *sig_alg_find(const char *name, size_t len)
{
  size_t i;

  for (i = 0; i < sizeof(sig_algs) / sizeof(sig_algs[0]); i++) {
    if (strlen(sig_algs[i].name) == len && memcmp(sig_algs[i].name, name, len) == 0) {
      return &sig_algs[i];
    }
  }
  return NULL;
}

/* Keys: OpenSSL only, without a call of mruby */

static EVP_PKEY *sig_pkey_fromdata(const char *type, OSSL_PARAM *params)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
  EVP_PKEY *pkey = NULL;

  if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
      EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static EVP_PKEY *sig_pkey_rsa(const unsigned char *n, size_t n_len, const unsigned char *e, size_t e_len)
{
  BIGNUM *bn_n, *bn_e;
  OSSL_PARAM_BLD *bld;
  OSSL_PARAM *params = NULL;
  EVP_PKEY *pkey = NULL;

  /* One byte more than the largest value: some libraries write a zero before
   * the modulus. sig_key_type checks the size in bits. */
  if (n_len > SIG_RSA_MAX_BITS / 8 + 1 || e_len > SIG_RSA_MAX_E_BITS / 8 + 1) {
    return NULL;
  }
  bn_n = BN_bin2bn(n, (int)n_len, NULL);
  bn_e = BN_bin2bn(e, (int)e_len, NULL);
  bld = OSSL_PARAM_BLD_new();
  if (bn_n != NULL && bn_e != NULL && bld != NULL && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n) &&
      OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e)) {
    params = OSSL_PARAM_BLD_to_param(bld);
  }
  if (params != NULL) {
    pkey = sig_pkey_fromdata("RSA", params);
  }
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(bn_n);
  BN_free(bn_e);
  return pkey;
}

/* A coordinate has the full length of the field (RFC 7518, section 6.2.1.2),
 * and EVP_PKEY_fromdata refuses a point that is not on the curve. */
static EVP_PKEY *sig_pkey_ec(int type, const unsigned char *x, size_t x_len, const unsigned char *y, size_t y_len)
{
  unsigned char point[1 + 2 * SIG_EC_MAX_FIELD];
  size_t field = sig_key_types[type].field;
  OSSL_PARAM params[3];

  if (x_len != field || y_len != field) {
    return NULL;
  }
  point[0] = 0x04; /* uncompressed */
  memcpy(point + 1, x, field);
  memcpy(point + 1 + field, y, field);
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)sig_key_types[type].group, 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 1 + 2 * field);
  params[2] = OSSL_PARAM_construct_end();
  return sig_pkey_fromdata("EC", params);
}

static EVP_PKEY *sig_pkey_ed25519(const unsigned char *x, size_t x_len)
{
  OSSL_PARAM params[2];

  if (x_len != sig_key_types[SIG_KEY_ED25519].field) {
    return NULL;
  }
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)x, x_len);
  params[1] = OSSL_PARAM_construct_end();
  return sig_pkey_fromdata("ED25519", params);
}

/* PEM_read_bio_PUBKEY asks for the password of an encrypted block on the
 * terminal without a callback. No public key is encrypted. */
static int sig_no_password(char *buf, int size, int rwflag, void *u)
{
  return -1;
}

static EVP_PKEY *sig_pkey_pem(const char *text, size_t len)
{
  BIO *bio = BIO_new_mem_buf(text, (int)len);
  EVP_PKEY *pkey = NULL;

  if (bio != NULL) {
    pkey = PEM_read_bio_PUBKEY(bio, NULL, sig_no_password, NULL);
  }
  BIO_free(bio);
  return pkey;
}

/* Whether bytes, little endian and without the sign of x, are the y of a point
 * of Ed25519 and below p = 2^255 - 19. The curve (RFC 8032, section 5.1) is
 * -x^2 + y^2 = 1 + d * x^2 * y^2 with d = -121665 / 121666, so
 * x^2 = 121666 * (y^2 - 1) / (121666 - 121665 * y^2). The quotient of two
 * numbers modulo p is a square when their product is one. */
static int sig_ed25519_on_curve(const unsigned char *bytes)
{
  BN_CTX *ctx = BN_CTX_new();
  BIGNUM *p, *y, *t, *n;
  int ok;

  if (ctx == NULL) {
    return 0;
  }
  BN_CTX_start(ctx);
  p = BN_CTX_get(ctx);
  y = BN_CTX_get(ctx);
  t = BN_CTX_get(ctx);
  n = BN_CTX_get(ctx);
  ok = n != NULL && BN_set_bit(p, 255) && BN_sub_word(p, 19) && BN_lebin2bn(bytes, SIG_ED25519_KEY, y) != NULL &&
       BN_cmp(y, p) < 0 &&
       /* y = y^2, t = 121666 * (121666 - 121665 * y^2) */
       BN_mod_sqr(y, y, p, ctx) && BN_copy(t, y) != NULL && BN_mul_word(t, 121665) && BN_set_word(n, 121666) &&
       BN_sub(t, n, t) && BN_mul_word(t, 121666) &&
       /* t = t * (y^2 - 1), which is 0 for the two points with x = 0 */
       BN_sub_word(y, 1) && BN_mod_mul(t, t, y, p, ctx) && BN_kronecker(t, p, ctx) == 1;
  BN_CTX_end(ctx);
  BN_CTX_free(ctx);
  return ok;
}

/* Whether the 32 bytes are the key of a signer: the one encoding of a point of
 * Ed25519 whose order does not divide 8. EVP_PKEY_public_check looks only at
 * their number. The verification of OpenSSL refuses bytes that are no point,
 * and takes a y of p or more and a point of small order. */
static int sig_ed25519_key_ok(EVP_PKEY *pkey)
{
  /* The y of the eight points A with 8 * A = 0. A verification compares
   * s * B with R + h * A, so with such a key, a signature of any text is found
   * without a private key, and that of the identity (y = 1) with R = A and
   * s = 0 is good for every text. ge25519_has_small_order of libsodium has the
   * same values; test/t/cases/signature.rb computes them. */
  static const unsigned char small_order[][SIG_ED25519_KEY] = {
      /* 0 */
      {0},
      /* 1 */
      {1},
      /* the points of order 8 */
      {0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
       0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
      {0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
       0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
      /* p - 1 */
      {0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
  };
  unsigned char y[SIG_ED25519_KEY];
  size_t len = sizeof(y), i;

  if (EVP_PKEY_get_raw_public_key(pkey, y, &len) != 1 || len != sizeof(y)) {
    return 0;
  }
  /* The highest bit is the sign of x. */
  y[len - 1] &= 0x7f;
  for (i = 0; i < sizeof(small_order) / sizeof(small_order[0]); i++) {
    if (memcmp(y, small_order[i], len) == 0) {
      return 0;
    }
  }
  return sig_ed25519_on_curve(y);
}

/* The type of a key that verifies a signature here, or -1: RSA of 2048 to
 * 8192 bits, a point of one of the three curves, or one of Ed25519. The size of
 * an RSA key is checked before EVP_PKEY_public_check, which takes long for a
 * large one. */
static int sig_key_type(EVP_PKEY *pkey)
{
  EVP_PKEY_CTX *ctx;
  BIGNUM *e = NULL;
  char group[64];
  size_t group_len;
  int bits, e_bits, i, type = -1, ok;

  if (EVP_PKEY_is_a(pkey, "RSA")) {
    bits = EVP_PKEY_get_bits(pkey);
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e)) {
      return -1;
    }
    e_bits = BN_num_bits(e);
    BN_free(e);
    if (bits >= SIG_RSA_MIN_BITS && bits <= SIG_RSA_MAX_BITS && e_bits <= SIG_RSA_MAX_E_BITS) {
      type = SIG_KEY_RSA;
    }
  } else if (EVP_PKEY_is_a(pkey, "EC")) {
    if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &group_len) == 1) {
      for (i = SIG_KEY_P256; i <= SIG_KEY_P521; i++) {
        if (strcmp(group, sig_key_types[i].group) == 0) {
          type = i;
        }
      }
    }
  } else if (EVP_PKEY_is_a(pkey, "ED25519") && sig_ed25519_key_ok(pkey)) {
    type = SIG_KEY_ED25519;
  }
  if (type < 0) {
    return -1;
  }
  ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  ok = ctx != NULL && EVP_PKEY_public_check(ctx) == 1;
  EVP_PKEY_CTX_free(ctx);
  return ok ? type : -1;
}

/* The DER form of the ECDSA signature sig, r and s of field bytes each.
 * Returns its length, or 0. */
static size_t sig_ecdsa_der(const unsigned char *sig, size_t field, unsigned char *der)
{
  ECDSA_SIG *s = ECDSA_SIG_new();
  BIGNUM *bn_r = BN_bin2bn(sig, (int)field, NULL), *bn_s = BN_bin2bn(sig + field, (int)field, NULL);
  int len = 0;

  if (s == NULL || bn_r == NULL || bn_s == NULL || !ECDSA_SIG_set0(s, bn_r, bn_s)) {
    BN_free(bn_r);
    BN_free(bn_s);
  } else {
    len = i2d_ECDSA_SIG(s, NULL);
    len = len > 0 && len <= SIG_EC_MAX_DER ? i2d_ECDSA_SIG(s, &der) : 0;
  }
  ECDSA_SIG_free(s);
  return len > 0 ? (size_t)len : 0;
}

/* Whether sig is a signature of data by the key: 1, 0, or -1 when OpenSSL
 * could not start the verification. */
static int sig_check(const sig_keys *k, const sig_key *key, const sig_alg *alg, const unsigned char *sig,
                     size_t sig_len, const unsigned char *data, size_t data_len)
{
  const EVP_MD *md = NULL;
  unsigned char der[SIG_EC_MAX_DER];
  EVP_PKEY_CTX *pctx = NULL; /* owned by ctx */
  int ret;

  /* RFC 7518 fixes the length for every algorithm. OpenSSL would also take an
   * RSA-PSS signature without its leading zeros. */
  if (sig_len != key->sig_len) {
    return 0;
  }
  if (alg->md != SIG_MDS) {
    md = k->md[alg->md];
    if (md == NULL) {
      /* OpenSSL would take its default hash. */
      return -1;
    }
  }
  if (key->type != SIG_KEY_RSA && key->type != SIG_KEY_ED25519) {
    sig_len = sig_ecdsa_der(sig, sig_key_types[key->type].field, der);
    if (sig_len == 0) {
      return -1;
    }
    sig = der;
  }
  if (EVP_DigestVerifyInit(k->ctx, &pctx, md, NULL, key->pkey) != 1) {
    return -1;
  }
  if (key->type == SIG_KEY_RSA &&
      EVP_PKEY_CTX_set_rsa_padding(pctx, alg->pss ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING) <= 0) {
    return -1;
  }
  /* RFC 7518, section 3.5: the hash of the algorithm for MGF1 too, and a salt
   * of its length, no other. */
  if (alg->pss && (EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0 ||
                   EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0)) {
    return -1;
  }
  ret = EVP_DigestVerify(k->ctx, sig, sig_len, data, data_len);
  return ret == 1;
}

/* Nginx::Signature::Keys */

/* Makes the object an empty set. */
static mrb_value sig_keys_open(mrb_state *mrb, mrb_value self)
{
  sig_keys *k = mrb_data_check_get_ptr(mrb, self, &sig_keys_type);
  int i;

  mrb_data_init(self, NULL, &sig_keys_type);
  sig_keys_free(mrb, k);
  k = mrb_malloc(mrb, sizeof(*k));
  memset(k, 0, sizeof(*k));
  mrb_data_init(self, k, &sig_keys_type);
  k->ctx = EVP_MD_CTX_new();
  if (k->ctx == NULL) {
    ERR_clear_error();
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Signature: out of memory");
  }
  for (i = 0; i < SIG_MDS; i++) {
    k->md[i] = EVP_MD_fetch(NULL, sig_mds[i], NULL);
  }
  ERR_clear_error();
  return self;
}

/* The next free key, with a copy of the id. It counts only when
 * sig_keys_commit has given it its key. */
static sig_key *sig_keys_next(mrb_state *mrb, sig_keys *k, mrb_value kid)
{
  sig_key *key;

  if (k->len == SIG_MAX_KEYS) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "too many keys");
  }
  key = &k->keys[k->len];
  if (!mrb_nil_p(kid)) {
    /* One byte more, so that an empty id is not a NULL. */
    key->kid = mrb_malloc(mrb, (size_t)RSTRING_LEN(kid) + 1);
    key->kid_len = (size_t)RSTRING_LEN(kid);
    memcpy(key->kid, RSTRING_PTR(kid), key->kid_len);
  }
  return key;
}

/* Adds pkey to the set when it is a key of one of the types (type is one of
 * them, or -1 for any) and fits alg. Otherwise it frees the key and returns
 * 0. */
static int sig_keys_commit(mrb_state *mrb, sig_keys *k, sig_key *key, EVP_PKEY *pkey, int type, const sig_alg *alg)
{
  int found = pkey != NULL ? sig_key_type(pkey) : -1;

  ERR_clear_error();
  if (found < 0 || (type >= 0 && found != type) || (alg != NULL && alg->type != found)) {
    EVP_PKEY_free(pkey);
    mrb_free(mrb, key->kid);
    key->kid = NULL;
    return 0;
  }
  key->pkey = pkey;
  key->type = found;
  /* Ed25519 and EdDSA are two names of one algorithm. */
  key->alg = found == SIG_KEY_ED25519 ? NULL : alg;
  if (found == SIG_KEY_RSA) {
    key->sig_len = (size_t)EVP_PKEY_get_size(pkey);
  } else {
    key->sig_len = 2 * sig_key_types[found].field;
  }
  k->len++;
  return 1;
}

/* __add(type, a, b, alg, kid): a key of a JWK. a and b are the bytes of n and
 * e, of x and y, or of x and nil. Returns false for a key that is left out. */
static mrb_value sig_keys_add(mrb_state *mrb, mrb_value self)
{
  sig_keys *k;
  sig_key *key;
  const sig_alg *alg = NULL;
  mrb_value type, a, b, alg_name, kid;
  EVP_PKEY *pkey;
  const unsigned char *pa, *pb;
  size_t la, lb;
  int t;

  mrb_get_args(mrb, "SSS!S!S!", &type, &a, &b, &alg_name, &kid);
  k = sig_keys_get(mrb, self);
  for (t = 0; t < SIG_KEY_TYPES; t++) {
    if (strlen(sig_key_types[t].name) == (size_t)RSTRING_LEN(type) &&
        memcmp(sig_key_types[t].name, RSTRING_PTR(type), RSTRING_LEN(type)) == 0) {
      break;
    }
  }
  if (t == SIG_KEY_TYPES) {
    return mrb_false_value();
  }
  if (!mrb_nil_p(alg_name)) {
    alg = sig_alg_find(RSTRING_PTR(alg_name), (size_t)RSTRING_LEN(alg_name));
    if (alg == NULL) {
      return mrb_false_value();
    }
  }
  key = sig_keys_next(mrb, k, kid);

  /* No call of mruby until the key is in the set. */
  pa = (const unsigned char *)RSTRING_PTR(a);
  la = (size_t)RSTRING_LEN(a);
  pb = mrb_nil_p(b) ? (const unsigned char *)"" : (const unsigned char *)RSTRING_PTR(b);
  lb = mrb_nil_p(b) ? 0 : (size_t)RSTRING_LEN(b);
  if (t == SIG_KEY_RSA) {
    pkey = sig_pkey_rsa(pa, la, pb, lb);
  } else if (t == SIG_KEY_ED25519) {
    pkey = sig_pkey_ed25519(pa, la);
  } else {
    pkey = sig_pkey_ec(t, pa, la, pb, lb);
  }
  return mrb_bool_value(sig_keys_commit(mrb, k, key, pkey, t, alg));
}

/* __add_pem(text, kid): the public key of a PEM block. Returns false when it
 * cannot be read or is not of one of the types. */
static mrb_value sig_keys_add_pem(mrb_state *mrb, mrb_value self)
{
  sig_keys *k;
  sig_key *key;
  mrb_value text, kid;

  mrb_get_args(mrb, "SS!", &text, &kid);
  k = sig_keys_get(mrb, self);
  if (RSTRING_LEN(text) > INT32_MAX) {
    return mrb_false_value();
  }
  key = sig_keys_next(mrb, k, kid);
  return mrb_bool_value(
      sig_keys_commit(mrb, k, key, sig_pkey_pem(RSTRING_PTR(text), (size_t)RSTRING_LEN(text)), -1, NULL));
}

static mrb_value sig_keys_size(mrb_state *mrb, mrb_value self)
{
  return mrb_int_value(mrb, (mrb_int)sig_keys_get(mrb, self)->len);
}

static mrb_value sig_keys_kids(mrb_state *mrb, mrb_value self)
{
  sig_keys *k = sig_keys_get(mrb, self);
  mrb_value ary = mrb_ary_new(mrb);
  size_t i;
  int ai = mrb_gc_arena_save(mrb);

  for (i = 0; i < k->len; i++) {
    if (k->keys[i].kid != NULL) {
      mrb_ary_push(mrb, ary, mrb_str_new(mrb, k->keys[i].kid, (mrb_int)k->keys[i].kid_len));
      mrb_gc_arena_restore(mrb, ai);
    }
  }
  return ary;
}

/* __verify(algorithm, signature, data, kid): true, or the reason as a Symbol.
 * Exactly one key may fit: several keys are never tried in turn. */
static mrb_value sig_keys_verify(mrb_state *mrb, mrb_value self)
{
  sig_keys *k;
  const sig_key *key, *match = NULL;
  const sig_alg *alg;
  mrb_value name, sig, data, kid;
  size_t i;
  int known = 0, ret;

  mrb_get_args(mrb, "SSSS!", &name, &sig, &data, &kid);
  k = sig_keys_get(mrb, self);
  alg = sig_alg_find(RSTRING_PTR(name), (size_t)RSTRING_LEN(name));
  if (alg == NULL) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "unknown signature algorithm");
  }
  for (i = 0; i < k->len; i++) {
    key = &k->keys[i];
    if (!mrb_nil_p(kid) && (key->kid == NULL || key->kid_len != (size_t)RSTRING_LEN(kid) ||
                            memcmp(key->kid, RSTRING_PTR(kid), key->kid_len) != 0)) {
      continue;
    }
    known = 1;
    if (key->type != alg->type || (key->alg != NULL && key->alg != alg)) {
      continue;
    }
    if (match != NULL) {
      return mrb_symbol_value(mrb_intern_lit(mrb, "key"));
    }
    match = key;
  }
  if (!known) {
    return mrb_symbol_value(mrb_intern_lit(mrb, "unknown_key"));
  }
  if (match == NULL) {
    return mrb_symbol_value(mrb_intern_lit(mrb, "key"));
  }

  ret = sig_check(k, match, alg, (const unsigned char *)RSTRING_PTR(sig), (size_t)RSTRING_LEN(sig),
                  (const unsigned char *)RSTRING_PTR(data), (size_t)RSTRING_LEN(data));
  /* The next verification starts from an empty context, and nginx must not
   * find the error of this one when it looks at a TLS connection. */
  EVP_MD_CTX_reset(k->ctx);
  ERR_clear_error();
  if (ret < 0) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Signature: OpenSSL could not start the verification");
  }
  return ret ? mrb_true_value() : mrb_symbol_value(mrb_intern_lit(mrb, "signature"));
}

static mrb_value sig_keys_initialize_copy(mrb_state *mrb, mrb_value self)
{
  mrb_raise(mrb, E_TYPE_ERROR, "cannot copy Nginx::Signature::Keys");
  return self;
}

/* The text of a key set and of a token */

/* __base64url(text): the bytes, or nil. */
static mrb_value sig_base64url(mrb_state *mrb, mrb_value self)
{
  mrb_value text, out;
  size_t len;

  mrb_get_args(mrb, "S", &text);
  out = mrb_str_new(mrb, NULL, (mrb_int)sig_base64url_size((size_t)RSTRING_LEN(text)));
  if (!sig_base64url_decode((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text),
                            (unsigned char *)RSTRING_PTR(out), &len)) {
    return mrb_nil_value();
  }
  return mrb_str_resize(mrb, out, (mrb_int)len);
}

static int sig_json(mrb_state *mrb, mrb_value text, sig_json_member *members, size_t nmembers)
{
  void *scratch = mrb_malloc(mrb, sig_json_scratch_size((size_t)RSTRING_LEN(text)));
  int ok =
      sig_json_check((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text), scratch, members, nmembers);

  mrb_free(mrb, scratch);
  return ok;
}

/* __json_object?(text): whether the text is one JSON object that has a single
 * meaning (sig_json_check in text.h), so that JSON.parse may read it. */
static mrb_value sig_json_object_p(mrb_state *mrb, mrb_value self)
{
  mrb_value text;

  mrb_get_args(mrb, "S", &text);
  return mrb_bool_value(sig_json(mrb, text, NULL, 0));
}

/*
 * __header(text): [alg, kid, typ, crit] of the JOSE header, or nil when the
 * text is not a JSON object as above. The first three are a String, nil when
 * the header does not have the member, or false when it is not a String; the
 * last one is whether the header has "crit".
 *
 * Whoever sends a request writes the header, and it is read before the
 * signature is verified. So no Hash is made of it: JSON.parse of
 * mattn/mruby-json compares each name with all those before it, which takes
 * milliseconds for a header of a few kilobytes with a thousand names.
 */
static mrb_value sig_jwt_header(mrb_state *mrb, mrb_value self)
{
  sig_json_member members[] = {{"alg"}, {"kid"}, {"typ"}, {"crit"}};
  mrb_value text, result, s;
  size_t i;

  mrb_get_args(mrb, "S", &text);
  if (!sig_json(mrb, text, members, sizeof(members) / sizeof(members[0]))) {
    return mrb_nil_value();
  }
  result = mrb_ary_new_capa(mrb, 4);
  for (i = 0; i < 3; i++) {
    if (members[i].string) {
      s = mrb_str_new(mrb, NULL, (mrb_int)members[i].raw_len);
      mrb_str_resize(mrb, s,
                     (mrb_int)sig_json_unescape(members[i].raw, members[i].raw_len, (unsigned char *)RSTRING_PTR(s)));
    } else {
      s = members[i].present ? mrb_false_value() : mrb_nil_value();
    }
    mrb_ary_push(mrb, result, s);
  }
  mrb_ary_push(mrb, result, mrb_bool_value(members[3].present));
  return result;
}

/* __algorithm(name): whether the OpenSSL of the process provides the
 * algorithm, or nil when the gem does not know the name. */
static mrb_value sig_jwt_algorithm(mrb_state *mrb, mrb_value self)
{
  mrb_value name;
  const sig_alg *alg;
  EVP_SIGNATURE *signature;
  EVP_MD *md = NULL;
  int ok;

  mrb_get_args(mrb, "S", &name);
  alg = sig_alg_find(RSTRING_PTR(name), (size_t)RSTRING_LEN(name));
  if (alg == NULL) {
    return mrb_nil_value();
  }
  signature = EVP_SIGNATURE_fetch(NULL, alg->signature, NULL);
  if (alg->md != SIG_MDS) {
    md = EVP_MD_fetch(NULL, sig_mds[alg->md], NULL);
  }
  ok = signature != NULL && (alg->md == SIG_MDS || md != NULL);
  EVP_MD_free(md);
  EVP_SIGNATURE_free(signature);
  ERR_clear_error();
  return mrb_bool_value(ok);
}

void mrb_mruby_ngx_signature_gem_init(mrb_state *mrb)
{
  struct RClass *nginx, *signature, *keys, *jwt;

  nginx = mrb_define_class(mrb, "Nginx", mrb->object_class);
  signature = mrb_define_module_under(mrb, nginx, "Signature");

  keys = mrb_define_class_under(mrb, signature, "Keys", mrb->object_class);
  MRB_SET_INSTANCE_TT(keys, MRB_TT_CDATA);
  mrb_define_method(mrb, keys, "size", sig_keys_size, MRB_ARGS_NONE());
  mrb_define_method(mrb, keys, "kids", sig_keys_kids, MRB_ARGS_NONE());
  mrb_define_private_method(mrb, keys, "initialize_copy", sig_keys_initialize_copy, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, keys, "__open", sig_keys_open, MRB_ARGS_NONE());
  mrb_define_private_method(mrb, keys, "__add", sig_keys_add, MRB_ARGS_REQ(5));
  mrb_define_private_method(mrb, keys, "__add_pem", sig_keys_add_pem, MRB_ARGS_REQ(2));
  mrb_define_private_method(mrb, keys, "__verify", sig_keys_verify, MRB_ARGS_REQ(4));
  mrb_define_private_method(mrb, keys, "__base64url", sig_base64url, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, keys, "__json_object?", sig_json_object_p, MRB_ARGS_REQ(1));

  jwt = mrb_define_class_under(mrb, signature, "JWT", mrb->object_class);
  mrb_define_private_method(mrb, jwt, "__base64url", sig_base64url, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, jwt, "__json_object?", sig_json_object_p, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, jwt, "__header", sig_jwt_header, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, jwt, "__algorithm", sig_jwt_algorithm, MRB_ARGS_REQ(1));
}

void mrb_mruby_ngx_signature_gem_final(mrb_state *mrb)
{
}
