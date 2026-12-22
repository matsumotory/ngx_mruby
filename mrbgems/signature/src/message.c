/*
// message.c - what Nginx::Signature::HTTPMessage and WebBotAuth read of the
// fields of a signed request (RFC 9421)
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// The rules are in mrblib/http_message.rb, the reader of Structured Fields in
// fields.c, and the values of the request that is verified come from
// src/http/ngx_http_mruby_request.c.
*/

#define OPENSSL_API_COMPAT 30000

#include <openssl/err.h>
#include <openssl/evp.h>

#include <string.h>

#include <mruby.h>
#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/hash.h>
#include <mruby/presym.h>
#include <mruby/string.h>

#include "fields.h"
#include "message.h"
#include "text.h"

static mrb_value sig_reason(sig_sf_result result)
{
  return mrb_symbol_value(result == SIG_SF_TOO_LARGE ? MRB_SYM(too_large) : MRB_SYM(malformed));
}

static mrb_value sig_str(mrb_state *mrb, const unsigned char *p, size_t len)
{
  return mrb_str_new(mrb, (const char *)p, (mrb_int)len);
}

/* A String of at most size bytes, which the caller fills and then cuts with
 * mrb_str_resize. */
static mrb_value sig_str_buf(mrb_state *mrb, size_t size, unsigned char **p)
{
  mrb_value s = mrb_str_new(mrb, NULL, (mrb_int)size);

  *p = (unsigned char *)RSTRING_PTR(s);
  return s;
}

static mrb_value sig_integer(mrb_state *mrb, int64_t n)
{
#if MRB_INT_BIT < 64
  /* 15 digits do not fit. A time beyond the range stays beyond every clock. */
  n = n > MRB_INT_MAX ? MRB_INT_MAX : n < MRB_INT_MIN ? MRB_INT_MIN : n;
#endif
  return mrb_int_value(mrb, (mrb_int)n);
}

/* The name of a header field as RFC 9421 writes it in the list of the covered
 * components: a token in lower case. */
static int sig_field_name(const unsigned char *p, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++) {
    if (!((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= '0' && p[i] <= '9') ||
          (p[i] != '\0' && strchr("!#$%&'*+-.^_`|~", p[i]) != NULL))) {
      return 0;
    }
  }
  return len > 0;
}

/* __field_name?(name) */
static mrb_value sig_field_name_p(mrb_state *mrb, mrb_value self)
{
  mrb_value name;

  mrb_get_args(mrb, "S", &name);
  return mrb_bool_value(sig_field_name((const unsigned char *)RSTRING_PTR(name), (size_t)RSTRING_LEN(name)));
}

/* __dictionary(text): the members of a Dictionary, a Hash from the name to the
 * serialized value, or the reason as a Symbol. */
static mrb_value sig_dictionary(mrb_state *mrb, mrb_value self)
{
  sig_sf_member members[SIG_SF_MAX_MEMBERS];
  sig_sf_result result;
  mrb_value text, hash, value;
  unsigned char *out;
  size_t i, len;
  int ai;

  mrb_get_args(mrb, "S", &text);
  result = sig_sf_dictionary((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text), members, &len);
  if (result != SIG_SF_OK) {
    return sig_reason(result);
  }
  hash = mrb_hash_new_capa(mrb, (mrb_int)len);
  ai = mrb_gc_arena_save(mrb);
  for (i = 0; i < len; i++) {
    value = sig_str_buf(mrb, sig_sf_size((size_t)(members[i].text.end - members[i].text.p)), &out);
    mrb_str_resize(mrb, value, (mrb_int)sig_sf_write_member(&members[i], out));
    mrb_hash_set(mrb, hash, sig_str(mrb, members[i].name, members[i].name_len), value);
    mrb_gc_arena_restore(mrb, ai);
  }
  return hash;
}

/* The characters of a String. */
static mrb_value sig_string_value(mrb_state *mrb, const sig_sf_bare *value)
{
  unsigned char *out;
  mrb_value s = sig_str_buf(mrb, value->len, &out);

  return mrb_str_resize(mrb, s, (mrb_int)sig_sf_string(value, out));
}

/* __string(text): the characters of the text when it is a String without
 * parameters, or nil. */
static mrb_value sig_string(mrb_state *mrb, mrb_value self)
{
  sig_sf_item item;
  mrb_value text;

  mrb_get_args(mrb, "S", &text);
  if (sig_sf_whole_item((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text), &item) != SIG_SF_OK ||
      item.value.type != SIG_SF_STRING || item.params.len > 0) {
    return mrb_nil_value();
  }
  return sig_string_value(mrb, &item.value);
}

/* __bytes(text): the bytes of the text when it is a Byte Sequence, or nil. Its
 * parameters have no meaning in Signature and in Content-Digest. */
static mrb_value sig_bytes(mrb_state *mrb, mrb_value self)
{
  sig_sf_item item;
  mrb_value text, bytes;
  unsigned char *out;

  mrb_get_args(mrb, "S", &text);
  if (sig_sf_whole_item((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text), &item) != SIG_SF_OK ||
      item.value.type != SIG_SF_BYTES) {
    return mrb_nil_value();
  }
  bytes = sig_str_buf(mrb, item.value.len, &out);
  return mrb_str_resize(mrb, bytes, (mrb_int)sig_sf_bytes(&item.value, out));
}

/*
 * A covered component as [identifier, name, key]. identifier is its serialized
 * form, and text_len the length of the text that it comes from. key is nil,
 * the String of the parameter "key", or the reason why the component has no
 * value here: :coverage for a component of a response ("req"), which a request
 * does not have, and :unsupported for another parameter. Returns nil when it is
 * no component identifier.
 */
static mrb_value sig_component(mrb_state *mrb, const sig_sf_item *item, size_t text_len)
{
  static const char signature_params[] = "@signature-params";
  const sig_sf_bare *name = &item->value, *key = sig_sf_param_get(&item->params, "key");
  size_t derived = name->len > 0 && name->p[0] == '@';
  mrb_value component[3];
  unsigned char *out;

  /* The text of a name with an escape has a character that no name has. */
  if (name->type != SIG_SF_STRING || !sig_field_name(name->p + derived, name->len - derived) ||
      (name->len == sizeof(signature_params) - 1 && memcmp(name->p, signature_params, name->len) == 0)) {
    return mrb_nil_value();
  }
  component[2] = mrb_nil_value();
  if (sig_sf_param_get(&item->params, "req") != NULL) {
    component[2] = mrb_symbol_value(MRB_SYM(coverage));
  } else if (item->params.len > (size_t)(key != NULL) || (key != NULL && derived)) {
    component[2] = mrb_symbol_value(MRB_SYM(unsupported));
  } else if (key != NULL) {
    if (key->type != SIG_SF_STRING) {
      return mrb_nil_value();
    }
    component[2] = sig_string_value(mrb, key);
  }
  component[1] = sig_str(mrb, name->p, name->len);
  component[0] = sig_str_buf(mrb, sig_sf_size(text_len), &out);
  component[0] = mrb_str_resize(mrb, component[0], (mrb_int)sig_sf_write_item(item, out));
  return mrb_ary_new_from_values(mrb, 3, component);
}

/* The components of the list at c, which ends behind the list, or nil when one
 * of them is no component identifier or comes twice. */
static mrb_value sig_components(mrb_state *mrb, sig_sf_cursor *c)
{
  sig_sf_item item;
  const unsigned char *start;
  mrb_value list = mrb_ary_new(mrb), component;
  mrb_int i;
  int more = 1, ai = mrb_gc_arena_save(mrb);

  if (sig_sf_open_list(c) != SIG_SF_OK) {
    return mrb_nil_value();
  }
  for (;;) {
    start = c->p;
    if (sig_sf_next_item(c, &item, &more) != SIG_SF_OK) {
      return mrb_nil_value();
    }
    if (!more) {
      return list;
    }
    component = sig_component(mrb, &item, (size_t)(c->p - start));
    if (mrb_nil_p(component)) {
      return component;
    }
    for (i = 0; i < RARRAY_LEN(list); i++) {
      if (mrb_str_equal(mrb, RARRAY_PTR(RARRAY_PTR(list)[i])[0], RARRAY_PTR(component)[0])) {
        return mrb_nil_value();
      }
    }
    mrb_ary_push(mrb, list, component);
    mrb_gc_arena_restore(mrb, ai);
  }
}

/* The parameters of the Inner List that the text of a member is. */
static int sig_list_params(const sig_sf_member *member, sig_sf_params *params)
{
  sig_sf_cursor c = member->text;
  sig_sf_item item;
  int more = 1;

  if (sig_sf_open_list(&c) != SIG_SF_OK) {
    return 0;
  }
  while (more) {
    if (sig_sf_next_item(&c, &item, &more) != SIG_SF_OK) {
      return 0;
    }
  }
  return sig_sf_read_params(&c, params) == SIG_SF_OK;
}

/* What __inputs gives for a signature, in this order. */
enum {
  SIG_INPUT_LABEL,
  SIG_INPUT_PROBLEM,
  SIG_INPUT_COMPONENTS,
  SIG_INPUT_LINE,
  SIG_INPUT_CREATED,
  SIG_INPUT_EXPIRES,
  SIG_INPUT_NONCE,
  SIG_INPUT_ALG,
  SIG_INPUT_KEYID,
  SIG_INPUT_LEN
};

static mrb_value sig_input(mrb_state *mrb, const sig_sf_member *member, const sig_sf_params *params)
{
  /* The parameters of RFC 9421 (section 2.3) whose values are read. Another one
   * stays in the line that is signed. */
  static const struct {
    const char *name;
    sig_sf_type type;
  } known[] = {{"created", SIG_SF_INTEGER},
               {"expires", SIG_SF_INTEGER},
               {"nonce", SIG_SF_STRING},
               {"alg", SIG_SF_STRING},
               {"keyid", SIG_SF_STRING}};
  sig_sf_cursor c = member->text;
  const sig_sf_bare *value;
  mrb_value input[SIG_INPUT_LEN];
  unsigned char *out;
  size_t i;

  for (i = 0; i < SIG_INPUT_LEN; i++) {
    input[i] = mrb_nil_value();
  }
  input[SIG_INPUT_LABEL] = sig_str(mrb, member->name, member->name_len);
  input[SIG_INPUT_COMPONENTS] = sig_components(mrb, &c);
  if (mrb_nil_p(input[SIG_INPUT_COMPONENTS])) {
    input[SIG_INPUT_PROBLEM] = mrb_symbol_value(MRB_SYM(malformed));
  }
  input[SIG_INPUT_LINE] = sig_str_buf(mrb, sig_sf_size((size_t)(member->text.end - member->text.p)), &out);
  mrb_str_resize(mrb, input[SIG_INPUT_LINE], (mrb_int)sig_sf_write_member(member, out));
  for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
    value = sig_sf_param_get(params, known[i].name);
    if (value == NULL) {
      continue;
    }
    if (value->type != known[i].type) {
      input[SIG_INPUT_PROBLEM] = mrb_symbol_value(MRB_SYM(malformed));
    } else if (value->type == SIG_SF_INTEGER) {
      input[SIG_INPUT_CREATED + i] = sig_integer(mrb, value->integer);
    } else {
      input[SIG_INPUT_CREATED + i] = sig_string_value(mrb, value);
    }
  }
  return mrb_ary_new_from_values(mrb, SIG_INPUT_LEN, input);
}

static int sig_tagged(const sig_sf_params *params, const char *tag, size_t len)
{
  const sig_sf_bare *value = sig_sf_param_get(params, "tag");
  size_t i, n = 0;

  if (value == NULL || value->type != SIG_SF_STRING) {
    return 0;
  }
  /* sig_sf_string without a copy */
  for (i = 0; i < value->len; i++, n++) {
    if (value->p[i] == '\\') {
      i++;
    }
    if (n == len || value->p[i] != (unsigned char)tag[n]) {
      return 0;
    }
  }
  return n == len;
}

/*
 * __inputs(text, tag, max): the first max signatures of a Signature-Input field
 * whose parameter "tag" is tag, or the reason as a Symbol. Each is an Array in
 * the order of SIG_INPUT_*: the label, :malformed or nil, the components of
 * sig_component, the value of @signature-params, and the parameters created,
 * expires, nonce, alg and keyid. With nil for tag, every signature is one.
 */
static mrb_value sig_inputs(mrb_state *mrb, mrb_value self)
{
  sig_sf_member members[SIG_SF_MAX_MEMBERS];
  sig_sf_params params;
  sig_sf_result result;
  mrb_value text, tag, list;
  mrb_int max;
  size_t i, len;
  int ai;

  mrb_get_args(mrb, "SS!i", &text, &tag, &max);
  result = sig_sf_dictionary((const unsigned char *)RSTRING_PTR(text), (size_t)RSTRING_LEN(text), members, &len);
  if (result != SIG_SF_OK) {
    return sig_reason(result);
  }
  for (i = 0; i < len; i++) {
    if (!members[i].inner) {
      return sig_reason(SIG_SF_MALFORMED);
    }
  }
  list = mrb_ary_new(mrb);
  ai = mrb_gc_arena_save(mrb);
  for (i = 0; i < len && RARRAY_LEN(list) < max; i++) {
    if (sig_list_params(&members[i], &params) &&
        (mrb_nil_p(tag) || sig_tagged(&params, RSTRING_PTR(tag), (size_t)RSTRING_LEN(tag)))) {
      mrb_ary_push(mrb, list, sig_input(mrb, &members[i], &params));
      mrb_gc_arena_restore(mrb, ai);
    }
  }
  return list;
}

/*
 * __base(parts, line): the signature base of RFC 9421 (section 2.5). parts has
 * the identifier and the value of each component one after the other, and line
 * is the value of @signature-params. Returns nil when a value has a byte that
 * no value has: a control character, which could look like the end of a line,
 * or one that is not ASCII.
 */
static mrb_value sig_base(mrb_state *mrb, mrb_value self)
{
  static const char params[] = "\"@signature-params\": ";
  mrb_value parts, line, base;
  const unsigned char *p;
  unsigned char *out;
  size_t len = sizeof(params) - 1, n, size;
  mrb_int i;

  mrb_get_args(mrb, "AS", &parts, &line);
  for (i = 0; i < RARRAY_LEN(parts); i++) {
    mrb_ensure_string_type(mrb, RARRAY_PTR(parts)[i]);
    p = (const unsigned char *)RSTRING_PTR(RARRAY_PTR(parts)[i]);
    size = (size_t)RSTRING_LEN(RARRAY_PTR(parts)[i]);
    for (n = 0; n < size; n++) {
      if ((p[n] < 0x20 && p[n] != '\t') || p[n] > 0x7e) {
        return mrb_nil_value();
      }
    }
    /* ": " after an identifier, a line feed after a value */
    len += size + (i % 2 == 0 ? 2 : 1);
  }
  base = sig_str_buf(mrb, len + (size_t)RSTRING_LEN(line), &out);
  for (i = 0; i < RARRAY_LEN(parts); i++) {
    size = (size_t)RSTRING_LEN(RARRAY_PTR(parts)[i]);
    memcpy(out, RSTRING_PTR(RARRAY_PTR(parts)[i]), size);
    out += size;
    if (i % 2 == 0) {
      *out++ = ':';
      *out++ = ' ';
    } else {
      *out++ = '\n';
    }
  }
  memcpy(out, params, sizeof(params) - 1);
  memcpy(out + sizeof(params) - 1, RSTRING_PTR(line), (size_t)RSTRING_LEN(line));
  return base;
}

/* __digest?(name, digest, data): whether digest is that of data, by the name of
 * the algorithm in Content-Digest (RFC 9530), or nil for another algorithm. */
static mrb_value sig_digest_p(mrb_state *mrb, mrb_value self)
{
  static const struct {
    const char *name;
    const char *md;
  } digests[] = {{"sha-256", SN_sha256}, {"sha-512", SN_sha512}};
  unsigned char md[EVP_MAX_MD_SIZE];
  const char *name;
  mrb_value digest, data;
  size_t len, i;
  int ok;

  mrb_get_args(mrb, "zSS", &name, &digest, &data);
  for (i = 0; i < sizeof(digests) / sizeof(digests[0]); i++) {
    if (strcmp(digests[i].name, name) != 0) {
      continue;
    }
    ok = EVP_Q_digest(NULL, digests[i].md, NULL, RSTRING_PTR(data), (size_t)RSTRING_LEN(data), md, &len);
    ERR_clear_error();
    if (!ok) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Signature: OpenSSL could not compute the digest of the body");
    }
    return mrb_bool_value((size_t)RSTRING_LEN(digest) == len && memcmp(RSTRING_PTR(digest), md, len) == 0);
  }
  return mrb_nil_value();
}

/* __test_key?(thumbprint): whether it is the thumbprint of a key that RFC 9421
 * publishes with its private part (appendix B.1), so that anyone can sign with
 * it. */
static mrb_value sig_test_key_p(mrb_state *mrb, mrb_value self)
{
  /* The SHA-256 thumbprints (RFC 7638) as bytes. */
  static const unsigned char keys[][SIG_THUMBPRINT_SIZE] = {
      /* test-key-rsa */
      {0x04, 0x78, 0xfc, 0xb3, 0x41, 0x8f, 0x9c, 0xc1, 0x10, 0xb6, 0x46, 0x94, 0x2c, 0x83, 0x3e, 0x3c,
       0xb8, 0x04, 0x84, 0xb0, 0x5b, 0xb8, 0x65, 0x10, 0xd6, 0xf3, 0x31, 0x98, 0x15, 0x99, 0xcc, 0x4a},
      /* test-key-rsa-pss */
      {0xa0, 0x3d, 0x07, 0xc2, 0x87, 0x0f, 0x05, 0x27, 0xe9, 0x37, 0x2e, 0x56, 0xdd, 0xba, 0x49, 0x7b,
       0x21, 0x46, 0x63, 0xf2, 0x10, 0xfd, 0x8a, 0x6a, 0xc5, 0x28, 0xd0, 0xdd, 0x87, 0x7e, 0x08, 0xb0},
      /* test-key-ecc-p256 */
      {0xc9, 0xd4, 0x17, 0x32, 0xdb, 0xdb, 0xb0, 0xeb, 0x19, 0xc8, 0x58, 0xab, 0xf9, 0x8e, 0xc0, 0xf2,
       0xde, 0xdf, 0x28, 0x43, 0x35, 0x81, 0xb2, 0x8f, 0xbf, 0x21, 0x64, 0x76, 0x9b, 0xb8, 0x7e, 0xf2},
      /* test-key-ed25519 */
      {0xa6, 0x8a, 0xa4, 0x2c, 0x68, 0xb2, 0x9a, 0x1f, 0xd6, 0xd2, 0xe3, 0xfa, 0x3d, 0x91, 0x70, 0xf9,
       0xdb, 0xde, 0xcf, 0x74, 0x09, 0x4f, 0x94, 0xa8, 0x96, 0xa5, 0xc1, 0x09, 0x6d, 0xfc, 0xaf, 0x45},
  };
  /* What 43 characters of base64url can write: sig_base64url_size(43). */
  unsigned char bytes[SIG_THUMBPRINT_SIZE + 2];
  mrb_value text;
  size_t len, i;

  mrb_get_args(mrb, "S", &text);
  if (RSTRING_LEN(text) != SIG_THUMBPRINT_LEN ||
      !sig_base64url_decode((const unsigned char *)RSTRING_PTR(text), SIG_THUMBPRINT_LEN, bytes, &len)) {
    return mrb_false_value();
  }
  for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
    if (memcmp(bytes, keys[i], sizeof(keys[i])) == 0) {
      return mrb_true_value();
    }
  }
  return mrb_false_value();
}

void sig_message_init(mrb_state *mrb, struct RClass *signature)
{
  struct RClass *message = mrb_define_class_under(mrb, signature, "HTTPMessage", mrb->object_class);

  mrb_define_private_method(mrb, message, "__field_name?", sig_field_name_p, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, message, "__dictionary", sig_dictionary, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, message, "__string", sig_string, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, message, "__bytes", sig_bytes, MRB_ARGS_REQ(1));
  mrb_define_private_method(mrb, message, "__inputs", sig_inputs, MRB_ARGS_REQ(3));
  mrb_define_private_method(mrb, message, "__base", sig_base, MRB_ARGS_REQ(2));
  mrb_define_private_method(mrb, message, "__digest?", sig_digest_p, MRB_ARGS_REQ(3));
  mrb_define_private_method(mrb, message, "__test_key?", sig_test_key_p, MRB_ARGS_REQ(1));
}
