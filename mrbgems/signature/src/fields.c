/*
// fields.c - Structured Fields for HTTP (RFC 9651) for Nginx::Signature
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// The readers follow the algorithms of section 4.2 and the writers those of
// section 4.1 of the RFC, whose numbers the comments name.
*/

#include "fields.h"
#include "text.h"

#include <string.h>

static int sf_digit(unsigned char c)
{
  return c >= '0' && c <= '9';
}

static int sf_lower(unsigned char c)
{
  return c >= 'a' && c <= 'z';
}

static int sf_alpha(unsigned char c)
{
  return sf_lower(c) || (c >= 'A' && c <= 'Z');
}

/* A character of a Token after the first: tchar of RFC 9110, ":" and "/". */
static int sf_token_char(unsigned char c)
{
  return sf_alpha(c) || sf_digit(c) || (c != '\0' && strchr("!#$%&'*+-.^_`|~:/", c) != NULL);
}

static void sf_skip_sp(sig_sf_cursor *c)
{
  while (c->p < c->end && *c->p == ' ') {
    c->p++;
  }
}

static void sf_skip_ows(sig_sf_cursor *c)
{
  while (c->p < c->end && (*c->p == ' ' || *c->p == '\t')) {
    c->p++;
  }
}

static int sf_at(const sig_sf_cursor *c, unsigned char ch)
{
  return c->p < c->end && *c->p == ch;
}

/* 4.2.3.3 */
static sig_sf_result sf_key(sig_sf_cursor *c, const unsigned char **name, size_t *len)
{
  *name = c->p;
  if (c->p == c->end || !(sf_lower(*c->p) || *c->p == '*')) {
    return SIG_SF_MALFORMED;
  }
  while (c->p < c->end &&
         (sf_lower(*c->p) || sf_digit(*c->p) || *c->p == '_' || *c->p == '-' || *c->p == '.' || *c->p == '*')) {
    c->p++;
  }
  *len = (size_t)(c->p - *name);
  return SIG_SF_OK;
}

/* 4.2.4 */
static sig_sf_result sf_number(sig_sf_cursor *c, sig_sf_bare *value)
{
  const unsigned char *digits, *point = NULL;
  int negative = 0;
  int64_t n = 0;

  value->p = c->p;
  if (sf_at(c, '-')) {
    negative = 1;
    c->p++;
  }
  digits = c->p;
  if (c->p == c->end || !sf_digit(*c->p)) {
    return SIG_SF_MALFORMED;
  }
  for (; c->p < c->end; c->p++) {
    if (sf_digit(*c->p)) {
      /* at most 15 digits when it is used */
      n = point == NULL && c->p - digits < 15 ? n * 10 + (*c->p - '0') : n;
    } else if (*c->p == '.' && point == NULL) {
      if (c->p - digits > 12) {
        return SIG_SF_MALFORMED;
      }
      point = c->p;
    } else {
      break;
    }
    if (c->p - digits >= (point == NULL ? 15 : 16)) {
      return SIG_SF_MALFORMED;
    }
  }
  value->len = (size_t)(c->p - value->p);
  if (point != NULL) {
    value->type = SIG_SF_DECIMAL;
    return c->p - point - 1 >= 1 && c->p - point - 1 <= 3 ? SIG_SF_OK : SIG_SF_MALFORMED;
  }
  value->type = SIG_SF_INTEGER;
  value->integer = negative ? -n : n;
  return SIG_SF_OK;
}

/* 4.2.5 */
static sig_sf_result sf_string(sig_sf_cursor *c, sig_sf_bare *value)
{
  value->type = SIG_SF_STRING;
  value->p = ++c->p;
  for (; c->p < c->end; c->p++) {
    if (*c->p == '"') {
      value->len = (size_t)(c->p - value->p);
      c->p++;
      return SIG_SF_OK;
    }
    if (*c->p == '\\') {
      c->p++;
      if (!sf_at(c, '"') && !sf_at(c, '\\')) {
        return SIG_SF_MALFORMED;
      }
    } else if (*c->p < 0x20 || *c->p > 0x7e) {
      return SIG_SF_MALFORMED;
    }
  }
  return SIG_SF_MALFORMED;
}

/* 4.2.6 */
static sig_sf_result sf_token(sig_sf_cursor *c, sig_sf_bare *value)
{
  value->type = SIG_SF_TOKEN;
  value->p = c->p;
  while (c->p < c->end && sf_token_char(*c->p)) {
    c->p++;
  }
  value->len = (size_t)(c->p - value->p);
  return SIG_SF_OK;
}

/* The value of a character of base64, or -1. */
static int sf_base64_value(unsigned char c)
{
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (sf_lower(c)) {
    return c - 'a' + 26;
  }
  if (sf_digit(c)) {
    return c - '0' + 52;
  }
  return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* 4.2.7. Padding that is missing or too much, up to "==", and bits after the
 * last byte are no error: the RFC asks a parser to take the first and the last,
 * and the value that a signature covers is serialized again. */
static sig_sf_result sf_byte_sequence(sig_sf_cursor *c, sig_sf_bare *value)
{
  size_t padding = 0;

  value->type = SIG_SF_BYTES;
  value->p = ++c->p;
  while (c->p < c->end && sf_base64_value(*c->p) >= 0) {
    c->p++;
  }
  value->len = (size_t)(c->p - value->p);
  while (sf_at(c, '=')) {
    c->p++;
    padding++;
  }
  if (!sf_at(c, ':') || padding > 2 || value->len % 4 == 1 || (value->len == 0 && padding > 0)) {
    return SIG_SF_MALFORMED;
  }
  c->p++;
  return SIG_SF_OK;
}

/* 4.2.8 */
static sig_sf_result sf_boolean(sig_sf_cursor *c, sig_sf_bare *value)
{
  value->type = SIG_SF_BOOLEAN;
  value->p = ++c->p;
  value->len = 1;
  if (!sf_at(c, '0') && !sf_at(c, '1')) {
    return SIG_SF_MALFORMED;
  }
  value->integer = *c->p++ == '1';
  return SIG_SF_OK;
}

static int sf_hex(unsigned char c)
{
  return sf_digit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* The byte of a Display String at p, or -1. Advances p. */
static int sf_display_byte(const unsigned char **p, const unsigned char *end)
{
  int high, low;

  if (*p == end || **p < 0x20 || **p > 0x7e || **p == '"') {
    return -1;
  }
  if (**p != '%') {
    return *(*p)++;
  }
  if (end - *p < 3 || (high = sf_hex((*p)[1])) < 0 || (low = sf_hex((*p)[2])) < 0) {
    return -1;
  }
  *p += 3;
  return high << 4 | low;
}

/* 4.2.10 */
static sig_sf_result sf_display_string(sig_sf_cursor *c, sig_sf_bare *value)
{
  unsigned char character[4];
  size_t n, i;
  int byte;

  c->p++;
  if (!sf_at(c, '"')) {
    return SIG_SF_MALFORMED;
  }
  value->type = SIG_SF_DISPLAY;
  value->p = ++c->p;
  while (!sf_at(c, '"')) {
    byte = sf_display_byte(&c->p, c->end);
    if (byte < 0) {
      return SIG_SF_MALFORMED;
    }
    if (byte < 0x80) {
      continue;
    }
    /* the rest of the character of UTF-8 */
    character[0] = (unsigned char)byte;
    n = byte < 0xe0 ? 2 : byte < 0xf0 ? 3 : 4;
    for (i = 1; i < n; i++) {
      byte = sf_display_byte(&c->p, c->end);
      if (byte < 0) {
        return SIG_SF_MALFORMED;
      }
      character[i] = (unsigned char)byte;
    }
    if (sig_utf8_len(character, character + n) != n) {
      return SIG_SF_MALFORMED;
    }
  }
  value->len = (size_t)(c->p - value->p);
  c->p++;
  return SIG_SF_OK;
}

/* 4.2.3.1 */
static sig_sf_result sf_bare_item(sig_sf_cursor *c, sig_sf_bare *value)
{
  sig_sf_result result;

  value->integer = 0;
  if (c->p == c->end) {
    return SIG_SF_MALFORMED;
  }
  if (*c->p == '-' || sf_digit(*c->p)) {
    return sf_number(c, value);
  }
  if (sf_alpha(*c->p) || *c->p == '*') {
    return sf_token(c, value);
  }
  switch (*c->p) {
  case '"':
    return sf_string(c, value);
  case ':':
    return sf_byte_sequence(c, value);
  case '?':
    return sf_boolean(c, value);
  case '@':
    c->p++;
    result = sf_number(c, value);
    if (result != SIG_SF_OK || value->type != SIG_SF_INTEGER) {
      return SIG_SF_MALFORMED;
    }
    value->type = SIG_SF_DATE;
    return SIG_SF_OK;
  case '%':
    return sf_display_string(c, value);
  default:
    return SIG_SF_MALFORMED;
  }
}

static int sf_same(const unsigned char *a, size_t a_len, const unsigned char *b, size_t b_len)
{
  return a_len == b_len && memcmp(a, b, a_len) == 0;
}

/* 4.2.3.2 */
sig_sf_result sig_sf_read_params(sig_sf_cursor *c, sig_sf_params *params)
{
  sig_sf_param param;
  sig_sf_result result;
  size_t i, seen;

  params->len = 0;
  for (seen = 0; sf_at(c, ';'); seen++) {
    c->p++;
    sf_skip_sp(c);
    result = sf_key(c, &param.name, &param.name_len);
    if (result != SIG_SF_OK) {
      return result;
    }
    if (sf_at(c, '=')) {
      c->p++;
      result = sf_bare_item(c, &param.value);
      if (result != SIG_SF_OK) {
        return result;
      }
    } else {
      param.value.type = SIG_SF_BOOLEAN;
      param.value.p = NULL;
      param.value.len = 0;
      param.value.integer = 1;
    }
    if (seen == SIG_SF_MAX_PARAMS) {
      return SIG_SF_TOO_LARGE;
    }
    for (i = 0; i < params->len; i++) {
      if (sf_same(params->list[i].name, params->list[i].name_len, param.name, param.name_len)) {
        break;
      }
    }
    params->list[i] = param;
    if (i == params->len) {
      params->len++;
    }
  }
  return SIG_SF_OK;
}

/* 4.2.3 */
static sig_sf_result sf_item(sig_sf_cursor *c, sig_sf_item *item)
{
  sig_sf_result result = sf_bare_item(c, &item->value);

  return result == SIG_SF_OK ? sig_sf_read_params(c, &item->params) : result;
}

/* 4.2.1.2 */
sig_sf_result sig_sf_open_list(sig_sf_cursor *c)
{
  if (!sf_at(c, '(')) {
    return SIG_SF_MALFORMED;
  }
  c->p++;
  return SIG_SF_OK;
}

sig_sf_result sig_sf_next_item(sig_sf_cursor *c, sig_sf_item *item, int *more)
{
  sig_sf_result result;

  sf_skip_sp(c);
  *more = !sf_at(c, ')');
  if (!*more) {
    c->p++;
    return SIG_SF_OK;
  }
  result = sf_item(c, item);
  if (result == SIG_SF_OK && !sf_at(c, ' ') && !sf_at(c, ')')) {
    return SIG_SF_MALFORMED;
  }
  return result;
}

/* Reads the value of a member, with item for what it holds. */
static sig_sf_result sf_member_value(sig_sf_cursor *c, sig_sf_member *member, sig_sf_item *item)
{
  sig_sf_result result;
  size_t n;
  int more = 1;

  member->inner = 0;
  member->bare_true = !sf_at(c, '=');
  if (!member->bare_true) {
    c->p++;
    member->inner = sf_at(c, '(');
  }
  member->text.p = c->p;
  if (member->bare_true) {
    result = sig_sf_read_params(c, &item->params);
  } else if (!member->inner) {
    result = sf_item(c, item);
  } else {
    result = sig_sf_open_list(c);
    for (n = 0; result == SIG_SF_OK && more; n++) {
      result = sig_sf_next_item(c, item, &more);
      if (result == SIG_SF_OK && more && n == SIG_SF_MAX_ITEMS) {
        return SIG_SF_TOO_LARGE;
      }
    }
    if (result == SIG_SF_OK) {
      result = sig_sf_read_params(c, &item->params);
    }
  }
  member->text.end = c->p;
  return result;
}

/* 4.2.2 */
sig_sf_result sig_sf_dictionary(const unsigned char *text, size_t len, sig_sf_member *members, size_t *members_len)
{
  sig_sf_cursor c;
  sig_sf_member member;
  sig_sf_item item;
  sig_sf_result result;
  size_t i, seen;

  *members_len = 0;
  if (len > SIG_SF_MAX_SIZE) {
    return SIG_SF_TOO_LARGE;
  }
  c.p = text;
  c.end = text + len;
  sf_skip_sp(&c);
  for (seen = 0; c.p < c.end; seen++) {
    result = sf_key(&c, &member.name, &member.name_len);
    if (result == SIG_SF_OK) {
      result = sf_member_value(&c, &member, &item);
    }
    if (result != SIG_SF_OK) {
      return result;
    }
    if (seen == SIG_SF_MAX_MEMBERS) {
      return SIG_SF_TOO_LARGE;
    }
    for (i = 0; i < *members_len; i++) {
      if (sf_same(members[i].name, members[i].name_len, member.name, member.name_len)) {
        break;
      }
    }
    members[i] = member;
    if (i == *members_len) {
      ++*members_len;
    }
    sf_skip_ows(&c);
    if (c.p == c.end) {
      return SIG_SF_OK;
    }
    if (*c.p != ',') {
      return SIG_SF_MALFORMED;
    }
    c.p++;
    sf_skip_ows(&c);
    if (c.p == c.end) {
      return SIG_SF_MALFORMED;
    }
  }
  return SIG_SF_OK;
}

sig_sf_result sig_sf_whole_item(const unsigned char *text, size_t len, sig_sf_item *item)
{
  sig_sf_cursor c;
  sig_sf_result result;

  if (len > SIG_SF_MAX_SIZE) {
    return SIG_SF_TOO_LARGE;
  }
  c.p = text;
  c.end = text + len;
  sf_skip_sp(&c);
  result = sf_item(&c, item);
  if (result != SIG_SF_OK) {
    return result;
  }
  sf_skip_sp(&c);
  return c.p == c.end ? SIG_SF_OK : SIG_SF_MALFORMED;
}

sig_sf_result sig_sf_member_item(const sig_sf_member *member, sig_sf_item *item)
{
  sig_sf_cursor c = member->text;

  if (!member->bare_true) {
    return sf_item(&c, item);
  }
  item->value.type = SIG_SF_BOOLEAN;
  item->value.p = NULL;
  item->value.len = 0;
  item->value.integer = 1;
  return sig_sf_read_params(&c, &item->params);
}

const sig_sf_bare *sig_sf_param_get(const sig_sf_params *params, const char *name)
{
  size_t i;

  for (i = 0; i < params->len; i++) {
    if (sf_same(params->list[i].name, params->list[i].name_len, (const unsigned char *)name, strlen(name))) {
      return &params->list[i].value;
    }
  }
  return NULL;
}

/* Writers */

size_t sig_sf_size(size_t len)
{
  /* What grows: ":YQ:" gets its padding, and "a,b" its space. */
  return 2 * len + 2;
}

static size_t sf_put(unsigned char *out, const unsigned char *p, size_t len)
{
  /* a Boolean without a text has no pointer */
  if (len > 0) {
    memcpy(out, p, len);
  }
  return len;
}

/* 4.1.4 and 4.1.5: without zeros that do not count, and no "-0". */
static size_t sf_write_number(const sig_sf_bare *value, unsigned char *out)
{
  const unsigned char *p = value->p, *end = value->p + value->len, *point, *d;
  int negative = *p == '-', zero = 1;
  size_t n = 0;

  p += negative;
  for (d = p; d < end; d++) {
    if (*d != '0' && *d != '.') {
      zero = 0;
    }
  }
  point = memchr(p, '.', (size_t)(end - p));
  while (p + 1 < (point != NULL ? point : end) && *p == '0') {
    p++;
  }
  while (point != NULL && end - point > 2 && end[-1] == '0') {
    end--;
  }
  if (negative && !zero) {
    out[n++] = '-';
  }
  return n + sf_put(out + n, p, (size_t)(end - p));
}

/* 4.1.8 */
static size_t sf_write_bytes(const sig_sf_bare *value, unsigned char *out)
{
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t rest = value->len % 4, n = 0;

  out[n++] = ':';
  n += sf_put(out + n, value->p, value->len);
  if (rest != 0) {
    /* 2 characters have 4 bits after the last byte, 3 have 2 */
    out[n - 1] = (unsigned char)alphabet[sf_base64_value(out[n - 1]) & (rest == 2 ? 0x30 : 0x3c)];
    out[n++] = '=';
    if (rest == 2) {
      out[n++] = '=';
    }
  }
  out[n++] = ':';
  return n;
}

/* 4.1.11 */
static size_t sf_write_display(const sig_sf_bare *value, unsigned char *out)
{
  static const char hex[] = "0123456789abcdef";
  const unsigned char *p = value->p, *end = value->p + value->len;
  size_t n = 0;
  int byte;

  out[n++] = '%';
  out[n++] = '"';
  while (p < end && (byte = sf_display_byte(&p, end)) >= 0) {
    if (byte < 0x20 || byte > 0x7e || byte == '%' || byte == '"') {
      out[n++] = '%';
      out[n++] = (unsigned char)hex[byte >> 4];
      out[n++] = (unsigned char)hex[byte & 0x0f];
    } else {
      out[n++] = (unsigned char)byte;
    }
  }
  out[n++] = '"';
  return n;
}

/* 4.1.3.1 */
size_t sig_sf_write_bare(const sig_sf_bare *value, unsigned char *out)
{
  size_t n = 0;

  switch (value->type) {
  case SIG_SF_DATE:
    out[n++] = '@';
    return n + sf_write_number(value, out + n);
  case SIG_SF_INTEGER:
  case SIG_SF_DECIMAL:
    return sf_write_number(value, out);
  case SIG_SF_STRING:
    /* The two characters that need an escape have it already, and no other
     * one can have it. */
    out[n++] = '"';
    n += sf_put(out + n, value->p, value->len);
    out[n++] = '"';
    return n;
  case SIG_SF_TOKEN:
    return sf_put(out, value->p, value->len);
  case SIG_SF_BYTES:
    return sf_write_bytes(value, out);
  case SIG_SF_BOOLEAN:
    out[n++] = '?';
    out[n++] = value->integer ? '1' : '0';
    return n;
  case SIG_SF_DISPLAY:
    return sf_write_display(value, out);
  }
  return n;
}

/* 4.1.1.2 */
size_t sig_sf_write_params(const sig_sf_params *params, unsigned char *out)
{
  const sig_sf_param *param;
  size_t i, n = 0;

  for (i = 0; i < params->len; i++) {
    param = &params->list[i];
    out[n++] = ';';
    n += sf_put(out + n, param->name, param->name_len);
    if (param->value.type != SIG_SF_BOOLEAN || !param->value.integer) {
      out[n++] = '=';
      n += sig_sf_write_bare(&param->value, out + n);
    }
  }
  return n;
}

size_t sig_sf_write_item(const sig_sf_item *item, unsigned char *out)
{
  size_t n = sig_sf_write_bare(&item->value, out);

  return n + sig_sf_write_params(&item->params, out + n);
}

/* 4.1.1.1, and an Item. The value of a member without its name. */
size_t sig_sf_write_member(const sig_sf_member *member, unsigned char *out)
{
  sig_sf_cursor c = member->text;
  sig_sf_item item;
  size_t n = 0;
  int more = 1;

  if (!member->inner) {
    return sig_sf_member_item(member, &item) == SIG_SF_OK ? sig_sf_write_item(&item, out) : 0;
  }
  if (sig_sf_open_list(&c) != SIG_SF_OK) {
    return 0;
  }
  out[n++] = '(';
  while (sig_sf_next_item(&c, &item, &more) == SIG_SF_OK && more) {
    if (n > 1) {
      out[n++] = ' ';
    }
    n += sig_sf_write_item(&item, out + n);
  }
  out[n++] = ')';
  if (sig_sf_read_params(&c, &item.params) != SIG_SF_OK) {
    return 0;
  }
  return n + sig_sf_write_params(&item.params, out + n);
}

size_t sig_sf_string(const sig_sf_bare *value, unsigned char *out)
{
  size_t i, n = 0;

  for (i = 0; i < value->len; i++) {
    if (value->p[i] == '\\') {
      i++;
    }
    out[n++] = value->p[i];
  }
  return n;
}

size_t sig_sf_bytes(const sig_sf_bare *value, unsigned char *out)
{
  uint32_t bits = 0;
  size_t i, n = 0;

  for (i = 0; i < value->len; i++) {
    bits = bits << 6 | (uint32_t)sf_base64_value(value->p[i]);
    /* 4 characters are 3 bytes: each but the first ends one */
    if (i % 4 != 0) {
      out[n++] = (unsigned char)(bits >> (6 - 2 * (i % 4)));
    }
  }
  return n;
}
