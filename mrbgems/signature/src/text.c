/*
// text.c - the readers of untrusted text of Nginx::Signature
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
*/

#include "text.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* base64url */

/* The value of a character of the alphabet, or -1. */
static int base64url_value(unsigned char c)
{
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '-') {
    return 62;
  }
  if (c == '_') {
    return 63;
  }
  return -1;
}

size_t sig_base64url_size(size_t len)
{
  return len / 4 * 3 + 2;
}

int sig_base64url_decode(const unsigned char *in, size_t len, unsigned char *out, size_t *out_len)
{
  size_t i, n = 0;
  uint32_t bits = 0;
  int v;

  if (len % 4 == 1) {
    return 0;
  }
  for (i = 0; i < len; i++) {
    v = base64url_value(in[i]);
    if (v < 0) {
      return 0;
    }
    bits = (bits << 6) | (uint32_t)v;
    if (i % 4 == 3) {
      out[n++] = (unsigned char)(bits >> 16);
      out[n++] = (unsigned char)(bits >> 8);
      out[n++] = (unsigned char)bits;
      bits = 0;
    }
  }
  /* The last 2 or 3 characters hold 1 or 2 bytes and 4 or 2 bits more. */
  if (len % 4 == 2) {
    if (bits & 0x0f) {
      return 0;
    }
    out[n++] = (unsigned char)(bits >> 4);
  } else if (len % 4 == 3) {
    if (bits & 0x03) {
      return 0;
    }
    out[n++] = (unsigned char)(bits >> 10);
    out[n++] = (unsigned char)(bits >> 2);
  }
  *out_len = n;
  return 1;
}

size_t sig_base64url_encode(const unsigned char *in, size_t len, char *out)
{
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  uint32_t bits;
  size_t i, n = 0;

  for (i = 0; i < len; i += 3) {
    bits = (uint32_t)in[i] << 16;
    bits |= i + 1 < len ? (uint32_t)in[i + 1] << 8 : 0;
    bits |= i + 2 < len ? in[i + 2] : 0;
    out[n++] = alphabet[bits >> 18];
    out[n++] = alphabet[bits >> 12 & 0x3f];
    if (i + 1 < len) {
      out[n++] = alphabet[bits >> 6 & 0x3f];
    }
    if (i + 2 < len) {
      out[n++] = alphabet[bits & 0x3f];
    }
  }
  return n;
}

/* JSON */

typedef struct {
  const unsigned char *p;
  size_t len;
} json_name;

typedef struct {
  const unsigned char *p;
  const unsigned char *end;
  /* The names of the objects that are open, those of the innermost one last. */
  json_name *names;
  size_t nnames;
  /* Where the next name with escapes is decoded to. */
  unsigned char *decoded;
  sig_json_member *members;
  size_t nmembers;
} json_reader;

/* The most names that a text of len bytes can hold, also a text that turns
 * out not to be JSON. */
static size_t json_max_names(size_t len)
{
  return len / 4 + 1;
}

size_t sig_json_scratch_size(size_t len)
{
  /* A name before another one takes 4 bytes or more ("":{), and the decoded
   * names are not longer than the text. */
  return json_max_names(len) * sizeof(json_name) + len;
}

static void json_ws(json_reader *r)
{
  while (r->p < r->end && (*r->p == ' ' || *r->p == '\t' || *r->p == '\n' || *r->p == '\r')) {
    r->p++;
  }
}

static int hex_value(unsigned char c)
{
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

/* The 4 hexadecimal digits at p, or -1. The caller has checked that they are
 * inside of the text. */
static int32_t json_hex4(const unsigned char *p)
{
  int32_t v = 0;
  int i, h;

  for (i = 0; i < 4; i++) {
    h = hex_value(p[i]);
    if (h < 0) {
      return -1;
    }
    v = v << 4 | h;
  }
  return v;
}

size_t sig_utf8_len(const unsigned char *p, const unsigned char *end)
{
  unsigned char c = p[0], low = 0x80, high = 0xbf;
  size_t n, i;

  if (c >= 0xc2 && c <= 0xdf) {
    n = 2;
  } else if (c >= 0xe0 && c <= 0xef) {
    n = 3;
    low = c == 0xe0 ? 0xa0 : 0x80;
    high = c == 0xed ? 0x9f : 0xbf;
  } else if (c >= 0xf0 && c <= 0xf4) {
    n = 4;
    low = c == 0xf0 ? 0x90 : 0x80;
    high = c == 0xf4 ? 0x8f : 0xbf;
  } else {
    return 0;
  }
  if ((size_t)(end - p) < n || p[1] < low || p[1] > high) {
    return 0;
  }
  for (i = 2; i < n; i++) {
    if (p[i] < 0x80 || p[i] > 0xbf) {
      return 0;
    }
  }
  return n;
}

/* Reads the String at r->p, which is at its first quote. raw gets the bytes
 * between the quotes, *escaped whether they have an escape. */
static int json_string(json_reader *r, json_name *raw, int *escaped)
{
  const unsigned char *p = r->p + 1;
  int32_t u;
  size_t n;

  raw->p = p;
  *escaped = 0;
  while (p < r->end) {
    if (*p == '"') {
      raw->len = (size_t)(p - raw->p);
      r->p = p + 1;
      return 1;
    }
    if (*p < 0x20) {
      return 0;
    }
    if (*p >= 0x80) {
      n = sig_utf8_len(p, r->end);
      if (n == 0) {
        return 0;
      }
      p += n;
      continue;
    }
    if (*p != '\\') {
      p++;
      continue;
    }
    *escaped = 1;
    if (r->end - p < 2) {
      return 0;
    }
    switch (p[1]) {
    case '"':
    case '\\':
    case '/':
    case 'b':
    case 'f':
    case 'n':
    case 'r':
    case 't':
      p += 2;
      break;
    case 'u':
      if (r->end - p < 6 || (u = json_hex4(p + 2)) < 0 || (u >= 0xdc00 && u <= 0xdfff)) {
        return 0;
      }
      p += 6;
      if (u >= 0xd800 && u <= 0xdbff) {
        if (r->end - p < 6 || p[0] != '\\' || p[1] != 'u') {
          return 0;
        }
        u = json_hex4(p + 2);
        if (u < 0xdc00 || u > 0xdfff) {
          return 0;
        }
        p += 6;
      }
      break;
    default:
      return 0;
    }
  }
  return 0;
}

size_t sig_json_unescape(const unsigned char *raw, size_t raw_len, unsigned char *out)
{
  const unsigned char *p = raw, *end = raw + raw_len;
  unsigned char *o = out;
  uint32_t u;

  while (p < end) {
    if (*p != '\\') {
      *o++ = *p++;
      continue;
    }
    switch (p[1]) {
    case 'b':
      *o++ = '\b';
      break;
    case 'f':
      *o++ = '\f';
      break;
    case 'n':
      *o++ = '\n';
      break;
    case 'r':
      *o++ = '\r';
      break;
    case 't':
      *o++ = '\t';
      break;
    case 'u':
      u = (uint32_t)json_hex4(p + 2);
      if (u >= 0xd800 && u <= 0xdbff) {
        p += 6;
        u = 0x10000 + ((u - 0xd800) << 10) + ((uint32_t)json_hex4(p + 2) - 0xdc00);
      }
      /* An escape has 6 or 12 bytes, its character at most 3 or 4. */
      if (u < 0x80) {
        *o++ = (unsigned char)u;
      } else if (u < 0x800) {
        *o++ = (unsigned char)(0xc0 | u >> 6);
        *o++ = (unsigned char)(0x80 | (u & 0x3f));
      } else if (u < 0x10000) {
        *o++ = (unsigned char)(0xe0 | u >> 12);
        *o++ = (unsigned char)(0x80 | (u >> 6 & 0x3f));
        *o++ = (unsigned char)(0x80 | (u & 0x3f));
      } else {
        *o++ = (unsigned char)(0xf0 | u >> 18);
        *o++ = (unsigned char)(0x80 | (u >> 12 & 0x3f));
        *o++ = (unsigned char)(0x80 | (u >> 6 & 0x3f));
        *o++ = (unsigned char)(0x80 | (u & 0x3f));
      }
      p += 4;
      break;
    default:
      *o++ = p[1];
    }
    p += 2;
  }
  return (size_t)(o - out);
}

static int json_digits(json_reader *r)
{
  const unsigned char *start = r->p;

  while (r->p < r->end && *r->p >= '0' && *r->p <= '9') {
    r->p++;
  }
  return r->p > start;
}

static int json_number(json_reader *r)
{
  if (*r->p == '-') {
    r->p++;
  }
  if (r->p < r->end && *r->p == '0') {
    r->p++;
  } else if (!json_digits(r)) {
    return 0;
  }
  if (r->p < r->end && *r->p == '.') {
    r->p++;
    if (!json_digits(r)) {
      return 0;
    }
  }
  if (r->p < r->end && (*r->p == 'e' || *r->p == 'E')) {
    r->p++;
    if (r->p < r->end && (*r->p == '+' || *r->p == '-')) {
      r->p++;
    }
    if (!json_digits(r)) {
      return 0;
    }
  }
  return 1;
}

static int json_literal(json_reader *r, const char *word)
{
  size_t len = strlen(word);

  if ((size_t)(r->end - r->p) < len || memcmp(r->p, word, len) != 0) {
    return 0;
  }
  r->p += len;
  return 1;
}

static int name_equal(const json_name *a, const json_name *b)
{
  return a->len == b->len && memcmp(a->p, b->p, a->len) == 0;
}

static int name_compare(const void *a, const void *b)
{
  const json_name *x = a, *y = b;

  if (x->len != y->len) {
    return x->len < y->len ? -1 : 1;
  }
  return memcmp(x->p, y->p, x->len);
}

/* Whether the n names are all different. An object with many names is sorted
 * first: comparing each name with each other one would let a token of a few
 * kilobytes take a million comparisons before its signature is verified. */
static int names_unique(json_name *names, size_t n)
{
  size_t i, j;

  if (n <= 8) {
    for (i = 1; i < n; i++) {
      for (j = 0; j < i; j++) {
        if (name_equal(&names[i], &names[j])) {
          return 0;
        }
      }
    }
    return 1;
  }
  qsort(names, n, sizeof(*names), name_compare);
  for (i = 1; i < n; i++) {
    if (name_equal(&names[i - 1], &names[i])) {
      return 0;
    }
  }
  return 1;
}

static int json_value(json_reader *r, int depth);

/* The member of the top-level object with this name that the caller asks for,
 * or NULL. */
static sig_json_member *json_member(json_reader *r, const json_name *name, int depth)
{
  size_t i;

  if (depth != 1) {
    return NULL;
  }
  for (i = 0; i < r->nmembers; i++) {
    if (strlen(r->members[i].name) == name->len && memcmp(r->members[i].name, name->p, name->len) == 0) {
      return &r->members[i];
    }
  }
  return NULL;
}

/* The object at r->p, which is at its brace. depth counts this object. */
static int json_object(json_reader *r, int depth)
{
  size_t first = r->nnames;
  unsigned char *decoded = r->decoded;
  sig_json_member *member;
  json_name name, value;
  int escaped;

  r->p++;
  json_ws(r);
  if (r->p < r->end && *r->p == '}') {
    r->p++;
    return 1;
  }
  for (;;) {
    if (r->p == r->end || *r->p != '"' || !json_string(r, &name, &escaped)) {
      return 0;
    }
    if (escaped) {
      name.len = sig_json_unescape(name.p, name.len, r->decoded);
      name.p = r->decoded;
      r->decoded += name.len;
      /* JSON.parse of mattn/mruby-json refuses such a name as well. */
      if (memchr(name.p, '\0', name.len) != NULL) {
        return 0;
      }
    }
    r->names[r->nnames++] = name;
    json_ws(r);
    if (r->p == r->end || *r->p != ':') {
      return 0;
    }
    r->p++;
    json_ws(r);
    member = json_member(r, &name, depth);
    if (member != NULL) {
      member->present = 1;
    }
    if (member != NULL && r->p < r->end && *r->p == '"') {
      if (!json_string(r, &value, &escaped)) {
        return 0;
      }
      member->string = 1;
      member->raw = value.p;
      member->raw_len = value.len;
    } else if (!json_value(r, depth)) {
      return 0;
    }
    json_ws(r);
    if (r->p == r->end) {
      return 0;
    }
    if (*r->p == '}') {
      break;
    }
    if (*r->p != ',') {
      return 0;
    }
    r->p++;
    json_ws(r);
  }
  r->p++;
  if (!names_unique(r->names + first, r->nnames - first)) {
    return 0;
  }
  r->nnames = first;
  r->decoded = decoded;
  return 1;
}

static int json_array(json_reader *r, int depth)
{
  r->p++;
  json_ws(r);
  if (r->p < r->end && *r->p == ']') {
    r->p++;
    return 1;
  }
  for (;;) {
    if (!json_value(r, depth)) {
      return 0;
    }
    json_ws(r);
    if (r->p == r->end) {
      return 0;
    }
    if (*r->p == ']') {
      r->p++;
      return 1;
    }
    if (*r->p != ',') {
      return 0;
    }
    r->p++;
    json_ws(r);
  }
}

/* The value at r->p; depth is the number of arrays and objects around it,
 * which bounds the recursion. */
static int json_value(json_reader *r, int depth)
{
  json_name raw;
  int escaped;

  if (r->p == r->end) {
    return 0;
  }
  switch (*r->p) {
  case '{':
    return depth < SIG_JSON_MAX_DEPTH && json_object(r, depth + 1);
  case '[':
    return depth < SIG_JSON_MAX_DEPTH && json_array(r, depth + 1);
  case '"':
    return json_string(r, &raw, &escaped);
  case 't':
    return json_literal(r, "true");
  case 'f':
    return json_literal(r, "false");
  case 'n':
    return json_literal(r, "null");
  default:
    return json_number(r);
  }
}

int sig_json_check(const unsigned char *text, size_t len, void *scratch, sig_json_member *members, size_t nmembers)
{
  json_reader r;
  size_t i;

  r.p = text;
  r.end = text + len;
  r.names = scratch;
  r.nnames = 0;
  r.decoded = (unsigned char *)(r.names + json_max_names(len));
  r.members = members;
  r.nmembers = nmembers;
  for (i = 0; i < nmembers; i++) {
    members[i].present = 0;
    members[i].string = 0;
    members[i].raw = NULL;
    members[i].raw_len = 0;
  }

  json_ws(&r);
  if (r.p == r.end || *r.p != '{' || !json_value(&r, 0)) {
    return 0;
  }
  json_ws(&r);
  return r.p == r.end;
}
