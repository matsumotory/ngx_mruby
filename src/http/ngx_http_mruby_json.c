/*
// ngx_http_mruby_json.c - ngx_mruby mruby module
//
// See Copyright Notice in ngx_http_mruby_module.c
*/

#include "ngx_http_mruby_json.h"

#include "ngx_http_mruby_core.h"
#include "ngx_http_mruby_module.h"

#include <mruby/array.h>
#include <mruby/class.h>
#include <mruby/hash.h>
#include <mruby/numeric.h>
#include <mruby/string.h>

#include <math.h>
#include <stdint.h>

/*
 * Nginx::Request#body_json(*path) returns one value of the JSON request body
 * (docs/proposals/archive/json-body-read.md has the design, and
 * docs/class_and_method/README.md the specification).
 *
 * The reader below walks the bytes of the body where nginx keeps them: the
 * memory buffers of r->request_body->bufs, or the temporary file that nginx
 * wrote when the body did not fit in client_body_buffer_size, which it reads
 * NGX_MRB_JSON_FILE_CHUNK bytes at a time with ngx_read_file (pread), as
 * nginx's proxy module reads the same file when it sends the body upstream.
 * It never copies the body into one buffer, and it makes Ruby objects only
 * for the value that it returns.
 *
 * The first call of a request checks the whole body: it must be one JSON
 * text in UTF-8 (RFC 8259), at most NGX_MRB_JSON_MAX_DEPTH arrays and objects
 * deep. If the top-level value is an object, the same pass records the
 * offset of the value of each member and how many times each name appears
 * (the index, in the request's module context). A later call of the same
 * request reads only the member that its path starts with.
 *
 * A name that the path takes appears at most once in its object, otherwise
 * the method raises Nginx::JSONError instead of choosing one of the values:
 * receivers of JSON disagree on repeated names, and a proxy that read the
 * first "model" could approve one model while the upstream serves another.
 * Names are compared after their escapes are decoded, so "mod\u0065l" and
 * "model" are the same name. With reject_case_variants: true, a name that
 * differs from a name of the path only in case raises as well, for a receiver
 * that takes "Model" for "model".
 *
 * Nothing here recurses on the C stack except the building of the Ruby value
 * of an array or an object, which the check of the whole body bounds to
 * NGX_MRB_JSON_MAX_DEPTH levels first.
 */

// Arrays and objects that may enclose a value, as JSON.parse of CRuby allows
// by default (max_nesting)
#define NGX_MRB_JSON_MAX_DEPTH 100
// The same for a value that json_member? only checks: an answer can have a
// value of the request, of up to NGX_MRB_JSON_MAX_DEPTH, inside others
#define NGX_MRB_JSON_SCAN_DEPTH 200
// Elements of a path
#define NGX_MRB_JSON_MAX_PATH 32
// Names of body_json_members: the marks that Nginx::MCP::Pin takes for a tool
#define NGX_MRB_JSON_MAX_NAMES 64
// Top-level members that the index records, and the longest name it records;
// a body with more members, or a path whose first name is longer while the
// body has a longer name, is read from the start
#define NGX_MRB_JSON_INDEX_MEMBERS 64
#define NGX_MRB_JSON_INDEX_KEY_MAX 256
// The longest number that the method returns, in bytes
#define NGX_MRB_JSON_NUMBER_MAX 1024
// The values, names of objects included, that a call makes for the value that
// it returns, unless max_values: gives another number. A value and what
// separates it from the next one take two bytes or more, so a text of 1 MiB,
// the default of client_max_body_size and of the max_size of an event filter
// and a body reader, never has more
#define NGX_MRB_JSON_MAX_VALUES 524288
// Bytes of the temporary file read at a time
#define NGX_MRB_JSON_FILE_CHUNK 65536

typedef struct {
  u_char *name;
  size_t len;
  // the offset of the member's value in the body
  off_t value;
  ngx_uint_t count;
} ngx_mrb_json_member_t;

typedef struct ngx_http_mrb_json_index_s {
  // the body it was made from: a module context that an internal redirect
  // kept is not reused for another body
  ngx_http_request_body_t *rb;
  ngx_chain_t *bufs;
  // the first error in the body, or NULL; then nothing else is valid
  const char *error;
  off_t error_offset;
  // the error is a limit of the method, not invalid JSON
  unsigned error_limit : 1;
  // the offset of the top-level value
  off_t top;
  // the buffer for reads of the temporary file, kept for the next call
  u_char *chunk;
  // the buffer for the token of a number that the method returns, kept for
  // the next call
  u_char *number;
  ngx_uint_t nmembers;
  unsigned object : 1;
  // every top-level member is in members, or counted in long_names
  unsigned complete : 1;
  // a top-level name is longer than NGX_MRB_JSON_INDEX_KEY_MAX
  unsigned long_names : 1;
  ngx_mrb_json_member_t members[NGX_MRB_JSON_INDEX_MEMBERS];
  // the index of the data of the events of a response
  // (Nginx::Filter::Event#json), which is checked again for each event: the
  // buffers of the names of its members, NGX_MRB_JSON_INDEX_KEY_MAX bytes
  // each, kept for the next event, so that the names of a stream's events
  // do not take new memory from the request pool for each event
  u_char **names;
} ngx_http_mrb_json_index_t;

typedef struct {
  ngx_http_request_t *r;
  ngx_chain_t *bufs;
  // the link of the chain that the window belongs to, and the offset in the
  // body of its first byte
  ngx_chain_t *cl;
  off_t link_base;
  // the next position of the file of cl to read
  off_t file_pos;
  // the window: bytes of a memory buffer or of chunk; base is the offset in
  // the body of start
  u_char *start;
  u_char *p;
  u_char *end;
  off_t base;
  u_char *chunk;
  // the token of a number that the method returns
  u_char *number;
  const char *error;
  off_t error_offset;
  ngx_err_t err;
  unsigned io_error : 1;
  // the error is a repeated name of the path
  unsigned repeated : 1;
  // the error is a limit of the method on valid JSON (ngx_mrb_json_limit_at)
  unsigned limit : 1;
  // the text is the data of an event, not the request body (for messages)
  unsigned event : 1;
  // it reads a response body (Nginx::Filter::Body#json), for the messages
  unsigned response : 1;
  // a name that differs from a name of the path only in case is an error
  // (reject_case_variants: true)
  unsigned strict : 1;
  // the error is such a name
  unsigned variant : 1;
  // a number that a Float cannot hold is an error (Nginx.read_json)
  unsigned finite : 1;
  // the arrays and objects that may enclose a value that is only checked
  ngx_uint_t max_depth;
  // the Ruby values, names of objects included, that the call may still make
  mrb_int values_left;
} ngx_mrb_json_reader_t;

/*
 * Where a decoded string goes: compared with target, its first store_cap bytes
 * stored in store, or appended to the Ruby String str. len counts every
 * decoded byte.
 */
typedef struct {
  mrb_state *mrb;
  const u_char *target;
  size_t target_len;
  u_char *store;
  size_t store_cap;
  mrb_value str;
  size_t len;
  unsigned differ : 1;
  unsigned ruby : 1;
} ngx_mrb_json_sink_t;

typedef struct {
  const u_char *name;
  size_t len;
  mrb_int index;
  unsigned is_index : 1;
} ngx_mrb_json_path_t;

// The keyword arguments of the method
typedef struct {
  // reject_case_variants:
  ngx_flag_t strict;
  // max_values:
  mrb_int max_values;
} ngx_mrb_json_options_t;

// The bytes that a string holds as they are: not a control character, '"',
// '\\' or a byte of a UTF-8 sequence, which is checked
// clang-format off
static const u_char ngx_mrb_json_plain[256] = {
    /* 00 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* 10 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* 20 */ 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 30 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 40 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 50 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
    /* 60 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 70 */ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    /* 80 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* 90 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* a0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* b0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* c0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* d0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* e0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    /* f0 */ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
// clang-format on

#define NGX_MRB_JSON_ONES 0x0101010101010101ULL
#define NGX_MRB_JSON_HIGH 0x8080808080808080ULL

/*
 * Whether one of the 8 bytes of v is not plain: a byte below 0x20, '"', '\\'
 * or a byte from 0x80. The first three are the zero bytes of v - 0x20..,
 * v ^ '"'.. and v ^ '\\'..; the test of a zero byte is exact for whether
 * there is one, which is all that the loop needs.
 */
static ngx_inline uint64_t ngx_mrb_json_special8(uint64_t v)
{
  uint64_t quote = v ^ (NGX_MRB_JSON_ONES * '"');
  uint64_t backslash = v ^ (NGX_MRB_JSON_ONES * '\\');

  return (((v - NGX_MRB_JSON_ONES * 0x20) & ~v) | ((quote - NGX_MRB_JSON_ONES) & ~quote) |
          ((backslash - NGX_MRB_JSON_ONES) & ~backslash) | v) &
         NGX_MRB_JSON_HIGH;
}

// The first byte from p to end that is not plain, or end
static ngx_inline u_char *ngx_mrb_json_plain_run(u_char *p, u_char *end)
{
  uint64_t v;

  while (end - p >= 8) {
    ngx_memcpy(&v, p, 8);
    if (ngx_mrb_json_special8(v)) {
      break;
    }
    p += 8;
  }
  while (p < end && ngx_mrb_json_plain[*p]) {
    p++;
  }
  return p;
}

/* The reader */

static off_t ngx_mrb_json_link_size(ngx_buf_t *b)
{
  if (ngx_buf_in_memory(b)) {
    return b->last - b->pos;
  }
  if (b->in_file) {
    return b->file_last - b->file_pos;
  }
  return 0;
}

static ngx_inline off_t ngx_mrb_json_offset(ngx_mrb_json_reader_t *rd)
{
  return rd->base + (rd->p - rd->start);
}

// Makes the window the bytes of cl from offset off of the body; for a file,
// the window is empty and the next fill reads from there.
static void ngx_mrb_json_enter(ngx_mrb_json_reader_t *rd, off_t off)
{
  ngx_buf_t *b = rd->cl->buf;

  if (ngx_buf_in_memory(b)) {
    rd->start = b->pos;
    rd->p = b->pos + (off - rd->link_base);
    rd->end = b->last;
    rd->base = rd->link_base;
  } else {
    rd->start = rd->p = rd->end = NULL;
    rd->base = off;
    rd->file_pos = b->in_file ? b->file_pos + (off - rd->link_base) : 0;
  }
}

/*
 * Makes the window the next bytes of the body. Returns NGX_OK, NGX_DONE at
 * the end of the body, or NGX_ERROR when the file cannot be read.
 */
static ngx_int_t ngx_mrb_json_fill(ngx_mrb_json_reader_t *rd)
{
  ngx_buf_t *b;
  ssize_t n;
  size_t size;

  while (rd->cl != NULL) {
    b = rd->cl->buf;
    if (!ngx_buf_in_memory(b) && b->in_file && rd->file_pos < b->file_last) {
      if (rd->chunk == NULL) {
        rd->chunk = ngx_pnalloc(rd->r->pool, NGX_MRB_JSON_FILE_CHUNK);
        if (rd->chunk == NULL) {
          rd->io_error = 1;
          rd->err = 0;
          return NGX_ERROR;
        }
      }
      size = (size_t)ngx_min((off_t)NGX_MRB_JSON_FILE_CHUNK, b->file_last - rd->file_pos);
      n = ngx_read_file(b->file, rd->chunk, size, rd->file_pos);
      if (n == NGX_ERROR || n == 0) {
        // n == 0: the file is shorter than nginx said
        rd->io_error = 1;
        rd->err = n == 0 ? 0 : ngx_errno;
        return NGX_ERROR;
      }
      rd->base = rd->link_base + (rd->file_pos - b->file_pos);
      rd->start = rd->p = rd->chunk;
      rd->end = rd->chunk + n;
      rd->file_pos += n;
      return NGX_OK;
    }
    // the window has the rest of a memory buffer, or the file is read
    rd->link_base += ngx_mrb_json_link_size(b);
    rd->cl = rd->cl->next;
    if (rd->cl == NULL) {
      break;
    }
    ngx_mrb_json_enter(rd, rd->link_base);
    if (rd->p < rd->end) {
      return NGX_OK;
    }
  }
  rd->start = rd->p = rd->end = NULL;
  rd->base = rd->link_base;
  return NGX_DONE;
}

// Moves to offset off of the body.
static void ngx_mrb_json_seek(ngx_mrb_json_reader_t *rd, off_t off)
{
  off_t size;

  if (rd->start != NULL && off >= rd->base && off < rd->base + (rd->end - rd->start)) {
    rd->p = rd->start + (off - rd->base);
    return;
  }
  rd->link_base = 0;
  for (rd->cl = rd->bufs; rd->cl != NULL; rd->cl = rd->cl->next) {
    size = ngx_mrb_json_link_size(rd->cl->buf);
    if (off < rd->link_base + size) {
      ngx_mrb_json_enter(rd, off);
      return;
    }
    rd->link_base += size;
  }
  rd->start = rd->p = rd->end = NULL;
  rd->base = rd->link_base;
}

static void ngx_mrb_json_reader_init(ngx_mrb_json_reader_t *rd, ngx_http_request_t *r, ngx_chain_t *bufs, u_char *chunk)
{
  ngx_memzero(rd, sizeof(*rd));
  rd->r = r;
  rd->bufs = bufs;
  rd->chunk = chunk;
  rd->max_depth = NGX_MRB_JSON_MAX_DEPTH;
  rd->values_left = NGX_MRB_JSON_MAX_VALUES;
  ngx_mrb_json_seek(rd, 0);
}

// The byte at the reader, or -1 at the end of the body or on a read error
static ngx_inline int ngx_mrb_json_peek(ngx_mrb_json_reader_t *rd)
{
  if (rd->p == rd->end && ngx_mrb_json_fill(rd) != NGX_OK) {
    return -1;
  }
  return *rd->p;
}

// The first byte that is not white space, or -1
static ngx_inline int ngx_mrb_json_ws(ngx_mrb_json_reader_t *rd)
{
  u_char c;

  for (;;) {
    if (rd->p == rd->end && ngx_mrb_json_fill(rd) != NGX_OK) {
      return -1;
    }
    c = *rd->p;
    if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
      return c;
    }
    rd->p++;
  }
}

static ngx_int_t ngx_mrb_json_fail_at(ngx_mrb_json_reader_t *rd, off_t off, const char *message)
{
  if (rd->error == NULL && !rd->io_error) {
    rd->error = message;
    rd->error_offset = off;
  }
  return NGX_ERROR;
}

/*
 * Valid JSON that the method cannot return or decode: a long number, a
 * repeated name in a returned object, a lone surrogate escape.
 */
static ngx_int_t ngx_mrb_json_limit_at(ngx_mrb_json_reader_t *rd, off_t off, const char *message)
{
  if (rd->error == NULL && !rd->io_error) {
    rd->limit = 1;
  }
  return ngx_mrb_json_fail_at(rd, off, message);
}

static ngx_int_t ngx_mrb_json_fail(ngx_mrb_json_reader_t *rd, const char *message)
{
  return ngx_mrb_json_fail_at(rd, ngx_mrb_json_offset(rd), message);
}

// For a byte that is not there: the end of the body, or a read error
static ngx_int_t ngx_mrb_json_fail_end(ngx_mrb_json_reader_t *rd)
{
  return ngx_mrb_json_fail(rd, rd->event ? "unexpected end of the event data" : "unexpected end of the body");
}

/* Tokens */

static ngx_inline void ngx_mrb_json_emit(ngx_mrb_json_sink_t *s, const u_char *data, size_t n)
{
  if (s == NULL || n == 0) {
    return;
  }
  if (s->target != NULL && !s->differ) {
    if (s->len + n > s->target_len || ngx_memcmp(s->target + s->len, data, n) != 0) {
      s->differ = 1;
    }
  }
  if (s->store != NULL && s->len < s->store_cap) {
    ngx_memcpy(s->store + s->len, data, ngx_min(n, s->store_cap - s->len));
  }
  if (s->ruby) {
    mrb_str_cat(s->mrb, s->str, (const char *)data, n);
  }
  s->len += n;
}

// The four hex digits of a \u escape, or -1
static ngx_int_t ngx_mrb_json_hex4(ngx_mrb_json_reader_t *rd)
{
  ngx_int_t i, v = 0;
  int c;

  for (i = 0; i < 4; i++) {
    c = ngx_mrb_json_peek(rd);
    if (c >= '0' && c <= '9') {
      v = v * 16 + (c - '0');
    } else if (c >= 'a' && c <= 'f') {
      v = v * 16 + (c - 'a' + 10);
    } else if (c >= 'A' && c <= 'F') {
      v = v * 16 + (c - 'A' + 10);
    } else {
      return -1;
    }
    rd->p++;
  }
  return v;
}

/*
 * An escape, after its '\\'. A \u escape of a surrogate needs the other half
 * of its pair when the string is decoded (sink): UTF-8 has no form for a
 * lone surrogate. A string that is only checked may have one, as RFC 8259
 * allows.
 */
static ngx_int_t ngx_mrb_json_escape(ngx_mrb_json_reader_t *rd, ngx_mrb_json_sink_t *s, off_t off)
{
  u_char out[4];
  ngx_int_t cp, low;
  int c;

  c = ngx_mrb_json_peek(rd);
  if (c < 0) {
    return ngx_mrb_json_fail_end(rd);
  }
  rd->p++;
  switch (c) {
  case '"':
  case '\\':
  case '/':
    out[0] = (u_char)c;
    break;
  case 'b':
    out[0] = '\b';
    break;
  case 'f':
    out[0] = '\f';
    break;
  case 'n':
    out[0] = '\n';
    break;
  case 'r':
    out[0] = '\r';
    break;
  case 't':
    out[0] = '\t';
    break;
  case 'u':
    cp = ngx_mrb_json_hex4(rd);
    if (cp < 0) {
      return ngx_mrb_json_fail_at(rd, off, "an invalid \\u escape in a string");
    }
    if (s == NULL) {
      return NGX_OK;
    }
    if (cp >= 0xdc00 && cp <= 0xdfff) {
      return ngx_mrb_json_limit_at(rd, off, "a lone surrogate escape in a string");
    }
    if (cp >= 0xd800 && cp <= 0xdbff) {
      if (ngx_mrb_json_peek(rd) != '\\') {
        return ngx_mrb_json_limit_at(rd, off, "a lone surrogate escape in a string");
      }
      rd->p++;
      if (ngx_mrb_json_peek(rd) != 'u') {
        return ngx_mrb_json_limit_at(rd, off, "a lone surrogate escape in a string");
      }
      rd->p++;
      low = ngx_mrb_json_hex4(rd);
      if (low < 0) {
        return ngx_mrb_json_fail_at(rd, off, "an invalid \\u escape in a string");
      }
      if (low < 0xdc00 || low > 0xdfff) {
        return ngx_mrb_json_limit_at(rd, off, "a lone surrogate escape in a string");
      }
      cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
    }
    if (cp < 0x80) {
      out[0] = (u_char)cp;
      ngx_mrb_json_emit(s, out, 1);
    } else if (cp < 0x800) {
      out[0] = (u_char)(0xc0 | (cp >> 6));
      out[1] = (u_char)(0x80 | (cp & 0x3f));
      ngx_mrb_json_emit(s, out, 2);
    } else if (cp < 0x10000) {
      out[0] = (u_char)(0xe0 | (cp >> 12));
      out[1] = (u_char)(0x80 | ((cp >> 6) & 0x3f));
      out[2] = (u_char)(0x80 | (cp & 0x3f));
      ngx_mrb_json_emit(s, out, 3);
    } else {
      out[0] = (u_char)(0xf0 | (cp >> 18));
      out[1] = (u_char)(0x80 | ((cp >> 12) & 0x3f));
      out[2] = (u_char)(0x80 | ((cp >> 6) & 0x3f));
      out[3] = (u_char)(0x80 | (cp & 0x3f));
      ngx_mrb_json_emit(s, out, 4);
    }
    return NGX_OK;
  default:
    return ngx_mrb_json_fail_at(rd, off, "an invalid escape in a string");
  }
  ngx_mrb_json_emit(s, out, 1);
  return NGX_OK;
}

/*
 * A UTF-8 sequence of 2 to 4 bytes at the reader (RFC 3629, section 4): no
 * overlong form, no surrogate, nothing above U+10FFFF.
 */
static ngx_int_t ngx_mrb_json_utf8(ngx_mrb_json_reader_t *rd, ngx_mrb_json_sink_t *s)
{
  u_char out[4];
  ngx_uint_t i, n;
  u_char lo = 0x80, hi = 0xbf;
  off_t off = ngx_mrb_json_offset(rd);
  int c = *rd->p;

  if (c < 0xc2) {
    return ngx_mrb_json_fail_at(rd, off, "invalid UTF-8 in a string");
  } else if (c <= 0xdf) {
    n = 1;
  } else if (c == 0xe0) {
    n = 2;
    lo = 0xa0;
  } else if (c == 0xed) {
    n = 2;
    hi = 0x9f;
  } else if (c <= 0xef) {
    n = 2;
  } else if (c == 0xf0) {
    n = 3;
    lo = 0x90;
  } else if (c <= 0xf3) {
    n = 3;
  } else if (c == 0xf4) {
    n = 3;
    hi = 0x8f;
  } else {
    return ngx_mrb_json_fail_at(rd, off, "invalid UTF-8 in a string");
  }
  out[0] = (u_char)c;
  rd->p++;
  for (i = 1; i <= n; i++) {
    c = ngx_mrb_json_peek(rd);
    if (c < 0) {
      return ngx_mrb_json_fail_end(rd);
    }
    if (c < lo || c > hi) {
      return ngx_mrb_json_fail_at(rd, off, "invalid UTF-8 in a string");
    }
    lo = 0x80;
    hi = 0xbf;
    out[i] = (u_char)c;
    rd->p++;
  }
  ngx_mrb_json_emit(s, out, n + 1);
  return NGX_OK;
}

// A string, after its '"'. With a sink, its decoded bytes go there.
static ngx_int_t ngx_mrb_json_string(ngx_mrb_json_reader_t *rd, ngx_mrb_json_sink_t *s)
{
  u_char *run;
  u_char c;

  for (;;) {
    if (rd->p == rd->end && ngx_mrb_json_fill(rd) != NGX_OK) {
      return ngx_mrb_json_fail_end(rd);
    }
    run = rd->p;
    rd->p = ngx_mrb_json_plain_run(rd->p, rd->end);
    ngx_mrb_json_emit(s, run, rd->p - run);
    if (rd->p == rd->end) {
      continue;
    }
    c = *rd->p;
    if (c == '"') {
      rd->p++;
      return NGX_OK;
    }
    if (c == '\\') {
      off_t off = ngx_mrb_json_offset(rd);
      rd->p++;
      if (ngx_mrb_json_escape(rd, s, off) != NGX_OK) {
        return NGX_ERROR;
      }
    } else if (c < 0x20) {
      return ngx_mrb_json_fail(rd, "a control character in a string");
    } else if (ngx_mrb_json_utf8(rd, s) != NGX_OK) {
      return NGX_ERROR;
    }
  }
}

/*
 * A number (RFC 8259, section 6). With buf, its bytes go there, at most
 * NGX_MRB_JSON_NUMBER_MAX; *integer says whether it has no fraction and no
 * exponent.
 */
static ngx_int_t ngx_mrb_json_number(ngx_mrb_json_reader_t *rd, u_char *buf, size_t *len, ngx_flag_t *integer)
{
  off_t off = ngx_mrb_json_offset(rd);
  size_t n = 0;
  ngx_uint_t digits;
  int c;

#define NGX_MRB_JSON_TAKE()                                                                                            \
  do {                                                                                                                 \
    if (buf != NULL) {                                                                                                 \
      if (n == NGX_MRB_JSON_NUMBER_MAX) {                                                                              \
        return ngx_mrb_json_limit_at(rd, off, "a number of more than 1024 bytes");                                     \
      }                                                                                                                \
      buf[n] = (u_char)c;                                                                                              \
    }                                                                                                                  \
    n++;                                                                                                               \
    rd->p++;                                                                                                           \
  } while (0)

  if (integer != NULL) {
    *integer = 1;
  }
  c = ngx_mrb_json_peek(rd);
  if (c == '-') {
    NGX_MRB_JSON_TAKE();
    c = ngx_mrb_json_peek(rd);
  }
  if (c == '0') {
    NGX_MRB_JSON_TAKE();
    c = ngx_mrb_json_peek(rd);
  } else if (c >= '1' && c <= '9') {
    while (c >= '0' && c <= '9') {
      NGX_MRB_JSON_TAKE();
      c = ngx_mrb_json_peek(rd);
    }
  } else {
    return ngx_mrb_json_fail_at(rd, off, "an invalid number");
  }
  if (c == '.') {
    NGX_MRB_JSON_TAKE();
    c = ngx_mrb_json_peek(rd);
    for (digits = 0; c >= '0' && c <= '9'; digits++) {
      NGX_MRB_JSON_TAKE();
      c = ngx_mrb_json_peek(rd);
    }
    if (digits == 0) {
      return ngx_mrb_json_fail_at(rd, off, "an invalid number");
    }
    if (integer != NULL) {
      *integer = 0;
    }
  }
  if (c == 'e' || c == 'E') {
    NGX_MRB_JSON_TAKE();
    c = ngx_mrb_json_peek(rd);
    if (c == '+' || c == '-') {
      NGX_MRB_JSON_TAKE();
      c = ngx_mrb_json_peek(rd);
    }
    for (digits = 0; c >= '0' && c <= '9'; digits++) {
      NGX_MRB_JSON_TAKE();
      c = ngx_mrb_json_peek(rd);
    }
    if (digits == 0) {
      return ngx_mrb_json_fail_at(rd, off, "an invalid number");
    }
    if (integer != NULL) {
      *integer = 0;
    }
  }
#undef NGX_MRB_JSON_TAKE

  if (rd->io_error) {
    return NGX_ERROR;
  }
  if (len != NULL) {
    *len = n;
  }
  return NGX_OK;
}

// true, false or null: the bytes of word
static ngx_int_t ngx_mrb_json_literal(ngx_mrb_json_reader_t *rd, const char *word)
{
  off_t off = ngx_mrb_json_offset(rd);

  for (; *word != '\0'; word++) {
    if (ngx_mrb_json_peek(rd) != (u_char)*word) {
      return rd->io_error ? NGX_ERROR : ngx_mrb_json_fail_at(rd, off, "an unexpected character");
    }
    rd->p++;
  }
  return NGX_OK;
}

// The value at the reader, any of the scalars, after white space
static ngx_int_t ngx_mrb_json_scalar(ngx_mrb_json_reader_t *rd, int c)
{
  switch (c) {
  case '"':
    rd->p++;
    return ngx_mrb_json_string(rd, NULL);
  case 't':
    return ngx_mrb_json_literal(rd, "true");
  case 'f':
    return ngx_mrb_json_literal(rd, "false");
  case 'n':
    return ngx_mrb_json_literal(rd, "null");
  default:
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ngx_mrb_json_number(rd, NULL, NULL, NULL);
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

// The name of a member and its ':', from the '"' at the reader
static ngx_int_t ngx_mrb_json_name(ngx_mrb_json_reader_t *rd, int c, ngx_mrb_json_sink_t *s)
{
  if (c != '"') {
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
  rd->p++;
  if (ngx_mrb_json_string(rd, s) != NGX_OK) {
    return NGX_ERROR;
  }
  c = ngx_mrb_json_ws(rd);
  if (c != ':') {
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
  rd->p++;
  return NGX_OK;
}

/*
 * Checks the value at the reader and moves past it, without recursion: stack
 * holds whether each array or object that it opened is an object. depth is
 * the number of arrays and objects around the value.
 */
static ngx_int_t ngx_mrb_json_skip(ngx_mrb_json_reader_t *rd, ngx_uint_t depth)
{
  u_char stack[NGX_MRB_JSON_SCAN_DEPTH];
  ngx_uint_t n = 0;
  int c;

value:
  c = ngx_mrb_json_ws(rd);
  if (c == '{' || c == '[') {
    if (depth + n + 1 > rd->max_depth) {
      return ngx_mrb_json_fail(rd, "arrays and objects nested more than 100 deep");
    }
    rd->p++;
    stack[n++] = (u_char)(c == '{');
    c = ngx_mrb_json_ws(rd);
    if (c == (stack[n - 1] ? '}' : ']')) {
      rd->p++;
      n--;
      goto after;
    }
    if (stack[n - 1]) {
      if (ngx_mrb_json_name(rd, c, NULL) != NGX_OK) {
        return NGX_ERROR;
      }
    }
    goto value;
  }
  if (ngx_mrb_json_scalar(rd, c) != NGX_OK) {
    return NGX_ERROR;
  }

after:
  if (n == 0) {
    return NGX_OK;
  }
  c = ngx_mrb_json_ws(rd);
  if (c == ',') {
    rd->p++;
    if (stack[n - 1] && ngx_mrb_json_name(rd, ngx_mrb_json_ws(rd), NULL) != NGX_OK) {
      return NGX_ERROR;
    }
    goto value;
  }
  if (c == (stack[n - 1] ? '}' : ']')) {
    rd->p++;
    n--;
    goto after;
  }
  return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
}

// The next character of a name with its case removed, and *p past it: the
// ASCII letters, and the other characters of Unicode that a receiver can take
// for one of them, U+017F (s), U+212A (k), U+0130 and U+0131 (i). Other
// characters are taken byte by byte.
static ngx_uint_t ngx_mrb_json_fold(const u_char **p, const u_char *end)
{
  const u_char *c = *p;

  if (*c >= 0x80) {
    if (end - c > 1 && *c == 0xc5 && c[1] == 0xbf) {
      *p += 2;
      return 's';
    }
    if (end - c > 1 && *c == 0xc4 && (c[1] == 0xb0 || c[1] == 0xb1)) {
      *p += 2;
      return 'i';
    }
    if (end - c > 2 && *c == 0xe2 && c[1] == 0x84 && c[2] == 0xaa) {
      *p += 3;
      return 'k';
    }
  }
  (*p)++;
  return *c >= 'A' && *c <= 'Z' ? *c | 0x20 : *c;
}

ngx_flag_t ngx_mrb_json_same_name(const u_char *seen, size_t seen_len, const u_char *name, size_t len)
{
  const u_char *seen_end = seen + seen_len, *end = name + len;

  while (seen < seen_end && name < end) {
    if (ngx_mrb_json_fold(&seen, seen_end) != ngx_mrb_json_fold(&name, end)) {
      return 0;
    }
  }
  return name == end && (seen == seen_end || *seen == '\0');
}

/*
 * Whether a receiver could take the decoded name of len bytes, of which seen
 * has up to NGX_MRB_JSON_INDEX_KEY_MAX, for name; the caller has found that
 * they are not equal. A character that folds to a letter has at most 3 bytes.
 * A name that could be such a name and is too long to compare is taken for
 * one: it needs a name of more than 85 bytes.
 */
static ngx_flag_t ngx_mrb_json_variant(const u_char *seen, size_t seen_len, const u_char *name, size_t len)
{
  return ngx_mrb_json_same_name(seen, ngx_min(seen_len, NGX_MRB_JSON_INDEX_KEY_MAX), name, len) ||
         (seen_len > NGX_MRB_JSON_INDEX_KEY_MAX && seen_len <= 3 * len);
}

/*
 * The member name of the object at the reader ('{' at rd->p): *value is the
 * offset of its value. Goes on to the end of the object, so that a repeated
 * name is an error, and with rd->strict a name that differs from it only in
 * case. NGX_DECLINED when the object has no such member.
 */
static ngx_int_t ngx_mrb_json_member(ngx_mrb_json_reader_t *rd, ngx_uint_t depth, const u_char *name, size_t len,
                                     off_t *value)
{
  u_char seen[NGX_MRB_JSON_INDEX_KEY_MAX];
  ngx_mrb_json_sink_t s;
  ngx_flag_t found = 0;
  off_t name_off;
  int c;

  rd->p++;
  c = ngx_mrb_json_ws(rd);
  if (c == '}') {
    rd->p++;
    return NGX_DECLINED;
  }
  for (;;) {
    ngx_memzero(&s, sizeof(s));
    s.target = name;
    s.target_len = len;
    if (rd->strict) {
      s.store = seen;
      s.store_cap = sizeof(seen);
    }
    name_off = ngx_mrb_json_offset(rd);
    if (ngx_mrb_json_name(rd, c, &s) != NGX_OK) {
      return NGX_ERROR;
    }
    c = ngx_mrb_json_ws(rd);
    if (!s.differ && s.len == len) {
      if (found) {
        rd->repeated = 1;
        return ngx_mrb_json_fail_at(rd, name_off, "a repeated name");
      }
      found = 1;
      *value = ngx_mrb_json_offset(rd);
    } else if (rd->strict && ngx_mrb_json_variant(seen, s.len, name, len)) {
      rd->variant = 1;
      return ngx_mrb_json_fail_at(rd, name_off, "a name in another case");
    }
    if (ngx_mrb_json_skip(rd, depth + 1) != NGX_OK) {
      return NGX_ERROR;
    }
    c = ngx_mrb_json_ws(rd);
    if (c == ',') {
      rd->p++;
      c = ngx_mrb_json_ws(rd);
      continue;
    }
    if (c == '}') {
      rd->p++;
      return found ? NGX_OK : NGX_DECLINED;
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

/*
 * The members of the object at the reader ('{' at rd->p) with the n names, in
 * one pass over the object: the offset of the value of each, or -1. A
 * repeated name, and a name that differs from one of them only in case, is an
 * error, with the name in *bad.
 */
static ngx_int_t ngx_mrb_json_members(ngx_mrb_json_reader_t *rd, ngx_uint_t depth, ngx_mrb_json_path_t *names,
                                      mrb_int n, off_t *value, mrb_int *bad)
{
  u_char seen[NGX_MRB_JSON_INDEX_KEY_MAX];
  ngx_mrb_json_sink_t s;
  off_t name_off;
  mrb_int i;
  int c;

  for (i = 0; i < n; i++) {
    value[i] = -1;
  }
  rd->p++;
  c = ngx_mrb_json_ws(rd);
  if (c == '}') {
    rd->p++;
    return NGX_OK;
  }
  for (;;) {
    ngx_memzero(&s, sizeof(s));
    s.store = seen;
    s.store_cap = sizeof(seen);
    name_off = ngx_mrb_json_offset(rd);
    if (ngx_mrb_json_name(rd, c, &s) != NGX_OK) {
      return NGX_ERROR;
    }
    ngx_mrb_json_ws(rd);
    for (i = 0; i < n; i++) {
      if (s.len == names[i].len && s.len <= sizeof(seen) && ngx_memcmp(seen, names[i].name, s.len) == 0) {
        if (value[i] >= 0) {
          *bad = i;
          rd->repeated = 1;
          return ngx_mrb_json_fail_at(rd, name_off, "a repeated name");
        }
        value[i] = ngx_mrb_json_offset(rd);
      } else if (ngx_mrb_json_variant(seen, s.len, names[i].name, names[i].len)) {
        *bad = i;
        rd->variant = 1;
        return ngx_mrb_json_fail_at(rd, name_off, "a name in another case");
      }
    }
    if (ngx_mrb_json_skip(rd, depth + 1) != NGX_OK) {
      return NGX_ERROR;
    }
    c = ngx_mrb_json_ws(rd);
    if (c == ',') {
      rd->p++;
      c = ngx_mrb_json_ws(rd);
      continue;
    }
    if (c == '}') {
      rd->p++;
      return NGX_OK;
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

// The element of the array at the reader ('[' at rd->p) with the index.
static ngx_int_t ngx_mrb_json_element(ngx_mrb_json_reader_t *rd, ngx_uint_t depth, mrb_int index, off_t *value)
{
  mrb_int i;
  int c;

  rd->p++;
  c = ngx_mrb_json_ws(rd);
  if (c == ']') {
    rd->p++;
    return NGX_DECLINED;
  }
  for (i = 0;; i++) {
    if (i == index) {
      *value = ngx_mrb_json_offset(rd);
      return NGX_OK;
    }
    if (ngx_mrb_json_skip(rd, depth + 1) != NGX_OK) {
      return NGX_ERROR;
    }
    c = ngx_mrb_json_ws(rd);
    if (c == ',') {
      rd->p++;
      ngx_mrb_json_ws(rd);
      continue;
    }
    if (c == ']') {
      rd->p++;
      return NGX_DECLINED;
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

/* The index */

static void ngx_mrb_json_index_add(ngx_http_request_t *r, ngx_http_mrb_json_index_t *index, u_char *name, size_t len,
                                   off_t value)
{
  ngx_mrb_json_member_t *m;
  ngx_uint_t i;

  if (len > NGX_MRB_JSON_INDEX_KEY_MAX) {
    index->long_names = 1;
    return;
  }
  for (i = 0; i < index->nmembers; i++) {
    m = &index->members[i];
    if (m->len == len && ngx_memcmp(m->name, name, len) == 0) {
      m->count++;
      return;
    }
  }
  if (index->nmembers == NGX_MRB_JSON_INDEX_MEMBERS) {
    index->complete = 0;
    return;
  }
  m = &index->members[index->nmembers];
  if (index->names != NULL) {
    if (index->names[index->nmembers] == NULL) {
      index->names[index->nmembers] = ngx_pnalloc(r->pool, NGX_MRB_JSON_INDEX_KEY_MAX);
    }
    m->name = index->names[index->nmembers];
  } else {
    m->name = ngx_pnalloc(r->pool, len + 1);
  }
  if (m->name == NULL) {
    index->complete = 0;
    return;
  }
  ngx_memcpy(m->name, name, len);
  m->len = len;
  m->value = value;
  m->count = 1;
  index->nmembers++;
}

/*
 * The first call of a request: checks the whole body, and records its
 * top-level members when it is an object.
 */
static ngx_int_t ngx_mrb_json_index_build(ngx_mrb_json_reader_t *rd, ngx_http_mrb_json_index_t *index)
{
  u_char name[NGX_MRB_JSON_INDEX_KEY_MAX];
  ngx_mrb_json_sink_t s;
  int c;

  c = ngx_mrb_json_ws(rd);
  if (c < 0) {
    return ngx_mrb_json_fail(rd, rd->event      ? "no JSON value in the event data"
                                 : rd->response ? "no JSON value in the response body"
                                                : "no JSON value in the request body");
  }
  index->top = ngx_mrb_json_offset(rd);
  if (c != '{') {
    if (ngx_mrb_json_skip(rd, 0) != NGX_OK) {
      return NGX_ERROR;
    }
  } else {
    index->object = 1;
    index->complete = 1;
    rd->p++;
    c = ngx_mrb_json_ws(rd);
    if (c == '}') {
      rd->p++;
    } else {
      for (;;) {
        ngx_memzero(&s, sizeof(s));
        s.store = name;
        s.store_cap = sizeof(name);
        if (ngx_mrb_json_name(rd, c, &s) != NGX_OK) {
          return NGX_ERROR;
        }
        ngx_mrb_json_ws(rd);
        ngx_mrb_json_index_add(rd->r, index, name, s.len, ngx_mrb_json_offset(rd));
        if (ngx_mrb_json_skip(rd, 1) != NGX_OK) {
          return NGX_ERROR;
        }
        c = ngx_mrb_json_ws(rd);
        if (c == ',') {
          rd->p++;
          c = ngx_mrb_json_ws(rd);
          continue;
        }
        if (c == '}') {
          rd->p++;
          break;
        }
        return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
      }
    }
  }
  c = ngx_mrb_json_ws(rd);
  if (c >= 0) {
    return ngx_mrb_json_fail(rd, "data after the JSON value");
  }
  return rd->io_error ? NGX_ERROR : NGX_OK;
}

/* The Ruby value */

// Counts the value, or the name of an object, at the reader, before it is made
static ngx_inline ngx_int_t ngx_mrb_json_count(ngx_mrb_json_reader_t *rd)
{
  if (rd->values_left == 0) {
    return ngx_mrb_json_limit_at(rd, ngx_mrb_json_offset(rd), "more values than max_values");
  }
  rd->values_left--;
  return NGX_OK;
}

static ngx_int_t ngx_mrb_json_build(mrb_state *mrb, ngx_mrb_json_reader_t *rd, ngx_uint_t depth, mrb_value *out);

static ngx_int_t ngx_mrb_json_build_string(mrb_state *mrb, ngx_mrb_json_reader_t *rd, mrb_value *out)
{
  ngx_mrb_json_sink_t s;

  ngx_memzero(&s, sizeof(s));
  s.mrb = mrb;
  s.ruby = 1;
  s.str = mrb_str_new(mrb, NULL, 0);
  *out = s.str;
  return ngx_mrb_json_string(rd, &s);
}

static ngx_int_t ngx_mrb_json_build_number(mrb_state *mrb, ngx_mrb_json_reader_t *rd, mrb_value *out)
{
  u_char *number;
  ngx_flag_t integer;
  size_t len, i;
  off_t off = ngx_mrb_json_offset(rd);
  mrb_int n = 0, d;
  ngx_flag_t negative;
  mrb_value v;
  char *end;
  double f;

  if (rd->number == NULL) {
    rd->number = ngx_pnalloc(rd->r->pool, NGX_MRB_JSON_NUMBER_MAX + 1);
    if (rd->number == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
  }
  number = rd->number;
  if (ngx_mrb_json_number(rd, number, &len, &integer) != NGX_OK) {
    return NGX_ERROR;
  }
  number[len] = '\0';
  if (integer) {
    negative = number[0] == '-';
    for (i = negative; i < len; i++) {
      d = number[i] - '0';
      // n * 10 - d stays at or above MRB_INT_MIN
      if (n < (MRB_INT_MIN + d) / 10) {
        break;
      }
      n = n * 10 - d;
    }
    if (i == len && (negative || n != MRB_INT_MIN)) {
      *out = mrb_int_value(mrb, negative ? n : -n);
      return NGX_OK;
    }
    /*
     * An Integer of mruby-bigint; RangeError in a build without it. The
     * digits are checked above, so badcheck is off: with it, mruby 4.1.0
     * rejects every string that overflows into a bigint, as it looks for
     * trailing garbage from the digit where the overflow happened. The
     * digits go without the sign: for a negative string whose first 19
     * digits make MRB_INT_MIN, mruby 4.1.0 stops there and drops the digits
     * that follow ("-92233720368547758080" gives MRB_INT_MIN).
     */
    v = mrb_str_to_integer(mrb, mrb_str_new(mrb, (const char *)number + negative, len - negative), 10, FALSE);
    *out = negative ? mrb_funcall(mrb, v, "-@", 0) : v;
    return NGX_OK;
  }
  if (!mrb_read_float((const char *)number, &end, &f)) {
    // the grammar above has been checked, so this is an overflow
    f = number[0] == '-' ? -HUGE_VAL : HUGE_VAL;
  }
  if (rd->finite && isinf(f)) {
    return ngx_mrb_json_limit_at(rd, off, "a number out of the range of a Float");
  }
  *out = mrb_float_value(mrb, f);
  return NGX_OK;
}

/*
 * An array or an object: a new Array or Hash of the values. A name that
 * appears twice in an object raises, as for the path.
 */
static ngx_int_t ngx_mrb_json_build_container(mrb_state *mrb, ngx_mrb_json_reader_t *rd, ngx_uint_t depth,
                                              mrb_value *out)
{
  ngx_flag_t object = *rd->p == '{';
  mrb_value v, key = mrb_nil_value();
  off_t name_off;
  int ai, c;

  if (depth + 1 > NGX_MRB_JSON_MAX_DEPTH) {
    return ngx_mrb_json_fail(rd, "arrays and objects nested more than 100 deep");
  }
  *out = object ? mrb_hash_new(mrb) : mrb_ary_new(mrb);
  ai = mrb_gc_arena_save(mrb);
  rd->p++;
  c = ngx_mrb_json_ws(rd);
  if (c == (object ? '}' : ']')) {
    rd->p++;
    return NGX_OK;
  }
  for (;;) {
    if (object) {
      if (c != '"') {
        return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
      }
      if (ngx_mrb_json_count(rd) != NGX_OK) {
        return NGX_ERROR;
      }
      name_off = ngx_mrb_json_offset(rd);
      rd->p++;
      if (ngx_mrb_json_build_string(mrb, rd, &key) != NGX_OK) {
        return NGX_ERROR;
      }
      c = ngx_mrb_json_ws(rd);
      if (c != ':') {
        return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
      }
      rd->p++;
      if (mrb_hash_key_p(mrb, *out, key)) {
        return ngx_mrb_json_limit_at(rd, name_off, "a repeated name in an object");
      }
    }
    if (ngx_mrb_json_build(mrb, rd, depth + 1, &v) != NGX_OK) {
      return NGX_ERROR;
    }
    if (object) {
      mrb_hash_set(mrb, *out, key, v);
    } else {
      mrb_ary_push(mrb, *out, v);
    }
    mrb_gc_arena_restore(mrb, ai);
    c = ngx_mrb_json_ws(rd);
    if (c == ',') {
      rd->p++;
      c = ngx_mrb_json_ws(rd);
      continue;
    }
    if (c == (object ? '}' : ']')) {
      rd->p++;
      return NGX_OK;
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

static ngx_int_t ngx_mrb_json_build(mrb_state *mrb, ngx_mrb_json_reader_t *rd, ngx_uint_t depth, mrb_value *out)
{
  int c = ngx_mrb_json_ws(rd);

  if (ngx_mrb_json_count(rd) != NGX_OK) {
    return NGX_ERROR;
  }
  switch (c) {
  case '"':
    rd->p++;
    return ngx_mrb_json_build_string(mrb, rd, out);
  case '{':
  case '[':
    return ngx_mrb_json_build_container(mrb, rd, depth, out);
  case 't':
    *out = mrb_true_value();
    return ngx_mrb_json_literal(rd, "true");
  case 'f':
    *out = mrb_false_value();
    return ngx_mrb_json_literal(rd, "false");
  case 'n':
    *out = mrb_nil_value();
    return ngx_mrb_json_literal(rd, "null");
  default:
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ngx_mrb_json_build_number(mrb, rd, out);
    }
    return c < 0 ? ngx_mrb_json_fail_end(rd) : ngx_mrb_json_fail(rd, "an unexpected character");
  }
}

/* The method */

static ngx_mrb_json_member_t *ngx_mrb_json_index_find(ngx_http_mrb_json_index_t *index, const u_char *name, size_t len)
{
  ngx_uint_t i;

  for (i = 0; i < index->nmembers; i++) {
    if (index->members[i].len == len && ngx_memcmp(index->members[i].name, name, len) == 0) {
      return &index->members[i];
    }
  }
  return NULL;
}

// Whether the index has a name that differs from name only in case
static ngx_flag_t ngx_mrb_json_index_variant(ngx_http_mrb_json_index_t *index, const u_char *name, size_t len)
{
  ngx_mrb_json_member_t *m;
  ngx_uint_t i;

  for (i = 0; i < index->nmembers; i++) {
    m = &index->members[i];
    if ((m->len != len || ngx_memcmp(m->name, name, len) != 0) && ngx_mrb_json_same_name(m->name, m->len, name, len)) {
      return 1;
    }
  }
  return 0;
}

/*
 * Moves the reader to the value at the path of n elements; NGX_DECLINED when
 * the body has none there. NGX_ERROR with rd->error, and rd->repeated or
 * rd->variant with *repeated, the element of the path whose name appears
 * twice, or also in another case.
 */
static ngx_int_t ngx_mrb_json_locate(ngx_mrb_json_reader_t *rd, ngx_http_mrb_json_index_t *index,
                                     ngx_mrb_json_path_t *path, mrb_int n, mrb_int *repeated)
{
  ngx_mrb_json_member_t *m;
  mrb_int i = 0;
  ngx_int_t rc;
  /* set by ngx_mrb_json_element and ngx_mrb_json_member when they return NGX_OK; gcc 13 at -O cannot tell */
  off_t value = 0;
  int c;

  if (n > 0 && index->object && !path[0].is_index && index->complete &&
      ((path[0].len <= NGX_MRB_JSON_INDEX_KEY_MAX && !rd->strict) || !index->long_names)) {
    if (rd->strict && ngx_mrb_json_index_variant(index, path[0].name, path[0].len)) {
      *repeated = 0;
      rd->variant = 1;
      return NGX_ERROR;
    }
    m = path[0].len <= NGX_MRB_JSON_INDEX_KEY_MAX ? ngx_mrb_json_index_find(index, path[0].name, path[0].len) : NULL;
    if (m == NULL) {
      return NGX_DECLINED;
    }
    if (m->count > 1) {
      *repeated = 0;
      rd->repeated = 1;
      return NGX_ERROR;
    }
    ngx_mrb_json_seek(rd, m->value);
    i = 1;
  } else {
    ngx_mrb_json_seek(rd, index->top);
  }

  for (; i < n; i++) {
    c = ngx_mrb_json_ws(rd);
    if (path[i].is_index) {
      if (c != '[') {
        return rd->io_error ? NGX_ERROR : NGX_DECLINED;
      }
      rc = ngx_mrb_json_element(rd, (ngx_uint_t)i, path[i].index, &value);
    } else {
      if (c != '{') {
        return rd->io_error ? NGX_ERROR : NGX_DECLINED;
      }
      rc = ngx_mrb_json_member(rd, (ngx_uint_t)i, path[i].name, path[i].len, &value);
    }
    if (rc == NGX_DECLINED) {
      return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
      *repeated = i;
      return NGX_ERROR;
    }
    ngx_mrb_json_seek(rd, value);
  }
  return NGX_OK;
}

// The value at the path, in *out (nil when the body has none there)
static ngx_int_t ngx_mrb_json_resolve(mrb_state *mrb, ngx_mrb_json_reader_t *rd, ngx_http_mrb_json_index_t *index,
                                      ngx_mrb_json_path_t *path, mrb_int n, mrb_value *out, mrb_int *repeated)
{
  ngx_int_t rc = ngx_mrb_json_locate(rd, index, path, n, repeated);

  *out = mrb_nil_value();
  if (rc != NGX_OK) {
    return rc == NGX_DECLINED ? NGX_OK : NGX_ERROR;
  }
  return ngx_mrb_json_build(mrb, rd, (ngx_uint_t)n, out);
}

static struct RClass *ngx_mrb_json_error_class(mrb_state *mrb)
{
  return mrb_class_get_under(mrb, mrb_class_get(mrb, "Nginx"), "JSONError");
}

/*
 * What a call reads, for the messages: Nginx::Request#body_json reads the
 * request body, Nginx::Filter::Event#json the data of an event and
 * Nginx::Filter::Body#json the body that a body reader kept.
 */
typedef struct {
  // the method, for the messages of its arguments
  const char *method;
  // "body_json cannot return the value"
  const char *limit;
  // "the request body is not valid JSON"
  const char *invalid;
  // "a repeated name in the request body"
  const char *repeated;
} ngx_mrb_json_what_t;

static const ngx_mrb_json_what_t ngx_mrb_json_body = {"Nginx::Request#body_json", "body_json cannot return the value",
                                                      "the request body is not valid JSON",
                                                      "a repeated name in the request body"};

static const ngx_mrb_json_what_t ngx_mrb_json_event = {"Nginx::Filter::Event#json", "json cannot return the value",
                                                       "the event data is not valid JSON",
                                                       "a repeated name in the event data"};

static const ngx_mrb_json_what_t ngx_mrb_json_response = {"Nginx::Filter::Body#json", "json cannot return the value",
                                                          "the response body is not valid JSON",
                                                          "a repeated name in the response body"};

static const ngx_mrb_json_what_t ngx_mrb_json_text = {"Nginx.read_json", "read_json cannot return the value",
                                                      "the text is not valid JSON", "a repeated name in the text"};

static mrb_noreturn void ngx_mrb_json_raise_error(mrb_state *mrb, const ngx_mrb_json_what_t *what, const char *error,
                                                  off_t offset, ngx_flag_t limit)
{
  mrb_raisef(mrb, ngx_mrb_json_error_class(mrb), "%s: %s at byte %i", limit ? what->limit : what->invalid, error,
             (mrb_int)offset);
}

static mrb_noreturn void ngx_mrb_json_raise_read(mrb_state *mrb, ngx_mrb_json_reader_t *rd)
{
  if (rd->err != 0) {
    mrb_raisef(mrb, E_RUNTIME_ERROR, "Nginx::Request#body_json: failed to read the request body (errno %d)",
               (int)rd->err);
  }
  mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Request#body_json: failed to read the request body");
}

static ngx_http_mrb_json_index_t *ngx_mrb_json_index_get(mrb_state *mrb, ngx_http_request_t *r)
{
  ngx_http_request_body_t *rb = r->request_body;
  ngx_http_mruby_ctx_t *ctx;
  ngx_http_mrb_json_index_t *index;
  ngx_mrb_json_reader_t rd;

  if (rb == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR,
              "Nginx::Request#body_json: the request body has not been read (mruby_enable_read_request_body on "
              "reads it)");
  }
  if (!rb->last_saved && (rb->rest > 0 || r->headers_in.chunked)) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "Nginx::Request#body_json: the request body is not complete");
  }

  ctx = ngx_mrb_http_get_module_ctx(mrb, r);
  index = ctx->json_index;
  if (index != NULL && index->rb == rb && index->bufs == rb->bufs) {
    return index;
  }

  index = ngx_pcalloc(r->pool, sizeof(ngx_http_mrb_json_index_t));
  if (index == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
  }
  index->rb = rb;
  index->bufs = rb->bufs;
  ngx_mrb_json_reader_init(&rd, r, rb->bufs, NULL);
  if (ngx_mrb_json_index_build(&rd, index) != NGX_OK) {
    if (rd.io_error) {
      // not kept: the next call reads the body again
      ngx_mrb_json_raise_read(mrb, &rd);
    }
    index->error = rd.error;
    index->error_offset = rd.error_offset;
    index->error_limit = rd.limit;
  }
  index->chunk = rd.chunk;
  ctx->json_index = index;
  return index;
}

// One of the keyword arguments of the method
static int ngx_mrb_json_option(mrb_state *mrb, mrb_value key, mrb_value value, void *data)
{
  ngx_mrb_json_options_t *options = data;
  const char *name;
  mrb_int len = 0;

  name = mrb_symbol_p(key) ? mrb_sym_name_len(mrb, mrb_symbol(key), &len) : NULL;
  if (name != NULL && len == sizeof("reject_case_variants") - 1 &&
      ngx_memcmp(name, "reject_case_variants", sizeof("reject_case_variants") - 1) == 0) {
    options->strict = mrb_test(value);
  } else if (name != NULL && len == sizeof("max_values") - 1 &&
             ngx_memcmp(name, "max_values", sizeof("max_values") - 1) == 0) {
    if (!mrb_integer_p(value)) {
      mrb_raisef(mrb, E_TYPE_ERROR, "max_values is an Integer, not %T", value);
    }
    if (mrb_integer(value) < 1) {
      mrb_raisef(mrb, E_ARGUMENT_ERROR, "max_values is 1 or more, not %v", value);
    }
    options->max_values = mrb_integer(value);
  } else {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "unknown keyword: %v", key);
  }
  return 0;
}

/*
 * The path of the arguments of the method in path (at most
 * NGX_MRB_JSON_MAX_PATH elements), and its keyword arguments in *options;
 * returns the number of the elements.
 */
static mrb_int ngx_mrb_json_path_args(mrb_state *mrb, const ngx_mrb_json_what_t *what, ngx_mrb_json_path_t *path,
                                      ngx_mrb_json_options_t *options)
{
  const mrb_value *argv;
  mrb_int argc, i;
  mrb_int len;

  options->strict = 0;
  options->max_values = NGX_MRB_JSON_MAX_VALUES;
  if (mrb->c->ci->kw) {
    // the keyword arguments come as a Hash after the others
    mrb_get_args(mrb, "*", &argv, &argc);
    if (argc > 0 && mrb_hash_p(argv[argc - 1])) {
      mrb_hash_foreach(mrb, mrb_hash_ptr(argv[argc - 1]), ngx_mrb_json_option, options);
      argc--;
    }
  } else {
    argc = mrb_get_argc(mrb);
    argv = mrb_get_argv(mrb);
  }
  if (argc < 1 || argc > NGX_MRB_JSON_MAX_PATH) {
    mrb_argnum_error(mrb, argc, 1, NGX_MRB_JSON_MAX_PATH);
  }
  for (i = 0; i < argc; i++) {
    ngx_memzero(&path[i], sizeof(ngx_mrb_json_path_t));
    if (mrb_string_p(argv[i])) {
      path[i].name = (const u_char *)RSTRING_PTR(argv[i]);
      path[i].len = RSTRING_LEN(argv[i]);
    } else if (mrb_symbol_p(argv[i])) {
      path[i].name = (const u_char *)mrb_sym_name_len(mrb, mrb_symbol(argv[i]), &len);
      path[i].len = (size_t)len;
    } else if (mrb_integer_p(argv[i])) {
      if (mrb_integer(argv[i]) < 0) {
        mrb_raisef(mrb, E_ARGUMENT_ERROR, "%s: an index of the path is 0 or more, not %v", what->method, argv[i]);
      }
      path[i].is_index = 1;
      path[i].index = mrb_integer(argv[i]);
    } else {
      mrb_raisef(mrb, E_TYPE_ERROR, "%s: an element of the path is a String, a Symbol or an Integer, not %T",
                 what->method, argv[i]);
    }
  }
  return argc;
}

// Raises the error of the reader; name is the name that rd->repeated and
// rd->variant are about.
static mrb_noreturn void ngx_mrb_json_raise(mrb_state *mrb, const ngx_mrb_json_what_t *what, ngx_mrb_json_reader_t *rd,
                                            ngx_mrb_json_path_t *name)
{
  if (rd->io_error) {
    ngx_mrb_json_raise_read(mrb, rd);
  }
  if (rd->repeated) {
    if (name->is_index) {
      // not reached: a repeated name is that of an object
      mrb_raise(mrb, ngx_mrb_json_error_class(mrb), what->repeated);
    }
    mrb_raisef(mrb, ngx_mrb_json_error_class(mrb), "the name \"%l\" appears more than once in its object",
               (const char *)name->name, name->len);
  }
  if (rd->variant) {
    mrb_raisef(mrb, ngx_mrb_json_error_class(mrb), "the name \"%l\" appears in another case in its object",
               (const char *)name->name, name->len);
  }
  ngx_mrb_json_raise_error(mrb, what, rd->error, rd->error_offset, rd->limit);
}

/*
 * The value at the path of argc elements in the text of bufs, which index
 * has checked; raises its error, the error of the read, or the name of the
 * path that is repeated or, with options->strict, that another name differs
 * from only in case.
 */
static mrb_value ngx_mrb_json_value(mrb_state *mrb, const ngx_mrb_json_what_t *what, ngx_http_request_t *r,
                                    ngx_chain_t *bufs, ngx_http_mrb_json_index_t *index, ngx_mrb_json_path_t *path,
                                    mrb_int argc, const ngx_mrb_json_options_t *options)
{
  ngx_mrb_json_reader_t rd;
  mrb_int repeated = 0;
  mrb_value out;

  if (index->error != NULL) {
    ngx_mrb_json_raise_error(mrb, what, index->error, index->error_offset, index->error_limit);
  }

  ngx_mrb_json_reader_init(&rd, r, bufs, index->chunk);
  rd.number = index->number;
  rd.event = what == &ngx_mrb_json_event;
  rd.response = what == &ngx_mrb_json_response;
  rd.strict = options->strict != 0;
  rd.values_left = options->max_values;
  if (ngx_mrb_json_resolve(mrb, &rd, index, path, argc, &out, &repeated) != NGX_OK) {
    index->chunk = rd.chunk;
    index->number = rd.number;
    ngx_mrb_json_raise(mrb, what, &rd, &path[repeated]);
  }
  index->chunk = rd.chunk;
  index->number = rd.number;
  return out;
}

static mrb_value ngx_mrb_request_body_json(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_json_path_t path[NGX_MRB_JSON_MAX_PATH];
  ngx_http_mrb_json_index_t *index;
  ngx_http_request_t *r;
  ngx_mrb_json_options_t options;
  mrb_int argc;

  r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Request#");
  argc = ngx_mrb_json_path_args(mrb, &ngx_mrb_json_body, path, &options);
  index = ngx_mrb_json_index_get(mrb, r);
  return ngx_mrb_json_value(mrb, &ngx_mrb_json_body, r, r->request_body->bufs, index, path, argc, &options);
}

// ngx_mrb_json_members for the top-level object, from the index
static ngx_int_t ngx_mrb_json_index_members(ngx_mrb_json_reader_t *rd, ngx_http_mrb_json_index_t *index,
                                            ngx_mrb_json_path_t *names, mrb_int n, off_t *value, mrb_int *bad)
{
  ngx_mrb_json_member_t *m;
  mrb_int i;

  for (i = 0; i < n; i++) {
    *bad = i;
    if (ngx_mrb_json_index_variant(index, names[i].name, names[i].len)) {
      rd->variant = 1;
      return NGX_ERROR;
    }
    m = ngx_mrb_json_index_find(index, names[i].name, names[i].len);
    if (m != NULL && m->count > 1) {
      rd->repeated = 1;
      return NGX_ERROR;
    }
    value[i] = m == NULL ? -1 : m->value;
  }
  return NGX_OK;
}

// The names of an Array of Strings
static mrb_int ngx_mrb_json_name_args(mrb_state *mrb, const mrb_value *argv, mrb_int argc, ngx_mrb_json_path_t *names,
                                      mrb_int max)
{
  mrb_int i;

  if (argc > max) {
    mrb_raisef(mrb, E_ARGUMENT_ERROR, "more than %i names", max);
  }
  for (i = 0; i < argc; i++) {
    mrb_ensure_string_type(mrb, argv[i]);
    names[i].name = (const u_char *)RSTRING_PTR(argv[i]);
    names[i].len = RSTRING_LEN(argv[i]);
    names[i].is_index = 0;
  }
  return argc;
}

/*
 * Nginx::Request#body_json_members(path, names): the values of several
 * members of the object at the path, both Arrays of Strings, in an Array that
 * has nil for a missing one, each as body_json(*path, name,
 * reject_case_variants: true) returns it, with one pass over the object.
 * Nginx::MCP reads the members of params in every request with it; it is not
 * in the reference.
 */
static mrb_value ngx_mrb_request_body_json_members(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_json_path_t path[NGX_MRB_JSON_MAX_PATH], names[NGX_MRB_JSON_MAX_NAMES];
  off_t value[NGX_MRB_JSON_MAX_NAMES];
  const mrb_value *path_argv, *names_argv;
  ngx_http_mrb_json_index_t *index;
  ngx_mrb_json_reader_t rd;
  ngx_http_request_t *r;
  mrb_int path_n, names_n, i, bad = 0;
  mrb_value out, v;
  ngx_int_t rc;
  int ai;

  r = ngx_http_mrb_request(mrb, NGX_MRB_EXEC_HTTP_REQUEST, "Nginx::Request#");
  mrb_get_args(mrb, "aa", &path_argv, &path_n, &names_argv, &names_n);
  path_n = ngx_mrb_json_name_args(mrb, path_argv, path_n, path, NGX_MRB_JSON_MAX_PATH - 1);
  names_n = ngx_mrb_json_name_args(mrb, names_argv, names_n, names, NGX_MRB_JSON_MAX_NAMES);

  index = ngx_mrb_json_index_get(mrb, r);
  if (index->error != NULL) {
    ngx_mrb_json_raise_error(mrb, &ngx_mrb_json_body, index->error, index->error_offset, index->error_limit);
  }
  out = mrb_ary_new_capa(mrb, names_n);
  for (i = 0; i < names_n; i++) {
    mrb_ary_push(mrb, out, mrb_nil_value());
  }

  ngx_mrb_json_reader_init(&rd, r, r->request_body->bufs, index->chunk);
  rd.number = index->number;
  rd.strict = 1;
  if (path_n == 0 && index->object && index->complete && !index->long_names) {
    rc = ngx_mrb_json_index_members(&rd, index, names, names_n, value, &bad);
  } else {
    rc = ngx_mrb_json_locate(&rd, index, path, path_n, &bad);
    if (rc == NGX_ERROR) {
      index->chunk = rd.chunk;
      ngx_mrb_json_raise(mrb, &ngx_mrb_json_body, &rd, &path[bad]);
    }
    if (rc == NGX_OK) {
      rc = ngx_mrb_json_ws(&rd) == '{' ? ngx_mrb_json_members(&rd, (ngx_uint_t)path_n, names, names_n, value, &bad)
                                       : NGX_DECLINED;
    }
  }
  if (rc == NGX_ERROR) {
    index->chunk = rd.chunk;
    ngx_mrb_json_raise(mrb, &ngx_mrb_json_body, &rd, &names[bad]);
  }
  if (rc == NGX_OK) {
    ai = mrb_gc_arena_save(mrb);
    for (i = 0; i < names_n; i++) {
      if (value[i] < 0) {
        continue;
      }
      ngx_mrb_json_seek(&rd, value[i]);
      rc = ngx_mrb_json_build(mrb, &rd, (ngx_uint_t)path_n + 1, &v);
      index->chunk = rd.chunk;
      index->number = rd.number;
      if (rc != NGX_OK) {
        ngx_mrb_json_raise(mrb, &ngx_mrb_json_body, &rd, &names[i]);
      }
      mrb_ary_set(mrb, out, i, v);
      mrb_gc_arena_restore(mrb, ai);
    }
  }
  index->chunk = rd.chunk;
  if (rd.io_error) {
    ngx_mrb_json_raise_read(mrb, &rd);
  }
  return out;
}

static mrb_value ngx_mrb_json_data_value(mrb_state *mrb, const ngx_mrb_json_what_t *what, ngx_http_request_t *r,
                                         u_char *data, size_t len, struct ngx_http_mrb_json_index_s **slot,
                                         ngx_flag_t fresh)
{
  ngx_mrb_json_path_t path[NGX_MRB_JSON_MAX_PATH];
  ngx_http_mrb_json_index_t *index = *slot;
  ngx_mrb_json_reader_t rd;
  ngx_chain_t cl;
  ngx_buf_t b;
  u_char *number;
  u_char **names;
  ngx_mrb_json_options_t options;
  mrb_int argc;

  argc = ngx_mrb_json_path_args(mrb, what, path, &options);

  // the data, as one memory buffer: the reader walks it in place
  ngx_memzero(&b, sizeof(ngx_buf_t));
  b.pos = b.start = data != NULL ? data : (u_char *)"";
  b.last = b.end = b.pos + len;
  b.memory = 1;
  cl.buf = &b;
  cl.next = NULL;

  if (index == NULL) {
    index = ngx_pcalloc(r->pool, sizeof(ngx_http_mrb_json_index_t));
    names = ngx_pcalloc(r->pool, NGX_MRB_JSON_INDEX_MEMBERS * sizeof(u_char *));
    if (index == NULL || names == NULL) {
      mrb_raise(mrb, E_RUNTIME_ERROR, "failed to allocate memory");
    }
    index->names = names;
    *slot = index;
    fresh = 1;
  }
  if (fresh) {
    // the check of a new event, which records its top-level members as the
    // index of a request body does; the buffers for numbers and names stay
    // for the next event
    number = index->number;
    names = index->names;
    ngx_memzero(index, sizeof(ngx_http_mrb_json_index_t));
    index->number = number;
    index->names = names;
    ngx_mrb_json_reader_init(&rd, r, &cl, NULL);
    rd.event = what == &ngx_mrb_json_event;
    rd.response = what == &ngx_mrb_json_response;
    if (ngx_mrb_json_index_build(&rd, index) != NGX_OK) {
      index->error = rd.error;
      index->error_offset = rd.error_offset;
      index->error_limit = rd.limit;
    }
  }
  return ngx_mrb_json_value(mrb, what, r, &cl, index, path, argc, &options);
}

mrb_value ngx_mrb_json_event_value(mrb_state *mrb, ngx_http_request_t *r, u_char *data, size_t len,
                                   struct ngx_http_mrb_json_index_s **slot, ngx_flag_t fresh)
{
  return ngx_mrb_json_data_value(mrb, &ngx_mrb_json_event, r, data, len, slot, fresh);
}

mrb_value ngx_mrb_json_response_value(mrb_state *mrb, ngx_http_request_t *r, u_char *data, size_t len,
                                      struct ngx_http_mrb_json_index_s **slot)
{
  return ngx_mrb_json_data_value(mrb, &ngx_mrb_json_response, r, data, len, slot, 0);
}

// A reader of the text, a String, without a request
static void ngx_mrb_json_text_init(ngx_mrb_json_reader_t *rd, ngx_chain_t *cl, ngx_buf_t *b, mrb_value text)
{
  ngx_memzero(b, sizeof(ngx_buf_t));
  b->pos = b->start = (u_char *)RSTRING_PTR(text);
  b->last = b->end = b->pos + RSTRING_LEN(text);
  b->memory = 1;
  cl->buf = b;
  cl->next = NULL;
  ngx_mrb_json_reader_init(rd, NULL, cl, NULL);
}

/*
 * Nginx.read_json(text): the value of the JSON text, a String, as body_json
 * reads it: a text that is not valid JSON, a repeated name in any object, a
 * lone surrogate escape and a number of more than 1024 bytes raise
 * Nginx::JSONError, and here also a number that a Float cannot hold, which
 * JSON.generate could not write again. JSON.parse of the default build keeps
 * the last of repeated names and ends a name at a NUL. Nginx::MCP reads the
 * events of a stream with it; it is not in the reference.
 */
static mrb_value ngx_mrb_json_read_text(mrb_state *mrb, mrb_value self)
{
  u_char number[NGX_MRB_JSON_NUMBER_MAX + 1];
  ngx_mrb_json_reader_t rd;
  ngx_chain_t cl;
  ngx_buf_t b;
  mrb_value text, out = mrb_nil_value();

  mrb_get_args(mrb, "S", &text);

  // number has the token of a number, which the reader takes from the pool of
  // the request otherwise
  ngx_mrb_json_text_init(&rd, &cl, &b, text);
  rd.number = number;
  rd.finite = 1;
  if (ngx_mrb_json_build(mrb, &rd, 0, &out) != NGX_OK ||
      (ngx_mrb_json_ws(&rd) >= 0 && ngx_mrb_json_fail(&rd, "data after the JSON value") != NGX_OK)) {
    ngx_mrb_json_raise_error(mrb, &ngx_mrb_json_text, rd.error, rd.error_offset, rd.limit);
  }
  return out;
}

/*
 * Nginx.json_member?(text, path): whether a receiver of the JSON text, a
 * String, could find a value at the path, an Array of Strings: false when an
 * object of the path does not have the name, also not twice or in another
 * case, or when a value of the path is no object. An array counts as true, as
 * a receiver could look into its elements. It makes no value, so that one that
 * read_json cannot return, such as a lone surrogate escape, does not matter; a
 * text that is not valid JSON raises Nginx::JSONError. Nginx::MCP asks it
 * whether an answer that it cannot read has a list of tools; it is not in the
 * reference.
 */
static mrb_value ngx_mrb_json_text_member_p(mrb_state *mrb, mrb_value self)
{
  ngx_mrb_json_path_t path[NGX_MRB_JSON_MAX_PATH];
  ngx_mrb_json_reader_t rd;
  const mrb_value *argv;
  ngx_chain_t cl;
  ngx_buf_t b;
  mrb_value text;
  mrb_int n, i;
  off_t value = 0;
  ngx_int_t rc;
  int c;

  mrb_get_args(mrb, "Sa", &text, &argv, &n);
  n = ngx_mrb_json_name_args(mrb, argv, n, path, NGX_MRB_JSON_MAX_PATH);

  ngx_mrb_json_text_init(&rd, &cl, &b, text);
  rd.max_depth = NGX_MRB_JSON_SCAN_DEPTH;
  rd.strict = 1;
  if (ngx_mrb_json_skip(&rd, 0) != NGX_OK ||
      (ngx_mrb_json_ws(&rd) >= 0 && ngx_mrb_json_fail(&rd, "data after the JSON value") != NGX_OK)) {
    ngx_mrb_json_raise_error(mrb, &ngx_mrb_json_text, rd.error, rd.error_offset, rd.limit);
  }

  ngx_mrb_json_seek(&rd, 0);
  for (i = 0; i < n; i++) {
    c = ngx_mrb_json_ws(&rd);
    if (c != '{') {
      return mrb_bool_value(c == '[');
    }
    rc = ngx_mrb_json_member(&rd, (ngx_uint_t)i, path[i].name, path[i].len, &value);
    if (rc != NGX_OK) {
      // the text is valid, so an error is a repeated name or one in another case
      return mrb_bool_value(rc == NGX_ERROR);
    }
    ngx_mrb_json_seek(&rd, value);
  }
  return mrb_true_value();
}

void ngx_mrb_json_class_init(mrb_state *mrb, struct RClass *class)
{
  struct RClass *class_request = mrb_class_get_under(mrb, class, "Request");

  mrb_define_class_under(mrb, class, "JSONError", E_STANDARD_ERROR);
  mrb_define_method(mrb, class_request, "body_json", ngx_mrb_request_body_json, MRB_ARGS_ANY());
  mrb_define_method(mrb, class_request, "body_json_members", ngx_mrb_request_body_json_members, MRB_ARGS_REQ(2));
  mrb_define_class_method(mrb, class, "read_json", ngx_mrb_json_read_text, MRB_ARGS_REQ(1));
  mrb_define_class_method(mrb, class, "json_member?", ngx_mrb_json_text_member_p, MRB_ARGS_REQ(2));
}
