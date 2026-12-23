/*
// text.h - the readers of untrusted text of Nginx::Signature
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// Plain C without mruby and OpenSSL: no function here allocates, raises or
// keeps a pointer after it returns.
*/

#ifndef NGX_MRUBY_SIGNATURE_TEXT_H
#define NGX_MRUBY_SIGNATURE_TEXT_H

#include <stddef.h>

/* Arrays and objects that may enclose a value of a JSON text. */
#define SIG_JSON_MAX_DEPTH 32

/* A member of the top-level object that the caller asks for. */
typedef struct {
  const char *name;
  /* Set by sig_json_check: whether the member is there, and for a String,
   * the bytes between its quotes, with their escapes. */
  int present;
  int string;
  const unsigned char *raw;
  size_t raw_len;
} sig_json_member;

/* The bytes that sig_base64url_decode may write for len characters. */
size_t sig_base64url_size(size_t len);

/*
 * base64url as RFC 7515 defines it: no padding, no white space, no other
 * character, no length that cannot occur, and no bit set after the last
 * byte, so that a value has one spelling. Returns 1 and sets *out_len, or
 * returns 0.
 */
int sig_base64url_decode(const unsigned char *in, size_t len, unsigned char *out, size_t *out_len);

/* Writes len bytes in that form, without a NUL at the end, and returns the
 * number of the characters: (4 * len + 2) / 3. */
size_t sig_base64url_encode(const unsigned char *in, size_t len, char *out);

/* The length of the UTF-8 sequence at p, or 0: no overlong form, no
 * surrogate, nothing above U+10FFFF (RFC 3629, section 4). p is below end. */
size_t sig_utf8_len(const unsigned char *p, const unsigned char *end);

/* The bytes of memory that sig_json_check needs for a text of len bytes. */
size_t sig_json_scratch_size(size_t len);

/*
 * Whether text is one JSON object (RFC 8259) in UTF-8 without a name that
 * occurs twice in one object, a name with U+0000, half of a surrogate pair,
 * and more than SIG_JSON_MAX_DEPTH arrays and objects around a value. Names
 * are compared after their escapes are decoded. Fills the members of the
 * top-level object that the caller asks for. scratch has
 * sig_json_scratch_size(len) bytes, aligned as malloc aligns.
 */
int sig_json_check(const unsigned char *text, size_t len, void *scratch, sig_json_member *members, size_t nmembers);

/* Decodes the escapes of a String that sig_json_check has accepted. out has
 * raw_len bytes or more. Returns the length of the String. */
size_t sig_json_unescape(const unsigned char *raw, size_t raw_len, unsigned char *out);

#endif
