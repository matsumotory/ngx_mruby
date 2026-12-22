/*
// fields.h - Structured Fields for HTTP (RFC 9651) for Nginx::Signature
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
//
// A reader of Dictionaries, Inner Lists and Items, and a writer of their one
// serialized form. Plain C without mruby and OpenSSL: no function here
// allocates, raises or keeps a pointer after it returns. What a reader gives
// points into the text.
*/

#ifndef NGX_MRUBY_SIGNATURE_FIELDS_H
#define NGX_MRUBY_SIGNATURE_FIELDS_H

#include <stddef.h>
#include <stdint.h>

/* What a field may have: it is read before a signature is verified, so its
 * size bounds the work that a client can ask for. A member or a parameter
 * whose name comes again counts again. */
#define SIG_SF_MAX_SIZE 8192
#define SIG_SF_MAX_MEMBERS 32
#define SIG_SF_MAX_ITEMS 32
#define SIG_SF_MAX_PARAMS 16

typedef enum {
  SIG_SF_OK,
  /* not the syntax of RFC 9651 */
  SIG_SF_MALFORMED,
  /* more than one of the limits above */
  SIG_SF_TOO_LARGE
} sig_sf_result;

typedef enum {
  SIG_SF_INTEGER,
  SIG_SF_DECIMAL,
  SIG_SF_STRING,
  SIG_SF_TOKEN,
  SIG_SF_BYTES,
  SIG_SF_BOOLEAN,
  SIG_SF_DATE,
  SIG_SF_DISPLAY
} sig_sf_type;

/* The place of a reader in a text. */
typedef struct {
  const unsigned char *p;
  const unsigned char *end;
} sig_sf_cursor;

typedef struct {
  sig_sf_type type;
  /* Its text: the digits with their sign for an Integer, a Decimal and a Date
   * (without the @), the characters between the delimiters for a String, a
   * Byte Sequence and a Display String, and the whole of a Token. */
  const unsigned char *p;
  size_t len;
  /* The value of an Integer, a Date and a Boolean. */
  int64_t integer;
} sig_sf_bare;

typedef struct {
  const unsigned char *name;
  size_t name_len;
  sig_sf_bare value;
} sig_sf_param;

typedef struct {
  size_t len;
  sig_sf_param list[SIG_SF_MAX_PARAMS];
} sig_sf_params;

typedef struct {
  sig_sf_bare value;
  sig_sf_params params;
} sig_sf_item;

/* A member of a Dictionary. */
typedef struct {
  const unsigned char *name;
  size_t name_len;
  /* An Inner List, and no Item. */
  int inner;
  /* A Boolean that is true and has no text ("a" and "a;b=1"): text has its
   * parameters only. */
  int bare_true;
  sig_sf_cursor text;
} sig_sf_member;

/* Reads a whole field value. members has SIG_SF_MAX_MEMBERS elements, *len is
 * their number. Of members with one name, the last one counts, at the place of
 * the first. The text of each member was read, so the functions below read it
 * again without an error. */
sig_sf_result sig_sf_dictionary(const unsigned char *text, size_t len, sig_sf_member *members, size_t *members_len);

/* Reads a whole field value that is an Item. */
sig_sf_result sig_sf_whole_item(const unsigned char *text, size_t len, sig_sf_item *item);

/* Read the text of a member: the Item, or, for an Inner List, its opening
 * parenthesis, one Item after the other until *more is 0, and the
 * parameters. */
sig_sf_result sig_sf_member_item(const sig_sf_member *member, sig_sf_item *item);
sig_sf_result sig_sf_open_list(sig_sf_cursor *c);
sig_sf_result sig_sf_next_item(sig_sf_cursor *c, sig_sf_item *item, int *more);
sig_sf_result sig_sf_read_params(sig_sf_cursor *c, sig_sf_params *params);

/* The parameter with this name, or NULL. */
const sig_sf_bare *sig_sf_param_get(const sig_sf_params *params, const char *name);

/* The bytes that a function below may write for len bytes of text. */
size_t sig_sf_size(size_t len);

/* Write the serialized form of section 4.1 of RFC 9651, and return its
 * length. */
size_t sig_sf_write_bare(const sig_sf_bare *value, unsigned char *out);
size_t sig_sf_write_params(const sig_sf_params *params, unsigned char *out);
size_t sig_sf_write_item(const sig_sf_item *item, unsigned char *out);
size_t sig_sf_write_member(const sig_sf_member *member, unsigned char *out);

/* The characters of a String and the bytes of a Byte Sequence, at most as many
 * as their text has. */
size_t sig_sf_string(const sig_sf_bare *value, unsigned char *out);
size_t sig_sf_bytes(const sig_sf_bare *value, unsigned char *out);

#endif
