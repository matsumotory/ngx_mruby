/*
// random_inputs.c - the text checks of mrbgems/signature for
// test/signature/random_inputs.rb, which builds and drives it.
//
// Reads inputs from stdin, each as its length in 4 bytes (little-endian) and
// its bytes, and writes four lines for each: the bytes that the text has as
// base64url in hexadecimal, or "-"; for the text as JSON "-", or "+" and the
// value of the member "kid" of its object ("" when it has none, "false" when
// it is not a String, else its bytes in hexadecimal after a "="); and for the
// text as a Dictionary and as an Item of Structured Fields "-", "limit" when
// it has more than the reader takes, or "+" and the serialized form in
// hexadecimal, and for an Item that is a String or a Byte Sequence a "=" and
// what it holds.
//
// Each input, output and work memory is a block of malloc of exactly its
// size, so that AddressSanitizer sees a read or a write one byte outside.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../mrbgems/signature/src/fields.c"
#include "../../mrbgems/signature/src/text.c"

static void *block(size_t size)
{
  void *p = malloc(size);

  if (p == NULL && size > 0) {
    abort();
  }
  return p;
}

static void put_hex(const unsigned char *p, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++) {
    printf("%02x", p[i]);
  }
}

static void base64url(const unsigned char *in, size_t len)
{
  size_t out_len;
  unsigned char *out = block(sig_base64url_size(len));

  if (sig_base64url_decode(in, len, out, &out_len)) {
    if (out_len > sig_base64url_size(len)) {
      abort();
    }
    put_hex(out, out_len);
    putchar('\n');
  } else {
    puts("-");
  }
  free(out);
}

static void json(const unsigned char *in, size_t len)
{
  sig_json_member members[] = {{"alg"}, {"kid"}};
  void *scratch = block(sig_json_scratch_size(len));
  unsigned char *value;
  size_t value_len;

  if (!sig_json_check(in, len, scratch, members, 2)) {
    puts("-");
  } else if (!members[1].present) {
    puts("+");
  } else if (!members[1].string) {
    puts("+false");
  } else {
    value = block(members[1].raw_len);
    value_len = sig_json_unescape(members[1].raw, members[1].raw_len, value);
    fputs("+=", stdout);
    put_hex(value, value_len);
    putchar('\n');
    free(value);
  }
  free(scratch);
}

static int refused(sig_sf_result result)
{
  if (result != SIG_SF_OK) {
    puts(result == SIG_SF_TOO_LARGE ? "limit" : "-");
  }
  return result != SIG_SF_OK;
}

/* Prints what a writer wrote into a block for len bytes of text. */
static void put_written(unsigned char *out, size_t written, size_t len)
{
  if (written > sig_sf_size(len)) {
    abort();
  }
  put_hex(out, written);
  free(out);
}

static void dictionary(const unsigned char *in, size_t len)
{
  sig_sf_member members[SIG_SF_MAX_MEMBERS];
  unsigned char *out;
  size_t members_len, size, i;

  if (refused(sig_sf_dictionary(in, len, members, &members_len))) {
    return;
  }
  putchar('+');
  for (i = 0; i < members_len; i++) {
    fputs(i > 0 ? "," : "", stdout);
    put_hex(members[i].name, members[i].name_len);
    putchar('=');
    size = (size_t)(members[i].text.end - members[i].text.p);
    out = block(sig_sf_size(size));
    put_written(out, sig_sf_write_member(&members[i], out), size);
  }
  putchar('\n');
}

static void item(const unsigned char *in, size_t len)
{
  sig_sf_item value;
  unsigned char *out;
  size_t out_len;

  if (refused(sig_sf_whole_item(in, len, &value))) {
    return;
  }
  putchar('+');
  out = block(sig_sf_size(len));
  put_written(out, sig_sf_write_item(&value, out), len);
  if (value.value.type == SIG_SF_STRING || value.value.type == SIG_SF_BYTES) {
    putchar('=');
    out = block(value.value.len);
    out_len = value.value.type == SIG_SF_STRING ? sig_sf_string(&value.value, out) : sig_sf_bytes(&value.value, out);
    put_hex(out, out_len);
    free(out);
  }
  putchar('\n');
}

int main(void)
{
  unsigned char size[4], *in;
  size_t len;

  while (fread(size, 1, 4, stdin) == 4) {
    len = size[0] | (size_t)size[1] << 8 | (size_t)size[2] << 16 | (size_t)size[3] << 24;
    in = block(len);
    if (fread(in, 1, len, stdin) != len) {
      abort();
    }
    base64url(in, len);
    json(in, len);
    dictionary(in, len);
    item(in, len);
    free(in);
  }
  return 0;
}
