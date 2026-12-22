/*
// random_inputs.c - the text checks of mrbgems/signature for
// test/signature/random_inputs.rb, which builds and drives it.
//
// Reads inputs from stdin, each as its length in 4 bytes (little-endian) and
// its bytes, and writes two lines for each: the bytes that the text has as
// base64url in hexadecimal, or "-"; and for the text as JSON "-", or "+" and
// the value of the member "kid" of its object ("" when it has none, "false"
// when it is not a String, else its bytes in hexadecimal after a "=").
//
// Each input, output and work memory is a block of malloc of exactly its
// size, so that AddressSanitizer sees a read or a write one byte outside.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    free(in);
  }
  return 0;
}
