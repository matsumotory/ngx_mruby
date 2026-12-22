/*
// message.h - the parts of Nginx::Signature that signature.c and message.c
// share
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
*/

#ifndef NGX_MRUBY_SIGNATURE_MESSAGE_H
#define NGX_MRUBY_SIGNATURE_MESSAGE_H

#include <mruby.h>

/* The bytes of a SHA-256 thumbprint of a key (RFC 7638), and the characters of
 * its base64url. */
#define SIG_THUMBPRINT_SIZE 32
#define SIG_THUMBPRINT_LEN 43

/* Defines the methods of HTTPMessage that are in C. */
void sig_message_init(mrb_state *mrb, struct RClass *signature);

#endif
