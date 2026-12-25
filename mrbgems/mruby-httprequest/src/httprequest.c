/*
// httprequest.c - the method of HttpRequest that is written in C
//
// See Copyright Notice in src/http/ngx_http_mruby_module.c
*/

#include <mruby.h>
#include <mruby/class.h>
#include <mruby/string.h>

// RFC 3986, section 2.3: the characters that need no escape
static mrb_bool httprequest_unreserved_p(unsigned char c)
{
  return ISALNUM(c) || c == '-' || c == '.' || c == '_' || c == '~';
}

/*
// HttpRequest#escape(value) -> string
//
// The bytes of value.to_s, each one that is not unreserved as "%" and two
// hexadecimal digits: a space is "%20", where HTTP::URL.encode writes "+". The
// length of the result is counted first, so that a long value takes one
// allocation.
*/
static mrb_value httprequest_escape(mrb_state *mrb, mrb_value self)
{
  static const char digits[] = "0123456789ABCDEF";
  mrb_value str = mrb_obj_as_string(mrb, mrb_get_arg1(mrb)), result;
  const unsigned char *p, *end;
  char *out;
  mrb_int len = 0;

  end = (const unsigned char *)RSTRING_PTR(str) + RSTRING_LEN(str);
  for (p = (const unsigned char *)RSTRING_PTR(str); p < end; p++) {
    if (len > MRB_INT_MAX - 3) {
      mrb_raise(mrb, E_ARGUMENT_ERROR, "string too long");
    }
    len += httprequest_unreserved_p(*p) ? 1 : 3;
  }

  result = mrb_str_new(mrb, NULL, len);
  out = RSTRING_PTR(result);
  for (p = (const unsigned char *)RSTRING_PTR(str); p < end; p++) {
    if (httprequest_unreserved_p(*p)) {
      *out++ = (char)*p;
    } else {
      *out++ = '%';
      *out++ = digits[*p >> 4];
      *out++ = digits[*p & 15];
    }
  }
  return result;
}

void mrb_mruby_httprequest_gem_init(mrb_state *mrb)
{
  struct RClass *httprequest = mrb_define_class(mrb, "HttpRequest", mrb->object_class);

  mrb_define_method(mrb, httprequest, "escape", httprequest_escape, MRB_ARGS_REQ(1));
}

void mrb_mruby_httprequest_gem_final(mrb_state *mrb)
{
}
