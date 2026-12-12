/*
** prism.h - the header of Prism, with a pm_parse() that reads what the parser
** of mruby 3.3 read
**
** This directory comes before the one of Prism in the include path of the
** build (mrbgem.rake), so this file stands in front of Prism's header. The
** compiler of mruby (mrc_common.h) gets the pm_parse() below; the sources of
** Prism get their own header, unchanged.
**
** pm_parse() differs from the one of Prism in three points:
**
** - `#@ivar`, `#@@cvar` and `#$gvar` in a string, a symbol or a regular
**   expression are text, and only `#{...}` is code. With Prism, "a#@b" is the
**   value of @b, and the source /^#$/ does not parse, because `$/` is the name
**   of a variable.
** - The errors that ngx_mruby_prism_accepts_p() lists are not errors. The parser
**   of mruby 3.3 accepted this code, and the code generator of mruby 4.1
**   handles the nodes that Prism makes for it.
** - A byte that is not UTF-8 is read as it is, and a magic comment does not
**   change how the source is read.
*/

#include_next <prism.h>

#if defined(MRC_COMMON_H) && !defined(NGX_MRUBY_COMPAT_PRISM_H)
#define NGX_MRUBY_COMPAT_PRISM_H

/* The callback of mruby's compiler runs after the one below. */
static inline void ngx_mruby_prism_lex(void *data, pm_parser_t *parser, pm_token_t *token)
{
  pm_lex_callback_t *next = (pm_lex_callback_t *)data;

  if (token->type == PM_TOKEN_EMBVAR) {
    /* The token is the `#`. Prism has entered the mode that reads the name of
       the variable: leave it, as lex_mode_pop() of prism.c does, and hand over
       the `#` as text. The text that follows it is read next. */
    if (parser->lex_modes.index < PM_LEX_STACK_SIZE) {
      parser->lex_modes.index--;
      parser->lex_modes.current = &parser->lex_modes.stack[parser->lex_modes.index];
    } else {
      pm_lex_mode_t *mode = parser->lex_modes.current;
      parser->lex_modes.index--;
      parser->lex_modes.current = mode->prev;
      xfree(mode);
    }
    token->type = PM_TOKEN_STRING_CONTENT;
    pm_string_shared_init(&parser->current_string, token->start, token->end);
  }
  if (next) {
    next->callback(next->data, parser, token);
  }
}

static inline size_t ngx_mruby_prism_char_width(const uint8_t *b, ptrdiff_t n)
{
  size_t width = pm_encoding_utf_8_char_width(b, n);

  return width ? width : 1;
}

/* As in the parser of mruby 3.3, a byte over 0x7f is a letter of a name. */
static inline size_t ngx_mruby_prism_alpha_char(const uint8_t *b, ptrdiff_t n)
{
  return *b < 0x80 ? pm_encoding_utf_8_alpha_char(b, n) : ngx_mruby_prism_char_width(b, n);
}

static inline size_t ngx_mruby_prism_alnum_char(const uint8_t *b, ptrdiff_t n)
{
  return *b < 0x80 ? pm_encoding_utf_8_alnum_char(b, n) : ngx_mruby_prism_char_width(b, n);
}

static inline bool ngx_mruby_prism_isupper_char(const uint8_t *b, ptrdiff_t n)
{
  (void)n;
  return *b >= 'A' && *b <= 'Z';
}

static inline bool ngx_mruby_prism_utf_8_p(const uint8_t *p, const uint8_t *end)
{
  while (p < end) {
    size_t width = *p < 0x80 ? 1 : pm_encoding_utf_8_char_width(p, end - p);
    if (width == 0)
      return false;
    p += width;
  }
  return true;
}

static inline bool ngx_mruby_prism_accepts_p(const pm_diagnostic_t *e, bool utf_8)
{
  switch (e->diag_id) {
  case PM_ERR_WRITE_TARGET_IN_METHOD:
    /* `def m; X = 1; end`, but not `Foo::X = 1`, which mruby 3.3 refused. */
    for (const uint8_t *p = e->location.start; p < e->location.end; p++) {
      if (*p == ':')
        return false;
      if (*p == '=')
        break;
    }
    return true;
  case PM_ERR_INVALID_BLOCK_EXIT: /* break, next or redo outside of a loop or a block */
  case PM_ERR_INVALID_RETRY_WITHOUT_RESCUE:
  case PM_ERR_INVALID_RETRY_AFTER_ELSE:
  case PM_ERR_INVALID_RETRY_AFTER_ENSURE:
  case PM_ERR_RETURN_INVALID:    /* return in the body of a class or a module */
  case PM_ERR_BEGIN_LONELY_ELSE: /* begin ... else ... end without rescue */
  case PM_ERR_INVALID_SYMBOL:    /* a symbol with bytes that are not UTF-8 */
    return true;
  case PM_ERR_MIXED_ENCODING:
  case PM_ERR_REGEXP_ENCODING_OPTION_MISMATCH:
  case PM_ERR_REGEXP_INCOMPAT_CHAR_ENCODING:
  case PM_ERR_REGEXP_NON_ESCAPED_MBC:
    return !utf_8;
  default:
    return false;
  }
}

static inline pm_node_t *ngx_mruby_pm_parse(pm_parser_t *parser)
{
  static const pm_encoding_t bytes = {ngx_mruby_prism_char_width,
                                      ngx_mruby_prism_alpha_char,
                                      ngx_mruby_prism_alnum_char,
                                      ngx_mruby_prism_isupper_char,
                                      "UTF-8",
                                      true};
  const pm_lex_callback_t *callback = parser->lex_callback;
  pm_lex_callback_t lex = {(void *)callback, ngx_mruby_prism_lex};
  bool utf_8 = ngx_mruby_prism_utf_8_p(parser->start, parser->end);
  pm_list_node_t **link, *last = NULL;
  pm_node_t *node;

  if (!utf_8) {
    parser->encoding = &bytes;
    parser->encoding_changed = true;
  }
  parser->encoding_locked = true;
  parser->lex_callback = &lex;
  node = pm_parse(parser);
  parser->lex_callback = (pm_lex_callback_t *)callback;

  for (link = &parser->error_list.head; *link;) {
    pm_diagnostic_t *e = (pm_diagnostic_t *)*link;

    if (ngx_mruby_prism_accepts_p(e, utf_8)) {
      *link = e->node.next;
      parser->error_list.size--;
      if (e->owned)
        xfree((void *)e->message);
      xfree(e);
    } else {
      last = *link;
      link = &(*link)->next;
    }
  }
  parser->error_list.tail = last;

  return node;
}

#define pm_parse(parser) ngx_mruby_pm_parse(parser)

#endif
