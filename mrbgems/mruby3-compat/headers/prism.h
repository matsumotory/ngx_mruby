/*
** prism.h - the header of Prism, with a pm_parse() that reads what the parser
** of mruby 3.3 read
**
** This directory comes before the one of Prism in the include path of the
** build (mrbgem.rake), so this file stands in front of Prism's header. The
** compiler of mruby (mrc_common.h) gets the pm_parse() below; the sources of
** Prism get their own header, unchanged.
**
** pm_parse() differs from the one of Prism in these points:
**
** - `#@ivar`, `#@@cvar` and `#$gvar` in a string, a symbol or a regular
**   expression are text, and only `#{...}` is code. With Prism, "a#@b" is the
**   value of @b, and the source /^#$/ does not parse, because `$/` is the name
**   of a variable.
** - `it` is the name of a method or a variable, and never the parameter of a
**   block.
** - `/(?<name>...)/ =~ string` calls =~ and makes no local variable `name`,
**   which would hide a method of that name.
** - The comment `# shareable_constant_value:` is a comment.
** - The errors that ngx_mruby_prism_accepts_p() lists are not errors. The parser
**   of mruby 3.3 accepted this code.
** - ngx_mruby_prism_visit() gives the code generator of mruby 4.1 nodes that it
**   compiles to what mruby 3.3 did, where Prism makes others.
** - A heredoc of more than 65535 bytes is made of strings of at most that
**   many bytes, which the code joins when it runs: ngx_mruby_prism_heredoc().
** - A byte that is not UTF-8 is read as it is, and a magic comment does not
**   change how the source is read.
*/

#include_next <prism.h>

#if defined(MRC_COMMON_H) && !defined(NGX_MRUBY_COMPAT_PRISM_H)
#define NGX_MRUBY_COMPAT_PRISM_H

typedef struct {
  const pm_lex_callback_t *next; /* the callback of mruby's compiler */
  pm_options_version_t version;
} ngx_mruby_prism_lex_data;

static inline void ngx_mruby_prism_lex(void *data, pm_parser_t *parser, pm_token_t *token)
{
  ngx_mruby_prism_lex_data *lex = (ngx_mruby_prism_lex_data *)data;
  const pm_token_t *previous = &parser->previous;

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
  } else if (token->type == PM_TOKEN_EQUAL_TILDE && previous->type == PM_TOKEN_REGEXP_END) {
    /* Prism looks for named groups when it meets this token after a regular
       expression. With the type of `===`, which binds as strongly, it makes the
       call of the method that the source names. */
    token->type = PM_TOKEN_EQUAL_EQUAL_EQUAL;
  }
  /* Set by the comment before this token */
  if (parser->current_scope && parser->current_scope->shareable_constant != PM_SCOPE_SHAREABLE_CONSTANT_NONE) {
    for (pm_scope_t *scope = parser->current_scope; scope; scope = scope->previous) {
      scope->shareable_constant = PM_SCOPE_SHAREABLE_CONSTANT_NONE;
    }
  }
  /* Prism decides what a name is after it has read the token that follows the
     name. Ruby 3.3 is the last one where `it` had no meaning of its own; for
     every other token the version stays. */
  parser->version = previous->type == PM_TOKEN_IDENTIFIER && previous->end - previous->start == 2 &&
                            previous->start[0] == 'i' && previous->start[1] == 't'
                        ? PM_OPTIONS_VERSION_CRUBY_3_3
                        : lex->version;
  if (lex->next) {
    lex->next->callback(lex->next->data, parser, token);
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
  case PM_ERR_RETURN_INVALID:     /* return in the body of a class or a module */
  case PM_ERR_BEGIN_LONELY_ELSE:  /* begin ... else ... end without rescue: ngx_mruby_prism_begin() */
  case PM_ERR_INVALID_SYMBOL:     /* a symbol with bytes that are not UTF-8 */
  case PM_ERR_REGEXP_PARSE_ERROR: /* the engine checks a regular expression when it runs */
  case PM_ERR_PARAMETER_CIRCULAR: /* def m(it, a = it), from the version that ngx_mruby_prism_lex() sets */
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

/* Removes from the list of errors those that ngx_mruby_prism_accepts_p()
   accepts, or with `node`, those of the type `id` at this node. */
static inline void ngx_mruby_prism_remove_errors(pm_parser_t *parser, bool utf_8, pm_diagnostic_id_t id,
                                                 const pm_node_t *node)
{
  pm_list_node_t **link, *last = NULL;

  for (link = &parser->error_list.head; *link;) {
    pm_diagnostic_t *e = (pm_diagnostic_t *)*link;

    if (node ? e->diag_id == id && e->location.start == node->location.start && e->location.end == node->location.end
             : ngx_mruby_prism_accepts_p(e, utf_8)) {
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
}

/* What a node is in: the body of a method, a class or a script, a `begin` with
   `rescue` (or `x rescue y`) there, and a loop or a block */
enum ngx_mruby_prism_in { NGX_MRUBY_PRISM_BODY, NGX_MRUBY_PRISM_RESCUE, NGX_MRUBY_PRISM_LOOP };

/* How deep ngx_mruby_prism_visit() goes. The code generator stops with `too
   complex expression` at 256 levels, each of which is a few nodes here, so it
   refuses a tree that is deeper. Without the limit, a long chain such as
   `1 + 1 + ...` would use more stack than there is before it gets there. */
#define NGX_MRUBY_PRISM_DEPTH_MAX 4096

/* Where a node is, for ngx_mruby_prism_visit() */
typedef struct {
  pm_parser_t *parser;
  enum ngx_mruby_prism_in in;
  /* The node gives the value of an expression that mruby 3.3 did not look into
     for a `return` and the like: `x = if a then return 1 else return 2 end` */
  bool hidden;
  int depth;
} ngx_mruby_prism_place;

static bool ngx_mruby_prism_visit(const pm_node_t *node, void *data);

/* `else` without `rescue` is the end of the body, and gives the value. `ensure`
   without statements is nothing. The code generator of mruby 4.1 expects
   neither of them. */
static inline void ngx_mruby_prism_begin(pm_parser_t *parser, pm_begin_node_t *begin)
{
  pm_else_node_t *els = begin->else_clause;

  if (begin->ensure_clause && !begin->ensure_clause->statements) {
    pm_node_destroy(parser, (pm_node_t *)begin->ensure_clause);
    begin->ensure_clause = NULL;
  }
  if (!els || begin->rescue_clause)
    return;
  if (!begin->statements) {
    begin->statements = els->statements;
    els->statements = NULL;
  } else if (els->statements) {
    for (size_t i = 0; i < els->statements->body.size; i++) {
      pm_node_list_append(&begin->statements->body, els->statements->body.nodes[i]);
    }
    els->statements->body.size = 0;
  } else {
    pm_node_t *nil = (pm_node_t *)xcalloc(1, sizeof(pm_nil_node_t));
    if (!nil)
      abort(); /* as Prism does */
    nil->type = PM_NIL_NODE;
    nil->location = els->base.location;
    pm_node_list_append(&begin->statements->body, nil);
  }
  begin->else_clause = NULL;
  pm_node_destroy(parser, (pm_node_t *)els);
}

/* The most bytes of a string literal: the code generator of mruby 4.1 refuses
   a longer one ("string literal too long"), because the compiled code holds
   its length in 16 bits. */
#define NGX_MRUBY_PRISM_STRING_MAX 65535

static inline bool ngx_mruby_prism_heredoc_p(const pm_location_t *opening)
{
  return opening->start && opening->end - opening->start >= 2 && opening->start[0] == '<' && opening->start[1] == '<';
}

/* Appends the bytes of `string` to `parts`, in strings of at most
   NGX_MRUBY_PRISM_STRING_MAX bytes, and frees the node `string` but not its
   bytes: the first new string takes them over. */
static inline void ngx_mruby_prism_split_string(pm_node_list_t *parts, pm_string_node_t *string)
{
  const uint8_t *source = pm_string_source(&string->unescaped);
  size_t length = pm_string_length(&string->unescaped);

  for (size_t off = 0; off < length; off += NGX_MRUBY_PRISM_STRING_MAX) {
    pm_string_node_t *part = (pm_string_node_t *)xcalloc(1, sizeof(pm_string_node_t));
    size_t n = length - off < NGX_MRUBY_PRISM_STRING_MAX ? length - off : NGX_MRUBY_PRISM_STRING_MAX;

    if (!part)
      abort(); /* as Prism does */
    *part = *string;
    part->base.flags &= (pm_node_flags_t)~PM_NODE_FLAG_NEWLINE;
    if (off == 0) {
      part->unescaped.length = n;
    } else {
      pm_string_shared_init(&part->unescaped, source + off, source + off + n);
    }
    pm_node_list_append(parts, (pm_node_t *)part);
  }
  xfree(string);
}

/* The parser of mruby 3.3 made a heredoc of one string for each line, so a
   heredoc could be longer than a string literal can be. Prism makes one string
   of it, or one for each run of text between `#{...}`; such a string of more
   than NGX_MRUBY_PRISM_STRING_MAX bytes is cut into parts here. A heredoc that
   is one string becomes an interpolated string of the parts, in the memory of
   the node, which is large enough. */
static inline void ngx_mruby_prism_heredoc(pm_node_t *node)
{
  if (PM_NODE_TYPE(node) == PM_STRING_NODE) {
    pm_string_node_t string = *(pm_string_node_t *)node, *copy;
    pm_interpolated_string_node_t *interpolated = (pm_interpolated_string_node_t *)node;
    pm_node_list_t parts = {0};

    if (!ngx_mruby_prism_heredoc_p(&string.opening_loc) ||
        pm_string_length(&string.unescaped) <= NGX_MRUBY_PRISM_STRING_MAX)
      return;
    copy = (pm_string_node_t *)xcalloc(1, sizeof(pm_string_node_t));
    if (!copy)
      abort(); /* as Prism does */
    *copy = string;
    ngx_mruby_prism_split_string(&parts, copy);
    memset(interpolated, 0, sizeof(*interpolated));
    interpolated->base = string.base;
    interpolated->base.type = PM_INTERPOLATED_STRING_NODE;
    interpolated->base.flags = string.base.flags & PM_NODE_FLAG_NEWLINE;
    interpolated->opening_loc = string.opening_loc;
    interpolated->parts = parts;
    interpolated->closing_loc = string.closing_loc;
  } else if (PM_NODE_TYPE(node) == PM_INTERPOLATED_STRING_NODE) {
    pm_interpolated_string_node_t *interpolated = (pm_interpolated_string_node_t *)node;
    pm_node_list_t parts = {0};
    bool long_part = false;

    if (!ngx_mruby_prism_heredoc_p(&interpolated->opening_loc))
      return;
    for (size_t i = 0; i < interpolated->parts.size; i++) {
      pm_node_t *part = interpolated->parts.nodes[i];
      if (PM_NODE_TYPE(part) == PM_STRING_NODE &&
          pm_string_length(&((pm_string_node_t *)part)->unescaped) > NGX_MRUBY_PRISM_STRING_MAX)
        long_part = true;
    }
    if (!long_part)
      return;
    for (size_t i = 0; i < interpolated->parts.size; i++) {
      pm_node_t *part = interpolated->parts.nodes[i];
      if (PM_NODE_TYPE(part) == PM_STRING_NODE &&
          pm_string_length(&((pm_string_node_t *)part)->unescaped) > NGX_MRUBY_PRISM_STRING_MAX) {
        ngx_mruby_prism_split_string(&parts, (pm_string_node_t *)part);
      } else {
        pm_node_list_append(&parts, part);
      }
    }
    pm_node_list_free(&interpolated->parts);
    interpolated->parts = parts;
  }
}

typedef char ngx_mruby_prism_string_fits[sizeof(pm_interpolated_string_node_t) <= sizeof(pm_string_node_t) ? 1 : -1];

static inline void ngx_mruby_prism_visit_in(pm_node_t *node, ngx_mruby_prism_place place, bool hidden)
{
  place.hidden = hidden;
  if (node)
    pm_visit_node(node, ngx_mruby_prism_visit, &place);
}

static bool ngx_mruby_prism_visit(const pm_node_t *cnode, void *data)
{
  pm_node_t *node = (pm_node_t *)cnode;
  ngx_mruby_prism_place place = *(ngx_mruby_prism_place *)data;
  bool hidden = place.hidden;

  if (++place.depth > NGX_MRUBY_PRISM_DEPTH_MAX)
    return false;
  place.hidden = false;
  switch (PM_NODE_TYPE(node)) {
  case PM_BEGIN_NODE: {
    pm_begin_node_t *begin = (pm_begin_node_t *)node;
    ngx_mruby_prism_place inner = place;

    ngx_mruby_prism_begin(place.parser, begin);
    if (begin->rescue_clause || begin->ensure_clause)
      hidden = true;
    if (begin->rescue_clause && place.in != NGX_MRUBY_PRISM_LOOP)
      inner.in = NGX_MRUBY_PRISM_RESCUE;
    ngx_mruby_prism_visit_in((pm_node_t *)begin->statements, inner, hidden);
    ngx_mruby_prism_visit_in((pm_node_t *)begin->rescue_clause, inner, hidden);
    ngx_mruby_prism_visit_in((pm_node_t *)begin->else_clause, inner, hidden);
    ngx_mruby_prism_visit_in((pm_node_t *)begin->ensure_clause, place, hidden);
    return false;
  }
  case PM_IF_NODE:
    ngx_mruby_prism_visit_in(((pm_if_node_t *)node)->predicate, place, false);
    ngx_mruby_prism_visit_in((pm_node_t *)((pm_if_node_t *)node)->statements, place, true);
    ngx_mruby_prism_visit_in(((pm_if_node_t *)node)->subsequent, place, true);
    return false;
  case PM_UNLESS_NODE:
    ngx_mruby_prism_visit_in(((pm_unless_node_t *)node)->predicate, place, false);
    ngx_mruby_prism_visit_in((pm_node_t *)((pm_unless_node_t *)node)->statements, place, true);
    ngx_mruby_prism_visit_in((pm_node_t *)((pm_unless_node_t *)node)->else_clause, place, true);
    return false;
  case PM_RESCUE_NODE:
    /* Each `rescue` holds the next one, and they are no levels for the code
       generator. */
    for (pm_rescue_node_t *rescue = (pm_rescue_node_t *)node; rescue; rescue = rescue->subsequent) {
      for (size_t i = 0; i < rescue->exceptions.size; i++) {
        ngx_mruby_prism_visit_in(rescue->exceptions.nodes[i], place, hidden);
      }
      ngx_mruby_prism_visit_in(rescue->reference, place, hidden);
      ngx_mruby_prism_visit_in((pm_node_t *)rescue->statements, place, hidden);
    }
    return false;
  case PM_STATEMENTS_NODE:
  case PM_PARENTHESES_NODE:
  case PM_ELSE_NODE:
  case PM_ENSURE_NODE:
  case PM_AND_NODE:
  case PM_OR_NODE:
    place.hidden = hidden;
    break;
  case PM_RESCUE_MODIFIER_NODE:
    if (place.in != NGX_MRUBY_PRISM_LOOP)
      place.in = NGX_MRUBY_PRISM_RESCUE;
    break;
  case PM_BLOCK_NODE:
  case PM_LAMBDA_NODE:
  case PM_WHILE_NODE:
  case PM_UNTIL_NODE:
  case PM_FOR_NODE:
    place.in = NGX_MRUBY_PRISM_LOOP;
    break;
  case PM_DEF_NODE:
  case PM_CLASS_NODE:
  case PM_MODULE_NODE:
  case PM_SINGLETON_CLASS_NODE:
    place.in = NGX_MRUBY_PRISM_BODY;
    break;
  case PM_NEXT_NODE:
    /* In `begin ... rescue ... end` outside of a loop and of a block, `next`
       ends the method, or the code of a handler, as `return` does. */
    if (place.in == NGX_MRUBY_PRISM_RESCUE) {
      pm_next_node_t next = *(pm_next_node_t *)node;
      pm_return_node_t *ret = (pm_return_node_t *)node;

      ret->base.type = PM_RETURN_NODE;
      ret->keyword_loc = next.keyword_loc;
      ret->arguments = next.arguments;
    }
    /* fall through */
  case PM_RETURN_NODE:
  case PM_BREAK_NODE:
  case PM_REDO_NODE:
  case PM_RETRY_NODE:
    if (hidden)
      ngx_mruby_prism_remove_errors(place.parser, false, PM_ERR_VOID_EXPRESSION, node);
    break;
  case PM_STRING_NODE:
  case PM_INTERPOLATED_STRING_NODE:
    ngx_mruby_prism_heredoc(node);
    break;
  /* Prism changes the type of these nodes in a condition. A range and a regular
     expression are true there. */
  case PM_FLIP_FLOP_NODE:
    node->type = PM_RANGE_NODE;
    break;
  case PM_MATCH_LAST_LINE_NODE:
    node->type = PM_REGULAR_EXPRESSION_NODE;
    break;
  case PM_INTERPOLATED_MATCH_LAST_LINE_NODE:
    node->type = PM_INTERPOLATED_REGULAR_EXPRESSION_NODE;
    break;
  default:
    break;
  }
  pm_visit_child_nodes(node, ngx_mruby_prism_visit, &place);
  return false;
}

typedef char ngx_mruby_prism_same_size[sizeof(pm_next_node_t) == sizeof(pm_return_node_t) &&
                                               sizeof(pm_flip_flop_node_t) == sizeof(pm_range_node_t)
                                           ? 1
                                           : -1];

static inline pm_node_t *ngx_mruby_pm_parse(pm_parser_t *parser)
{
  static const pm_encoding_t bytes = {ngx_mruby_prism_char_width,
                                      ngx_mruby_prism_alpha_char,
                                      ngx_mruby_prism_alnum_char,
                                      ngx_mruby_prism_isupper_char,
                                      "UTF-8",
                                      true};
  ngx_mruby_prism_lex_data lex_data = {parser->lex_callback, parser->version};
  pm_lex_callback_t lex = {&lex_data, ngx_mruby_prism_lex};
  bool utf_8 = ngx_mruby_prism_utf_8_p(parser->start, parser->end);
  ngx_mruby_prism_place place = {parser, NGX_MRUBY_PRISM_BODY, false, 0};
  pm_node_t *node;

  if (!utf_8) {
    parser->encoding = &bytes;
    parser->encoding_changed = true;
  }
  parser->encoding_locked = true;
  parser->lex_callback = &lex;
  node = pm_parse(parser);
  parser->lex_callback = (pm_lex_callback_t *)lex_data.next;
  parser->version = lex_data.version;

  ngx_mruby_prism_remove_errors(parser, utf_8, PM_ERR_VOID_EXPRESSION, NULL);
  ngx_mruby_prism_visit_in(node, place, false);

  return node;
}

#define pm_parse(parser) ngx_mruby_pm_parse(parser)

#endif
