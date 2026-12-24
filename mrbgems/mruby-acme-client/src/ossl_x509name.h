
//LICENSE: https://github.com/ruby/openssl/blob/master/LICENSE.txt

extern struct RClass *cX509Name;
extern struct RClass *eX509NameError;
extern const mrb_data_type ossl_x509name_type;
#define GetX509Name(obj, name)                                                                                         \
  do {                                                                                                                 \
    name = mrb_data_get_ptr(mrb, (obj), &ossl_x509name_type);                                                          \
  } while (0)

#define SetX509Name(obj, name)                                                                \
  do {                                                                                             \
    if (!(name)) {                                                                                 \
      mrb_raise((mrb), E_RUNTIME_ERROR, "Name wasn't initialized!");                               \
    }                                                                                              \
    DATA_PTR(obj) = name; \
    DATA_TYPE(obj) = &ossl_x509name_type; \
  } while (0)
#define SafeGetX509Name(obj, name)                                                            \
  do {                                                                                             \
    OSSL_Check_Kind((mrb), (obj), cX509Name);                                                      \
    GetX509Name((obj), (name));                                                             \
  } while (0)
/* The type of a value whose type is left out, as in ruby/openssl */
#define DEFAULT_OBJECT_TYPE mrb_fixnum_value(V_ASN1_UTF8STRING)

#define mrb_aref(mrb, obj, key) mrb_funcall((mrb), (obj), "[]", 1, (key))
void Init_ossl_x509name(mrb_state *mrb);
