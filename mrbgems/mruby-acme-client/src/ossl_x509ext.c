
//LICENSE: https://github.com/ruby/openssl/blob/master/LICENSE.txt
#include "ossl.h"
struct RClass *cX509Ext;
struct RClass *cX509ExtFactory;
struct RClass *eX509ExtError;
extern struct RClass *mX509;

#define MakeX509ExtFactory(obj, ctx)                                                                                   \
  do {                                                                                                                 \
    if (!((ctx) = OPENSSL_malloc(sizeof(X509V3_CTX))))                                                                 \
      mrb_raise(mrb, E_RUNTIME_ERROR, "CTX wasn't allocated!");                                                        \
    X509V3_set_ctx((ctx), NULL, NULL, NULL, NULL, 0);                                                                  \
    ossl_x509extfactory_free(mrb, DATA_PTR(obj));                                                                      \
    DATA_PTR(obj) = ctx;                                                                                               \
    DATA_TYPE(obj) = &ossl_x509extfactory_type;                                                                        \
  } while (0)
#define GetX509ExtFactory(obj, ctx)                                                                                    \
  do {                                                                                                                 \
    ctx = mrb_data_get_ptr(mrb, (obj), &ossl_x509extfactory_type);                                                     \
  } while (0)

#define SetX509Ext(obj, ext)                                                                       \
  do {                                                                                             \
    if (!(ext)) {                                                                                  \
      mrb_raise(mrb, E_RUNTIME_ERROR, "EXT wasn't initialized!");                                  \
    }                                                                                              \
    DATA_PTR(obj) = ext;                                                                           \
    DATA_TYPE(obj) = &ossl_x509ext_type;                                                           \
  } while (0)

#define GetX509Ext(obj, ctx)                                                                                           \
  do {                                                                                                                 \
    ctx = mrb_data_get_ptr(mrb, (obj), &ossl_x509ext_type);                                                            \
  } while (0)

static void ossl_x509extfactory_free(mrb_state *mrb, void *ctx)
{
  OPENSSL_free(ctx);
}
static const mrb_data_type ossl_x509extfactory_type = {"OpenSSL/X509/EXTENSION/Factory",
                                                       ossl_x509extfactory_free};

static void ossl_x509ext_free(mrb_state *mrb, void *ptr)
{
  X509_EXTENSION_free(ptr);
}
static const mrb_data_type ossl_x509ext_type = {"OpenSSL/X509/EXTENSION", ossl_x509ext_free};

static VALUE ossl_x509extfactory_set_issuer_cert(mrb_state *mrb, VALUE self, VALUE cert)
{
  X509V3_CTX *ctx;

  GetX509ExtFactory(self, ctx);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@issuer_certificate"), cert);
  ctx->issuer_cert = GetX509CertPtr(mrb, cert); /* NO DUP NEEDED */

  return cert;
}

static VALUE ossl_x509extfactory_set_subject_cert(mrb_state *mrb, VALUE self, VALUE cert)
{
  X509V3_CTX *ctx;
  GetX509ExtFactory(self, ctx);

  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@subject_certificate"), cert);
  ctx->subject_cert = GetX509CertPtr(mrb, cert); /* NO DUP NEEDED */

  return cert;
}

static VALUE ossl_x509extfactory_set_subject_req(mrb_state *mrb, VALUE self, VALUE req)
{
  X509V3_CTX *ctx;
  GetX509ExtFactory(self, ctx);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@subject_request"), req);
  ctx->subject_req = GetX509ReqPtr(mrb, req); /* NO DUP NEEDED */

  return req;
}

static VALUE ossl_x509extfactory_set_crl(mrb_state *mrb, VALUE self, VALUE crl)
{
  X509V3_CTX *ctx;

  GetX509ExtFactory(self, ctx);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@crl"), crl);
  ctx->crl = GetX509CRLPtr(mrb, crl); /* NO DUP NEEDED */

  return crl;
}

static VALUE ossl_x509extfactory_initialize(mrb_state *mrb, VALUE self)
{
  ossl_use(mrb);
  VALUE issuer_cert, subject_cert, subject_req, crl;
  X509V3_CTX *ctx;
  MakeX509ExtFactory(self, ctx);
  int argc;
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@config"), mrb_nil_value());

  argc = mrb_get_args(mrb, "|oooo", &issuer_cert, &subject_cert, &subject_req, &crl);

  if (argc == 1 && !NIL_P(issuer_cert))
    ossl_x509extfactory_set_issuer_cert(mrb, self, issuer_cert);
  if (argc == 2 && !NIL_P(subject_cert))
    ossl_x509extfactory_set_subject_cert(mrb, self, subject_cert);
  if (argc == 3 && !NIL_P(subject_req))
    ossl_x509extfactory_set_subject_req(mrb, self, subject_req);
  if (argc == 4 && !NIL_P(crl))
    ossl_x509extfactory_set_crl(mrb, self, crl);

  return self;
}

static VALUE ossl_x509ext_to_der(mrb_state *mrb, VALUE self)
{
  ossl_use(mrb);
  X509_EXTENSION *ext;
  unsigned char *p;
  long len;
  VALUE str;

  GetX509Ext(self, ext);
  if ((len = i2d_X509_EXTENSION(ext, NULL)) <= 0)
    ossl_raise(mrb, eX509ExtError, NULL);
  str = mrb_str_new(mrb, 0, len);
  p = (unsigned char *)RSTRING_PTR(str);
  if (i2d_X509_EXTENSION(ext, &p) < 0)
    ossl_raise(mrb, eX509ExtError, NULL);
  ossl_str_adjust(mrb, str, p);

  return str;
}

/*
 * An object has another pointer after its initialize ran again, so the context takes the pointers of the objects that
 * the factory was made with for each extension. Its instance variables have these objects.
 */
static void ossl_x509extfactory_read_objects(mrb_state *mrb, VALUE self, X509V3_CTX *ctx)
{
  if (ctx->issuer_cert)
    ctx->issuer_cert = GetX509CertPtr(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@issuer_certificate")));
  if (ctx->subject_cert)
    ctx->subject_cert = GetX509CertPtr(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@subject_certificate")));
  if (ctx->subject_req)
    ctx->subject_req = GetX509ReqPtr(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@subject_request")));
  if (ctx->crl)
    ctx->crl = GetX509CRLPtr(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@crl")));
}

static VALUE ossl_x509extfactory_create_ext(mrb_state *mrb, VALUE self)
{
  ossl_use(mrb);
  X509V3_CTX *ctx;
  X509_EXTENSION *ext;
  VALUE oid, value, critical = mrb_nil_value(), valstr, obj;
  VALUE rconf;
  const char *name, *text;
  CONF *conf;
  int nid;

  mrb_get_args(mrb, "SS|o", &oid, &value, &critical);
  if (NIL_P(critical))
    critical = mrb_false_value();

  name = mrb_str_to_cstr(mrb, oid);
  nid = OBJ_ln2nid(name);
  if (!nid)
    nid = OBJ_sn2nid(name);
  if (!nid)
    mrb_raisef(mrb, eX509ExtError, "unknown OID `%s'", name);
  valstr = mrb_str_new_cstr(mrb, RTEST(critical) ? "critical," : "");
  mrb_str_append(mrb, valstr, value);
  text = mrb_str_to_cstr(mrb, valstr);
  GetX509ExtFactory(self, ctx);

  obj = mrb_class_new_instance(mrb, 0, NULL, cX509Ext);
  rconf = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@config"));
  conf = NIL_P(rconf) ? NULL : GetConfigPtr(mrb, rconf);
  /* Extension#initialize and Config#to_s can be Ruby code that initializes the factory again */
  GetX509ExtFactory(self, ctx);
  ossl_x509extfactory_read_objects(mrb, self, ctx);
  X509V3_set_nconf(ctx, conf);
  ext = X509V3_EXT_nconf_nid(conf, ctx, nid, text);
  X509V3_set_ctx_nodb(ctx);
  NCONF_free(conf);

  if (!ext) {
    ossl_raise(mrb, eX509ExtError, NULL);
  }
  /* Extension#initialize gave the object an empty one */
  ossl_x509ext_free(mrb, DATA_PTR(obj));
  SetX509Ext(obj, ext);
  return obj;
}

static VALUE ossl_x509ext_init(mrb_state *mrb, VALUE self)
{
  ossl_use(mrb);
  X509_EXTENSION *ext;

  if (!(ext = X509_EXTENSION_new())) {
    ossl_raise(mrb, eX509ExtError, NULL);
  }
  ossl_x509ext_free(mrb, DATA_PTR(self));
  SetX509Ext(self, ext);
  return self;
}

void Init_ossl_x509ext(mrb_state *mrb)
{
  eX509ExtError = mrb_define_class_under(mrb, mX509, "ExtensionError", eOSSLError);
  cX509ExtFactory = mrb_define_class_under(mrb, mX509, "ExtensionFactory", mrb->object_class);
  MRB_SET_INSTANCE_TT(cX509ExtFactory, MRB_TT_DATA);
  mrb_define_method(mrb, cX509ExtFactory, "initialize", ossl_x509extfactory_initialize,
                    MRB_ARGS_OPT(4));
  mrb_define_method(mrb, cX509ExtFactory, "create_ext", ossl_x509extfactory_create_ext,
                    MRB_ARGS_ARG(2, 1));

  cX509Ext = mrb_define_class_under(mrb, mX509, "Extension", mrb->object_class);
  MRB_SET_INSTANCE_TT(cX509Ext, MRB_TT_DATA);
  mrb_define_method(mrb, cX509Ext, "initialize", ossl_x509ext_init, MRB_ARGS_NONE());
  mrb_define_method(mrb, cX509Ext, "to_der", ossl_x509ext_to_der, MRB_ARGS_NONE());
}
