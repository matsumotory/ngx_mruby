// LICENCE: https://github.com/ruby/openssl/blob/master/LICENSE.txt
#include "ossl.h"
void mrb_init_ossl(mrb_state *mrb);
void mrb_init_ossl_x509(mrb_state *mrb);
void mrb_init_ossl_asn1(mrb_state *mrb);
#define DONE mrb_gc_arena_restore(mrb, 0)

extern struct RClass *eOSSLError, *mOSSL, *mASN1, *eASN1Error, *cASN1Data, *cASN1Primitive, *cASN1Constructive,
    *cASN1EndOfContent, *cASN1Boolean, *cASN1Integer, *cASN1Enumerated, *cASN1BitString, *cASN1OctetString,
    *cASN1UTF8String, *cASN1NumericString, *cASN1PrintableString, *cASN1T61String, *cASN1VideotexString,
    *cASN1IA5String, *cASN1GraphicString, *cASN1ISO64String, *cASN1GeneralString, *cASN1UniversalString,
    *cASN1BMPString, *cASN1Null, *cASN1ObjectId, *cASN1UTCTime, *cASN1GeneralizedTime, *cASN1Sequence, *cASN1Set, *cBN,
    *eBNError, *cConfig, *eConfigError, *mDigest, *eDigestError, *ePKeyError, *cPKey, *mPKey, *cRSA, *eRSAError, *mX509,
    *cX509Attr, *eX509AttrError, *cX509Cert, *eX509CertError, *cX509CRL, *eX509CRLError, *cX509Ext, *cX509ExtFactory,
    *eX509ExtError, *cX509Name, *eX509NameError, *eX509ReqError, *cX509Req;

static struct RClass **const ossl_classes[] = {&eOSSLError,
                                               &mOSSL,
                                               &mASN1,
                                               &eASN1Error,
                                               &cASN1Data,
                                               &cASN1Primitive,
                                               &cASN1Constructive,
                                               &cASN1EndOfContent,
                                               &cASN1Boolean,
                                               &cASN1Integer,
                                               &cASN1Enumerated,
                                               &cASN1BitString,
                                               &cASN1OctetString,
                                               &cASN1UTF8String,
                                               &cASN1NumericString,
                                               &cASN1PrintableString,
                                               &cASN1T61String,
                                               &cASN1VideotexString,
                                               &cASN1IA5String,
                                               &cASN1GraphicString,
                                               &cASN1ISO64String,
                                               &cASN1GeneralString,
                                               &cASN1UniversalString,
                                               &cASN1BMPString,
                                               &cASN1Null,
                                               &cASN1ObjectId,
                                               &cASN1UTCTime,
                                               &cASN1GeneralizedTime,
                                               &cASN1Sequence,
                                               &cASN1Set,
                                               &cBN,
                                               &eBNError,
                                               &cConfig,
                                               &eConfigError,
                                               &mDigest,
                                               &eDigestError,
                                               &ePKeyError,
                                               &cPKey,
                                               &mPKey,
                                               &cRSA,
                                               &eRSAError,
                                               &mX509,
                                               &cX509Attr,
                                               &eX509AttrError,
                                               &cX509Cert,
                                               &eX509CertError,
                                               &cX509CRL,
                                               &eX509CRLError,
                                               &cX509Ext,
                                               &cX509ExtFactory,
                                               &eX509ExtError,
                                               &cX509Name,
                                               &eX509NameError,
                                               &eX509ReqError,
                                               &cX509Req};
#define OSSL_CLASSES (sizeof(ossl_classes) / sizeof(ossl_classes[0]))

/* The classes of each mrb_state of the process */
typedef struct ossl_state {
  mrb_state *mrb;
  struct ossl_state *next;
  struct RClass *classes[OSSL_CLASSES];
} ossl_state;

static ossl_state *ossl_states;
static mrb_state *ossl_current;

void ossl_use(mrb_state *mrb)
{
  ossl_state *state;
  size_t i;

  if (mrb == ossl_current)
    return;
  for (state = ossl_states; state && state->mrb != mrb; state = state->next)
    ;
  if (!state)
    return;
  for (i = 0; i < OSSL_CLASSES; i++)
    *ossl_classes[i] = state->classes[i];
  ossl_current = mrb;
}

void mrb_mruby_acme_client_gem_init(mrb_state *mrb)
{
  ossl_state *state;
  size_t i;

  mrb_init_ossl(mrb);
  DONE;
  mrb_init_ossl_x509(mrb);
  DONE;
  mrb_init_ossl_asn1(mrb);
  DONE;

  state = (ossl_state *)mrb_malloc(mrb, sizeof(ossl_state));
  state->mrb = mrb;
  state->next = ossl_states;
  for (i = 0; i < OSSL_CLASSES; i++)
    state->classes[i] = *ossl_classes[i];
  ossl_states = state;
  ossl_current = mrb;
}
void mrb_mruby_acme_client_gem_final(mrb_state *mrb)
{
  ossl_state **state, *old;

  for (state = &ossl_states; *state && (*state)->mrb != mrb; state = &(*state)->next)
    ;
  if (!*state)
    return;
  old = *state;
  *state = old->next;
  mrb_free(mrb, old);
  if (ossl_current == mrb)
    ossl_current = NULL;
}
