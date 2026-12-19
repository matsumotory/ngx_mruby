/*
** polarssl.c - the PolarSSL module on OpenSSL
**
** Written for ngx_mruby, under the MIT license of the repository (LICENSE);
** the gem has no other source file and bundles no third-party code.
**
** The module keeps the classes, methods, constants and exceptions that
** scripts of ngx_mruby 2.7 used with mruby-polarssl (SSL, Entropy, CtrDrbg,
** PKey::EC and Cipher with DES and DES3), with the arguments and the results
** that they had, and carries out the work with OpenSSL (libssl and
** libcrypto), which the nginx of the build already links.
**
** PolarSSL::SSL verifies the server certificate by default: it checks the
** chain against the trusted CAs and that the certificate matches the host
** name. A script turns the check off for one connection with
** set_authmode(PolarSSL::SSL::SSL_VERIFY_NONE). With the check on, handshake
** needs a host name (set_hostname) and raises without one.
*/

#include "mruby.h"
#include "mruby/class.h"
#include "mruby/data.h"
#include "mruby/string.h"
#include "mruby/variable.h"
#include "mruby/hash.h"
#include "mruby/array.h"
#include "mruby/ext/io.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/bn.h>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif

#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <limits.h>

/* The authmode constants keep the values that the mbedTLS module exposed. */
#define NGX_POLARSSL_VERIFY_NONE 0
#define NGX_POLARSSL_VERIFY_OPTIONAL 1
#define NGX_POLARSSL_VERIFY_REQUIRED 2
#define NGX_POLARSSL_IS_CLIENT 0

extern struct mrb_data_type mrb_io_type;

typedef struct {
  SSL_CTX *ctx;
  SSL *ssl;
  int fd;
  int authmode; /* NGX_POLARSSL_VERIFY_* ; -1 means the default (verify on) */
  char *hostname;
} ps_ssl_t;

static void ps_ssl_free(mrb_state *mrb, void *ptr)
{
  ps_ssl_t *s = ptr;

  if (s != NULL) {
    if (s->ssl != NULL) {
      SSL_free(s->ssl);
    }
    if (s->ctx != NULL) {
      SSL_CTX_free(s->ctx);
    }
    if (s->hostname != NULL) {
      mrb_free(mrb, s->hostname);
    }
    mrb_free(mrb, s);
  }
}

static struct mrb_data_type ps_entropy_type = {"Entropy", mrb_free};
static struct mrb_data_type ps_drbg_type = {"CtrDrbg", mrb_free};
static struct mrb_data_type ps_ssl_type = {"SSL", ps_ssl_free};

#define E_MALLOC_FAILED (mrb_class_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), "MallocFailed"))
#define E_NETWANTREAD (mrb_class_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), "NetWantRead"))
#define E_NETWANTWRITE (mrb_class_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), "NetWantWrite"))
#define E_SSL_ERROR \
  (mrb_class_get_under(mrb, mrb_class_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), "SSL"), "Error"))

/* Raise PolarSSL::SSL::Error with the first error of OpenSSL's error queue, or
** a given fallback when the queue is empty. The queue is cleared either way, so
** a later TLS operation on this worker does not report a stale error. */
static void ps_ssl_raise_openssl(mrb_state *mrb, const char *fallback)
{
  unsigned long e = ERR_get_error();
  const char *reason = (e != 0) ? ERR_reason_error_string(e) : NULL;

  ERR_clear_error();
  mrb_raise(mrb, E_SSL_ERROR, (reason != NULL) ? reason : fallback);
}

/* Raise PolarSSL::SSL::Error with "<prefix><name>", after clearing the error
** queue, so a failing CA path names the file or directory that could not be
** used. */
static void ps_ssl_raise_named(mrb_state *mrb, const char *prefix, const char *name)
{
  mrb_value msg = mrb_str_new_cstr(mrb, prefix);

  mrb_str_cat_cstr(mrb, msg, name);
  ERR_clear_error();
  mrb_raise(mrb, E_SSL_ERROR, mrb_string_value_cstr(mrb, &msg));
}

/* A host name that is a textual IP address (IPv4 or IPv6) is matched as an
** address, not as a DNS name, and is not sent as SNI. */
static int ngx_host_is_ip_literal(const char *host)
{
  const char *p;
  int has_colon = 0, has_dot = 0;

  if (host == NULL || host[0] == '\0') {
    return 0;
  }
  for (p = host; *p != '\0'; p++) {
    if (*p == ':') {
      has_colon = 1;
    } else if (*p == '.') {
      has_dot = 1;
    } else if (!isxdigit((unsigned char)*p)) {
      return 0;
    }
  }
  if (has_colon) {
    return 1; /* an IPv6 address has at least one colon */
  }
  if (has_dot) {
    /* an IPv4 address is only decimal digits and dots */
    for (p = host; *p != '\0'; p++) {
      if (*p != '.' && !isdigit((unsigned char)*p)) {
        return 0;
      }
    }
    return 1;
  }
  return 0;
}

/* A host name to verify and to send as SNI must be a real name: not empty, with
** no embedded NUL, and with no leading dot (a leading dot would match any
** sub-domain). One trailing dot (the DNS root) is allowed and removed. Returns
** a reason to reject the name, or NULL when it is good; on success *out_len is
** the length without a trailing dot. */
static const char *ngx_host_invalid_reason(const char *name, mrb_int len, mrb_int *out_len)
{
  if (len > 0 && name[len - 1] == '.') {
    len--; /* drop the root dot before checking and before use */
  }
  if (len == 0) {
    return "the host name is empty";
  }
  if (memchr(name, '\0', (size_t)len) != NULL) {
    return "the host name contains a NUL byte";
  }
  if (name[0] == '.') {
    return "the host name starts with a dot";
  }
  *out_len = len;
  return NULL;
}

/*
** Entropy and CtrDrbg: OpenSSL draws randomness from its own source, so these
** classes keep their shape but hold no state. A script still creates an
** Entropy and a CtrDrbg and passes the CtrDrbg to SSL#set_rng.
*/
static mrb_value ps_entropy_initialize(mrb_state *mrb, mrb_value self)
{
  mrb_get_args(mrb, "");
  DATA_TYPE(self) = &ps_entropy_type;
  DATA_PTR(self) = NULL;
  return self;
}

static mrb_value ps_entropy_gather(mrb_state *mrb, mrb_value self)
{
  return mrb_true_value();
}

static mrb_value ps_drbg_initialize(mrb_state *mrb, mrb_value self)
{
  mrb_value entropy_obj, personal = mrb_nil_value();

  DATA_TYPE(self) = &ps_drbg_type;
  DATA_PTR(self) = NULL;

  if (mrb_get_args(mrb, "o|S", &entropy_obj, &personal) >= 1) {
    if (!mrb_data_p(entropy_obj)) {
      mrb_raise(mrb, E_TYPE_ERROR, "wrong argument class");
    }
  }
  if (mrb_get_argc(mrb) >= 2 && mrb_string_p(personal)) {
    mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@pers"), personal);
  }
  return self;
}

static mrb_value ps_drbg_self_test(mrb_state *mrb, mrb_value self)
{
  unsigned char b[16];
  return (RAND_bytes(b, sizeof(b)) == 1) ? mrb_true_value() : mrb_false_value();
}

/*
** SSL
*/
static mrb_value ps_ssl_initialize(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;

  mrb_get_args(mrb, "");
  s = (ps_ssl_t *)DATA_PTR(self);
  if (s != NULL) {
    ps_ssl_free(mrb, s);
  }
  DATA_TYPE(self) = &ps_ssl_type;
  DATA_PTR(self) = NULL;

  s = (ps_ssl_t *)mrb_malloc(mrb, sizeof(ps_ssl_t));
  memset(s, 0, sizeof(ps_ssl_t));
  s->fd = -1;
  s->authmode = -1; /* the default: verify on */
  DATA_PTR(self) = s;

  return self;
}

/* The pointer of an SSL object, or a clean raise when the object was made
** without initialize (allocate, dup, a subclass that skips super). */
static ps_ssl_t *ps_ssl_ptr(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s = (ps_ssl_t *)mrb_data_get_ptr(mrb, self, &ps_ssl_type);

  if (s == NULL) {
    mrb_raise(mrb, E_SSL_ERROR, "the SSL object is not initialized");
  }
  return s;
}

/* The settings that the handshake reads (the socket, the host name, the
** authmode, the CA source) are fixed once the handshake has built its SSL.
** Changing one afterwards would not reach the SSL that is already set up: a
** handshake that is called again would return the result of the connection
** made with the old settings. So the setters raise instead; close (or a new
** PolarSSL::SSL) starts again. */
static void ps_ssl_check_not_started(mrb_state *mrb, ps_ssl_t *s)
{
  if (s->ssl != NULL) {
    mrb_raise(mrb, E_SSL_ERROR,
              "the handshake has already set up this connection; its settings cannot change "
              "(call close, or use a new PolarSSL::SSL)");
  }
}

static mrb_value ps_ssl_set_endpoint(mrb_state *mrb, mrb_value self)
{
  mrb_int endpoint;

  mrb_get_args(mrb, "i", &endpoint);
  if (endpoint != NGX_POLARSSL_IS_CLIENT) {
    mrb_raise(mrb, E_SSL_ERROR, "only the client endpoint is supported");
  }
  return mrb_true_value();
}

static mrb_value ps_ssl_set_authmode(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  mrb_int requested;

  mrb_get_args(mrb, "i", &requested);
  s = ps_ssl_ptr(mrb, self);
  ps_ssl_check_not_started(mrb, s);
  if (requested != NGX_POLARSSL_VERIFY_NONE && requested != NGX_POLARSSL_VERIFY_OPTIONAL &&
      requested != NGX_POLARSSL_VERIFY_REQUIRED) {
    mrb_raise(mrb, E_SSL_ERROR,
              "authmode must be SSL_VERIFY_NONE, SSL_VERIFY_OPTIONAL or SSL_VERIFY_REQUIRED (0, 1 or 2)");
  }
  s->authmode = (int)requested;
  return mrb_true_value();
}

static mrb_value ps_ssl_set_rng(mrb_state *mrb, mrb_value self)
{
  mrb_value drbg;

  mrb_get_args(mrb, "o", &drbg);
  mrb_data_check_type(mrb, drbg, &ps_drbg_type);
  /* OpenSSL seeds its own RNG; the CtrDrbg is accepted for the old API. */
  return mrb_true_value();
}

static mrb_value ps_ssl_set_socket(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  struct mrb_io *io;
  mrb_value sock;

  mrb_get_args(mrb, "o", &sock);
  mrb_data_check_type(mrb, sock, &mrb_io_type);
  io = (struct mrb_io *)mrb_data_get_ptr(mrb, sock, &mrb_io_type);
  s = ps_ssl_ptr(mrb, self);
  ps_ssl_check_not_started(mrb, s);
  if (io == NULL) {
    mrb_raise(mrb, E_SSL_ERROR, "the socket is not open");
  }
  s->fd = io->fd;
  /* Keep the socket alive: without a reference the GC could collect it and
  ** close the fd, and the fd number could then be reused for another file. */
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@socket"), sock);
  return mrb_true_value();
}

static mrb_value ps_ssl_set_hostname(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  char *name;
  mrb_int len;
  const char *reason;

  mrb_get_args(mrb, "s", &name, &len);
  s = ps_ssl_ptr(mrb, self);
  ps_ssl_check_not_started(mrb, s);
  reason = ngx_host_invalid_reason(name, len, &len);
  if (reason != NULL) {
    mrb_raise(mrb, E_SSL_ERROR, reason);
  }
  if (s->hostname != NULL) {
    mrb_free(mrb, s->hostname);
    s->hostname = NULL;
  }
  s->hostname = (char *)mrb_malloc(mrb, len + 1);
  memcpy(s->hostname, name, len);
  s->hostname[len] = '\0';
  return mrb_true_value();
}

static mrb_value ps_ssl_set_ca_file(mrb_state *mrb, mrb_value self)
{
  char *path;
  mrb_int len;

  mrb_get_args(mrb, "s", &path, &len);
  ps_ssl_check_not_started(mrb, ps_ssl_ptr(mrb, self));
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@ca_file"), mrb_str_new(mrb, path, len));
  return mrb_true_value();
}

static mrb_value ps_ssl_set_ca_path(mrb_state *mrb, mrb_value self)
{
  char *path;
  mrb_int len;

  mrb_get_args(mrb, "s", &path, &len);
  ps_ssl_check_not_started(mrb, ps_ssl_ptr(mrb, self));
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@ca_path"), mrb_str_new(mrb, path, len));
  return mrb_true_value();
}

/* --- trusted CA certificates ------------------------------------------ */

/* The CA bundles that the main distributions install, tried in turn when the
** OpenSSL default paths hold no certificate. An OpenSSL built with its own
** prefix (from source, or through --with-openssl-src) looks in a directory of
** that prefix, which is missing or empty, so a certificate that is in fact
** valid would otherwise never verify. */
static const char *ngx_ca_bundle_files[] = {
    "/etc/ssl/certs/ca-certificates.crt",         /* Debian, Ubuntu, Alpine */
    "/etc/pki/tls/certs/ca-bundle.crt",           /* RHEL, CentOS, Fedora */
    "/etc/ssl/ca-bundle.pem",                     /* openSUSE */
    "/etc/pki/tls/cacert.pem",                    /* OpenELEC */
    "/etc/ssl/cert.pem",                          /* Alpine, macOS (Homebrew, LibreSSL) */
    NULL};

static const char *ngx_ca_bundle_dirs[] = {
    "/etc/ssl/certs",     /* Debian, Ubuntu, SUSE */
    "/etc/pki/tls/certs", /* RHEL */
    NULL};

/* OpenSSL reads a CA directory setting (SSL_CERT_DIR, a CApath) as a list of
** directories separated by this character. */
#if defined(_WIN32)
#define NGX_CA_DIR_SEP ';'
#else
#define NGX_CA_DIR_SEP ':'
#endif

#define NGX_CA_PATH_MAX 4096

static int ngx_path_exists(const char *p)
{
  struct stat st;

  return (p != NULL && p[0] != '\0' && stat(p, &st) == 0);
}

/* Copy the next entry of a directory list, from *pos, into buf and move *pos
** past it. Empty entries are skipped. Returns 0 at the end of the list. An
** entry longer than the buffer is cut, and then names no existing path. */
static int ngx_dir_list_next(const char **pos, char *buf, size_t n)
{
  const char *p = *pos, *end;
  size_t len;

  while (*p == NGX_CA_DIR_SEP) {
    p++;
  }
  if (*p == '\0') {
    *pos = p;
    return 0;
  }
  end = strchr(p, NGX_CA_DIR_SEP);
  if (end == NULL) {
    end = p + strlen(p);
  }
  len = (size_t)(end - p);
  if (len >= n) {
    len = n - 1;
  }
  memcpy(buf, p, len);
  buf[len] = '\0';
  *pos = end;
  return 1;
}

/* The first entry of a directory list that is not a directory that can be
** read, copied into buf, or NULL when every entry is one. A list with no entry
** at all is returned as it is, since it names nothing that can be read.
** OpenSSL looks a certificate up in such a directory by name, so it needs to
** list (read) and enter (search) it. */
static const char *ngx_dir_list_first_unreadable(const char *list, char *buf, size_t n)
{
  const char *pos = list;
  struct stat st;
  int count = 0;

  while (ngx_dir_list_next(&pos, buf, n)) {
    count++;
    if (stat(buf, &st) != 0 || !S_ISDIR(st.st_mode) || access(buf, R_OK | X_OK) != 0) {
      return buf;
    }
  }
  return (count == 0) ? list : NULL;
}

/* OpenSSL looks a CA up in a directory by the hash of its subject: a file
** named like 1a2b3c4d.0. A directory with no such file gives no CA, though
** X509_STORE_load_locations accepts it. */
static int ngx_is_hashed_cert_name(const char *name)
{
  int i;

  for (i = 0; i < 8; i++) {
    if (!isxdigit((unsigned char)name[i])) {
      return 0;
    }
  }
  if (name[8] != '.' || name[9] == '\0') {
    return 0;
  }
  for (i = 9; name[i] != '\0'; i++) {
    if (!isdigit((unsigned char)name[i])) {
      return 0;
    }
  }
  return 1;
}

/* True when one directory of the list holds a file of a hashed name. */
static int ngx_dir_list_has_certs(const char *list)
{
  char buf[NGX_CA_PATH_MAX];
  const char *pos = list;

  if (list == NULL) {
    return 0;
  }
  while (ngx_dir_list_next(&pos, buf, sizeof(buf))) {
    DIR *d = opendir(buf);
    struct dirent *e;
    int found = 0;

    if (d == NULL) {
      continue;
    }
    while ((e = readdir(d)) != NULL) {
      if (ngx_is_hashed_cert_name(e->d_name)) {
        found = 1;
        break;
      }
    }
    closedir(d);
    if (found) {
      return 1;
    }
  }
  return 0;
}

/* A cached X509_STORE of the default CAs, built once per mrb_state (per worker)
** and kept on the PolarSSL module. Reading a bundle of a hundred certificates
** takes tens of milliseconds, which would stop the worker on every connection,
** so it is read once. A new mrb_state (an nginx reload) reads the CAs again,
** and the GC frees the store when the worker's mrb_state is closed. */
static void ngx_ca_store_free(mrb_state *mrb, void *p)
{
  if (p != NULL) {
    X509_STORE_free((X509_STORE *)p);
  }
}

static struct mrb_data_type ps_ca_store_type = {"PolarSSL_CA_Store", ngx_ca_store_free};

/* Build the default-CA store, as OpenSSL itself picks its default locations:
** the file is SSL_CERT_FILE when it is set, else OpenSSL's built-in file; the
** directory is SSL_CERT_DIR when it is set, else OpenSSL's built-in directory.
** The two are chosen apart, so setting SSL_CERT_FILE alone still reads the
** built-in directory. A file or directory that an environment variable names
** and that cannot be read raises, naming it. A built-in one is read only when
** it holds certificates. When neither variable is set and the built-in
** locations gave nothing, the known bundle locations of the distributions are
** read. Returns a store with at least one source, or NULL when none was
** found. */
static X509_STORE *ngx_build_default_store(mrb_state *mrb)
{
  const char *env_file = getenv("SSL_CERT_FILE");
  const char *env_dir = getenv("SSL_CERT_DIR");
  char buf[NGX_CA_PATH_MAX];
  X509_STORE *store;
  int loaded = 0, i;

  if (env_file != NULL && env_file[0] == '\0') {
    env_file = NULL;
  }
  if (env_dir != NULL && env_dir[0] == '\0') {
    env_dir = NULL;
  }

  store = X509_STORE_new();
  if (store == NULL) {
    ps_ssl_raise_openssl(mrb, "X509_STORE_new() failed");
  }

  if (env_file != NULL) {
    if (!ngx_path_exists(env_file) || X509_STORE_load_locations(store, env_file, NULL) != 1) {
      X509_STORE_free(store);
      ps_ssl_raise_named(mrb, "the CA file set by SSL_CERT_FILE cannot be read: ", env_file);
    }
    loaded = 1;
  } else {
    const char *df = X509_get_default_cert_file();

    if (ngx_path_exists(df) && X509_STORE_load_locations(store, df, NULL) == 1) {
      loaded = 1;
    }
    ERR_clear_error();
  }

  if (env_dir != NULL) {
    const char *bad = ngx_dir_list_first_unreadable(env_dir, buf, sizeof(buf));

    if (bad != NULL || X509_STORE_load_locations(store, NULL, env_dir) != 1) {
      X509_STORE_free(store);
      ps_ssl_raise_named(mrb, "the CA directory set by SSL_CERT_DIR cannot be read: ",
                          (bad != NULL) ? bad : env_dir);
    }
    loaded = 1;
  } else {
    const char *dd = X509_get_default_cert_dir();

    if (ngx_dir_list_has_certs(dd) && X509_STORE_load_locations(store, NULL, dd) == 1) {
      loaded = 1;
    }
    ERR_clear_error();
  }

  if (loaded || env_file != NULL || env_dir != NULL) {
    return store;
  }

  for (i = 0; ngx_ca_bundle_files[i] != NULL; i++) {
    if (ngx_path_exists(ngx_ca_bundle_files[i]) &&
        X509_STORE_load_locations(store, ngx_ca_bundle_files[i], NULL) == 1) {
      return store;
    }
    ERR_clear_error();
  }
  for (i = 0; ngx_ca_bundle_dirs[i] != NULL; i++) {
    if (ngx_dir_list_has_certs(ngx_ca_bundle_dirs[i]) &&
        X509_STORE_load_locations(store, NULL, ngx_ca_bundle_dirs[i]) == 1) {
      return store;
    }
    ERR_clear_error();
  }

  X509_STORE_free(store);
  return NULL;
}

/* The default-CA store of this mrb_state, built on first use and cached on the
** PolarSSL module. Returns a store owned by the cache (do not free), or NULL
** when no CA was found. */
static X509_STORE *ngx_cached_default_store(mrb_state *mrb)
{
  struct RClass *mod = mrb_module_get(mrb, "PolarSSL");
  mrb_value modv = mrb_obj_value(mod);
  mrb_sym key = mrb_intern_lit(mrb, "__default_ca_store");
  mrb_value holder = mrb_iv_get(mrb, modv, key);
  X509_STORE *store;
  struct RData *data;

  if (mrb_data_p(holder) && DATA_TYPE(holder) == &ps_ca_store_type && DATA_PTR(holder) != NULL) {
    return (X509_STORE *)DATA_PTR(holder);
  }

  store = ngx_build_default_store(mrb); /* may raise (an environment path is unreadable) */
  if (store == NULL) {
    return NULL;
  }

  /* The holder is an object of an anonymous class, so the cache adds no
  ** constant to the PolarSSL module. */
  data = mrb_data_object_alloc(mrb, mrb_class_new(mrb, mrb->object_class), store, &ps_ca_store_type);
  mrb_iv_set(mrb, modv, key, mrb_obj_value(data));
  return store;
}

static void ngx_ssl_raise_no_ca(mrb_state *mrb)
{
  mrb_value msg = mrb_str_new_lit(mrb, "no trusted CA certificates were found. Looked in the OpenSSL "
                                       "default paths (SSL_CERT_FILE, SSL_CERT_DIR honoured) and in");
  int i;

  for (i = 0; ngx_ca_bundle_files[i] != NULL; i++) {
    mrb_str_cat_lit(mrb, msg, " ");
    mrb_str_cat_cstr(mrb, msg, ngx_ca_bundle_files[i]);
  }
  for (i = 0; ngx_ca_bundle_dirs[i] != NULL; i++) {
    mrb_str_cat_lit(mrb, msg, " ");
    mrb_str_cat_cstr(mrb, msg, ngx_ca_bundle_dirs[i]);
  }
  mrb_raise(mrb, E_SSL_ERROR, mrb_string_value_cstr(mrb, &msg));
}

/* The trusted CAs of a connection: the ca_file and ca_path that the script set,
** or else the cached default store. Everything here that can raise runs before
** the handshake makes an SSL_CTX, so a raise leaves nothing to free. */
typedef struct {
  const char *file;
  const char *path;
  X509_STORE *store;
} ngx_ca_source_t;

static void ngx_ssl_ca_source(mrb_state *mrb, mrb_value self, ngx_ca_source_t *src)
{
  mrb_value ca_file = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@ca_file"));
  mrb_value ca_path = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@ca_path"));
  char buf[NGX_CA_PATH_MAX];
  const char *bad;

  src->file = NULL;
  src->path = NULL;
  src->store = NULL;

  if (mrb_string_p(ca_file) || mrb_string_p(ca_path)) {
    /* The strings stay referenced by the ivars while the handshake runs. */
    src->file = mrb_string_p(ca_file) ? mrb_string_value_cstr(mrb, &ca_file) : NULL;
    src->path = mrb_string_p(ca_path) ? mrb_string_value_cstr(mrb, &ca_path) : NULL;
    if (src->file != NULL && !ngx_path_exists(src->file)) {
      ps_ssl_raise_named(mrb, "the CA file cannot be read: ", src->file);
    }
    if (src->path != NULL) {
      bad = ngx_dir_list_first_unreadable(src->path, buf, sizeof(buf));
      if (bad != NULL) {
        ps_ssl_raise_named(mrb, "the CA directory cannot be read: ", bad);
      }
    }
    return;
  }

  src->store = ngx_cached_default_store(mrb);
  if (src->store == NULL) {
    ngx_ssl_raise_no_ca(mrb);
  }
}

/* Make the SSL_CTX and the SSL of a connection from the settings, and keep them
** on s only when every setting took. On a failure both are freed before the
** raise, so a later handshake starts again from the settings instead of
** connecting with an SSL that lacks one of them (the host name to check, for
** instance), and repeated failures leak nothing. */
static void ngx_ssl_setup(mrb_state *mrb, mrb_value self, ps_ssl_t *s, int verify)
{
  ngx_ca_source_t ca = {NULL, NULL, NULL};
  SSL_CTX *ctx;
  SSL *ssl;
  const char *fail = NULL, *fail_name = NULL;
  int is_ip;

  if (verify) {
    mrb_int stripped = 0;

    if (s->hostname == NULL) {
      mrb_raise(mrb, E_SSL_ERROR,
                "the certificate is verified but no host name was set; call set_hostname, or "
                "set_authmode(PolarSSL::SSL::SSL_VERIFY_NONE) to turn verification off");
    }
    if (ngx_host_invalid_reason(s->hostname, (mrb_int)strlen(s->hostname), &stripped) != NULL) {
      mrb_raise(mrb, E_SSL_ERROR, "the host name to verify is not a valid name");
    }
    ngx_ssl_ca_source(mrb, self, &ca);
  }
  is_ip = (s->hostname != NULL) && ngx_host_is_ip_literal(s->hostname);

  ERR_clear_error();
  ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    ps_ssl_raise_openssl(mrb, "SSL_CTX_new() failed");
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
  /* A server that closes the TCP connection without a close_notify (allowed,
  ** and common) should still yield the bytes it sent, as OpenSSL 1.1.1 did.
  ** SimpleHttp checks Content-Length to catch a body that was cut short. */
  SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif

  if (verify) {
    if (ca.store != NULL) {
      X509_STORE_up_ref(ca.store);
      SSL_CTX_set_cert_store(ctx, ca.store); /* takes the reference just added */
    } else {
      X509_STORE *own = SSL_CTX_get_cert_store(ctx);

      if (ca.file != NULL && X509_STORE_load_locations(own, ca.file, NULL) != 1) {
        fail = "the CA file cannot be read: ";
        fail_name = ca.file;
      } else if (ca.path != NULL && X509_STORE_load_locations(own, NULL, ca.path) != 1) {
        fail = "the CA directory cannot be read: ";
        fail_name = ca.path;
      }
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  }
  if (fail != NULL) {
    SSL_CTX_free(ctx);
    ps_ssl_raise_named(mrb, fail, fail_name);
  }

  ssl = SSL_new(ctx);
  if (ssl == NULL) {
    SSL_CTX_free(ctx);
    ps_ssl_raise_openssl(mrb, "SSL_new() failed");
  }

  if (SSL_set_fd(ssl, s->fd) != 1) {
    fail = "SSL_set_fd() failed";
  } else {
    if (s->hostname != NULL && !is_ip) {
      /* SNI: let the server pick the right certificate. Not for an IP. A name
      ** that OpenSSL does not send is not fatal here: when the certificate is
      ** verified, SSL_set1_host below refuses such a name. */
      SSL_set_tlsext_host_name(ssl, s->hostname);
      ERR_clear_error();
    }
    if (verify) {
      X509_VERIFY_PARAM *param = SSL_get0_param(ssl);

      X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
      if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, s->hostname) != 1) {
          fail = "could not set the IP address to check (not a valid IP address)";
        }
      } else if (SSL_set1_host(ssl, s->hostname) != 1) {
        fail = "could not set the host name to check (not a valid host name)";
      }
    }
  }
  if (fail != NULL) {
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    ERR_clear_error();
    mrb_raise(mrb, E_SSL_ERROR, fail);
  }

  s->ctx = ctx;
  s->ssl = ssl;
}

static mrb_value ps_ssl_handshake(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  int ret, err;
  long vr;

  s = ps_ssl_ptr(mrb, self);
  if (s->fd < 0) {
    mrb_raise(mrb, E_SSL_ERROR, "no socket was set (call set_socket first)");
  }

  /* Build the context and the SSL once. A second call after NetWantRead (a
  ** non-blocking socket that was not ready) reuses them and only calls
  ** SSL_connect again, instead of sending a second ClientHello that the server
  ** would reject. The setters raise once they exist, so the SSL always has the
  ** settings that the script set. */
  if (s->ssl == NULL) {
    /* verify for the default and for every mode but NONE */
    ngx_ssl_setup(mrb, self, s, s->authmode != NGX_POLARSSL_VERIFY_NONE);
  }

  ERR_clear_error();
  ret = SSL_connect(s->ssl);
  if (ret != 1) {
    err = SSL_get_error(s->ssl, ret);
    if (err == SSL_ERROR_WANT_READ) {
      mrb_raise(mrb, E_NETWANTREAD, "SSL_connect() wants a read");
    } else if (err == SSL_ERROR_WANT_WRITE) {
      mrb_raise(mrb, E_NETWANTWRITE, "SSL_connect() wants a write");
    }
    vr = SSL_get_verify_result(s->ssl);
    if (vr != X509_V_OK) {
      ERR_clear_error();
      mrb_raise(mrb, E_SSL_ERROR, X509_verify_cert_error_string(vr));
    }
    ps_ssl_raise_openssl(mrb, "SSL_connect() failed");
  }

  return mrb_true_value();
}

static mrb_value ps_ssl_write(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  mrb_value data;
  int n, reason;

  mrb_get_args(mrb, "S", &data);
  s = ps_ssl_ptr(mrb, self);
  if (s->ssl == NULL) {
    mrb_raise(mrb, E_SSL_ERROR, "no handshake was done");
  }
  if (RSTRING_LEN(data) == 0) {
    /* Nothing to send. SSL_write() of zero bytes returns 0, which looks like a
    ** failure, so send nothing and report success. */
    return mrb_true_value();
  }

  ERR_clear_error();
  n = SSL_write(s->ssl, RSTRING_PTR(data), (int)RSTRING_LEN(data));
  if (n <= 0) {
    reason = SSL_get_error(s->ssl, n);
    if (reason == SSL_ERROR_WANT_READ) {
      mrb_raise(mrb, E_NETWANTREAD, "SSL_write() wants a read");
    } else if (reason == SSL_ERROR_WANT_WRITE) {
      mrb_raise(mrb, E_NETWANTWRITE, "SSL_write() wants a write");
    }
    ps_ssl_raise_openssl(mrb, "SSL_write() failed");
  }
  return mrb_true_value();
}

/* The most bytes of data that one TLS record holds (2^14, as
 * SSL3_RT_MAX_PLAIN_LENGTH of OpenSSL). SSL_read returns the data of one
 * record at most (this module sets up no read pipelining), so a read never
 * needs a larger area, and the length that it passes to SSL_read stays
 * within an int. */
#define PS_SSL_READ_MAX 16384

/* SSL#read(limit): at most limit bytes, and at most PS_SSL_READ_MAX bytes,
 * of the data that the peer sent; nil at the end of the data. */
static mrb_value ps_ssl_read(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  mrb_int limit = 0;
  mrb_value chunk;
  char *area;
  int n, reason;

  mrb_get_args(mrb, "i", &limit);
  if (limit <= 0) {
    return mrb_nil_value();
  }
  s = ps_ssl_ptr(mrb, self);
  if (s->ssl == NULL) {
    mrb_raise(mrb, E_SSL_ERROR, "no handshake was done");
  }

  if (limit > PS_SSL_READ_MAX) {
    limit = PS_SSL_READ_MAX;
  }
  area = (char *)mrb_malloc(mrb, (size_t)limit);
  ERR_clear_error();
  n = SSL_read(s->ssl, area, (int)limit);
  if (n > 0) {
    chunk = mrb_str_new(mrb, area, n);
    mrb_free(mrb, area);
    return chunk;
  }

  mrb_free(mrb, area);
  reason = SSL_get_error(s->ssl, n);
  if (reason == SSL_ERROR_ZERO_RETURN) {
    return mrb_nil_value(); /* the peer sent close_notify, or closed the TCP connection: end of data */
  }
  if (reason == SSL_ERROR_WANT_READ) {
    mrb_raise(mrb, E_NETWANTREAD, "SSL_read() wants a read");
  }
  if (reason == SSL_ERROR_WANT_WRITE) {
    mrb_raise(mrb, E_NETWANTWRITE, "SSL_read() wants a write");
  }
  if (n == 0) {
    return mrb_nil_value(); /* the connection was closed */
  }
  ps_ssl_raise_openssl(mrb, "SSL_read() failed");
  return mrb_nil_value();
}

static mrb_value ps_ssl_close_notify(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;

  s = ps_ssl_ptr(mrb, self);
  if (s->ssl != NULL) {
    if (SSL_shutdown(s->ssl) < 0) {
      ps_ssl_raise_openssl(mrb, "SSL_shutdown() failed");
    }
  }
  return mrb_true_value();
}

static mrb_value ps_ssl_close(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;

  s = ps_ssl_ptr(mrb, self);
  if (s->ssl != NULL) {
    SSL_free(s->ssl); /* does not close the fd (BIO_NOCLOSE); the socket owns it */
    s->ssl = NULL;
  }
  if (s->ctx != NULL) {
    SSL_CTX_free(s->ctx);
    s->ctx = NULL;
  }
  return mrb_true_value();
}

/* The number of bytes that the socket has received and that no read has
** taken yet, or 0 when the system does not tell it. Winsock names the call
** ioctlsocket and takes an unsigned long; the others take an int. */
static int ps_socket_queued_bytes(int fd)
{
#if defined(_WIN32)
  u_long n = 0;

  if (ioctlsocket((SOCKET)fd, FIONREAD, &n) != 0 || n > INT_MAX) {
    return 0;
  }
  return (int)n;
#else
  int n = 0;

  if (ioctl(fd, FIONREAD, &n) != 0) {
    return 0;
  }
  return n;
#endif
}

static mrb_value ps_ssl_bytes_available(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;
  int avail = 0;

  s = ps_ssl_ptr(mrb, self);
  if (s->ssl != NULL) {
    avail = SSL_pending(s->ssl);
  }
  if (avail == 0 && s->fd >= 0) {
    avail = ps_socket_queued_bytes(s->fd);
  }
  return mrb_fixnum_value(avail);
}

static mrb_value ps_ssl_fileno(mrb_state *mrb, mrb_value self)
{
  ps_ssl_t *s;

  s = ps_ssl_ptr(mrb, self);
  return mrb_fixnum_value(s->fd);
}

/*
** PKey::EC
*/
static void ps_ec_free(mrb_state *mrb, void *ptr)
{
  if (ptr != NULL) {
    EVP_PKEY_free((EVP_PKEY *)ptr);
  }
}

static struct mrb_data_type ps_ec_type = {"EC", ps_ec_free};

/* The EVP_PKEY of an EC object, or NULL when the object has no key yet (for
** example PKey::EC.new("secp256k1") before generate_key). mrb_data_get_ptr
** raises cleanly for an object made without alloc (allocate, dup, a subclass
** that skips super), so none of these crash. */
static EVP_PKEY *ps_ec_pkey(mrb_state *mrb, mrb_value self)
{
  return (EVP_PKEY *)mrb_data_get_ptr(mrb, self, &ps_ec_type);
}

/*
** The curves of PKey::EC. A script names a curve by a key of EC::CURVES, and
** EC#curve returns its id, the value of the POLARSSL_ECP_DP_* constant: these
** names and values are those of the module of ngx_mruby 2.7, so a script that
** compares them keeps working. Two names share the id 8, as they did there.
** The NID is the curve that generate_key makes for an id; NID_undef marks an
** id with no curve that OpenSSL makes for ECDSA here (generate_key returns
** false). The first row of an id gives its NID.
*/
static const struct {
  const char *constant; /* the name of the constant under EC */
  const char *name;     /* the key of EC::CURVES */
  int id;
  int nid;
} ngx_ec_curves[] = {
    {"POLARSSL_ECP_DP_NONE", "none", 0, NID_undef},
    {"POLARSSL_ECP_DP_SECP192R1", "secp192r1", 1, NID_X9_62_prime192v1},
    {"POLARSSL_ECP_DP_SECP224R1", "secp224r1", 2, NID_secp224r1},
    {"POLARSSL_ECP_DP_SECP256R1", "secp256r1", 3, NID_X9_62_prime256v1},
    {"POLARSSL_ECP_DP_SECP384R1", "secp384r1", 4, NID_secp384r1},
    {"POLARSSL_ECP_DP_SECP521R1", "secp521r1", 5, NID_secp521r1},
    {"POLARSSL_ECP_DP_BP256R1", "bp256r1", 6, NID_brainpoolP256r1},
    {"POLARSSL_ECP_DP_BP384R1", "bp384r1", 7, NID_brainpoolP384r1},
    {"POLARSSL_ECP_DP_BP512R1", "bp512r1", 8, NID_brainpoolP512r1},
    {"POLARSSL_ECP_DP_M221", "m221", 8, NID_brainpoolP512r1},
    {"POLARSSL_ECP_DP_M255", "m255", 9, NID_undef},
    {"POLARSSL_ECP_DP_M383", "m383", 10, NID_undef},
    {"POLARSSL_ECP_DP_M511", "m511", 11, NID_undef},
    {"POLARSSL_ECP_DP_SECP192K1", "secp192k1", 12, NID_secp192k1},
    {"POLARSSL_ECP_DP_SECP224K1", "secp224k1", 13, NID_secp224k1},
    {"POLARSSL_ECP_DP_SECP256K1", "secp256k1", 14, NID_secp256k1},
};

#define NGX_EC_CURVES_N (sizeof(ngx_ec_curves) / sizeof(ngx_ec_curves[0]))

static int ngx_ec_id_to_nid(mrb_int id)
{
  size_t i;

  for (i = 0; i < NGX_EC_CURVES_N; i++) {
    if (ngx_ec_curves[i].id == id) {
      return ngx_ec_curves[i].nid;
    }
  }
  return NID_undef;
}

static mrb_value ps_ec_alloc(mrb_state *mrb, mrb_value self)
{
  if (DATA_PTR(self) != NULL) {
    ps_ec_free(mrb, DATA_PTR(self));
  }
  DATA_TYPE(self) = &ps_ec_type;
  DATA_PTR(self) = NULL;
  return self;
}

static mrb_value ps_ec_generate_key(mrb_state *mrb, mrb_value self)
{
  mrb_value curve_id;
  int nid;
  EC_KEY *key;
  EVP_PKEY *evp;

  curve_id = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@curve"));
  if (!mrb_fixnum_p(curve_id)) {
    return mrb_false_value();
  }
  nid = ngx_ec_id_to_nid(mrb_fixnum(curve_id));
  if (nid == NID_undef) { /* none, or a curve OpenSSL does not make here */
    return mrb_false_value();
  }

  key = EC_KEY_new_by_curve_name(nid);
  if (key == NULL) {
    ERR_clear_error();
    return mrb_false_value();
  }
  EC_KEY_set_asn1_flag(key, OPENSSL_EC_NAMED_CURVE);
  if (EC_KEY_generate_key(key) != 1) {
    EC_KEY_free(key);
    ERR_clear_error();
    return mrb_false_value();
  }
  evp = EVP_PKEY_new();
  if (evp == NULL || EVP_PKEY_assign_EC_KEY(evp, key) != 1) {
    if (evp != NULL) {
      EVP_PKEY_free(evp);
    }
    EC_KEY_free(key);
    ERR_clear_error();
    return mrb_false_value();
  }
  if (DATA_PTR(self) != NULL) {
    ps_ec_free(mrb, DATA_PTR(self));
  }
  DATA_PTR(self) = evp;
  return mrb_true_value();
}

/* No terminal prompt for an encrypted PEM: return an empty pass phrase, so
** PEM_read_bio_PrivateKey fails cleanly instead of blocking on stdin. */
static int ngx_no_pem_password(char *buf, int size, int rwflag, void *u)
{
  (void)buf;
  (void)size;
  (void)rwflag;
  (void)u;
  return 0;
}

static mrb_value ps_ec_load_pem(mrb_state *mrb, mrb_value self)
{
  mrb_value text;
  BIO *mem;
  EVP_PKEY *evp;

  mrb_get_args(mrb, "S", &text);
  mem = BIO_new_mem_buf(RSTRING_PTR(text), (int)RSTRING_LEN(text));
  if (mem == NULL) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "can't parse pem");
  }
  evp = PEM_read_bio_PrivateKey(mem, NULL, ngx_no_pem_password, NULL);
  BIO_free(mem);
  if (evp == NULL) {
    /* Not PEM: try a DER private key, as the old module could read. */
    const unsigned char *p = (const unsigned char *)RSTRING_PTR(text);
    ERR_clear_error();
    evp = d2i_AutoPrivateKey(NULL, &p, (long)RSTRING_LEN(text));
  }
  if (evp == NULL) {
    ERR_clear_error();
    mrb_raise(mrb, E_RUNTIME_ERROR, "can't parse pem");
  }
  if (EVP_PKEY_get0_EC_KEY(evp) == NULL) {
    /* An RSA or other non-EC key: the old module did not accept it. */
    EVP_PKEY_free(evp);
    ERR_clear_error();
    mrb_raise(mrb, E_RUNTIME_ERROR, "can't parse pem");
  }
  if (DATA_PTR(self) != NULL) {
    ps_ec_free(mrb, DATA_PTR(self));
  }
  DATA_TYPE(self) = &ps_ec_type;
  DATA_PTR(self) = evp;
  return mrb_true_value();
}

/* Return the uppercase hex of the public point in compressed form, as the
** original module did. With no key yet, return "00" as the old module did. */
static mrb_value ps_ec_public_key(mrb_state *mrb, mrb_value self)
{
  EVP_PKEY *pkey;
  EC_KEY *ec;
  const EC_GROUP *grp;
  const EC_POINT *pt;
  const unsigned char *oct;
  size_t len, i;
  mrb_value octets, out;
  static const char hexd[] = "0123456789ABCDEF";

  pkey = ps_ec_pkey(mrb, self);
  if (pkey == NULL) {
    return mrb_str_new_lit(mrb, "00");
  }
  ec = (EC_KEY *)EVP_PKEY_get0_EC_KEY(pkey); /* const in OpenSSL 3 */
  grp = (ec != NULL) ? EC_KEY_get0_group(ec) : NULL;
  pt = (ec != NULL) ? EC_KEY_get0_public_key(ec) : NULL;
  if (grp == NULL || pt == NULL) {
    return mrb_str_new_lit(mrb, "00");
  }
  /* Ask OpenSSL for the length of the encoded point first, then encode it
  ** into a String of that length. The Strings belong to the GC, so nothing
  ** leaks when an allocation below raises. */
  len = EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, NULL, 0, NULL);
  if (len == 0 || len > (size_t)(MRB_INT_MAX / 2)) {
    ERR_clear_error();
    return mrb_str_new_lit(mrb, "00");
  }
  octets = mrb_str_new(mrb, NULL, (mrb_int)len);
  if (EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, (unsigned char *)RSTRING_PTR(octets), len, NULL) !=
      len) {
    ERR_clear_error();
    return mrb_str_new_lit(mrb, "00");
  }
  out = mrb_str_new(mrb, NULL, (mrb_int)(len * 2));
  oct = (const unsigned char *)RSTRING_PTR(octets);
  for (i = 0; i < len; i++) {
    RSTRING_PTR(out)[i * 2] = hexd[oct[i] >> 4];
    RSTRING_PTR(out)[i * 2 + 1] = hexd[oct[i] & 0x0f];
  }
  return out;
}

/* Return the uppercase hex of the private scalar, left-padded with zeros to the
** length of the curve, so a scalar with leading zero bytes keeps its width.
** With no key yet, return "" as the old module did. */
static mrb_value ps_ec_private_key(mrb_state *mrb, mrb_value self)
{
  EVP_PKEY *pkey;
  EC_KEY *ec;
  const EC_GROUP *grp;
  const BIGNUM *d;
  unsigned char buf[200];
  int flen, i;
  mrb_value out;
  static const char hexd[] = "0123456789ABCDEF";

  pkey = ps_ec_pkey(mrb, self);
  if (pkey == NULL) {
    return mrb_str_new_lit(mrb, "");
  }
  ec = (EC_KEY *)EVP_PKEY_get0_EC_KEY(pkey); /* const in OpenSSL 3 */
  d = (ec != NULL) ? EC_KEY_get0_private_key(ec) : NULL;
  grp = (ec != NULL) ? EC_KEY_get0_group(ec) : NULL;
  if (d == NULL || grp == NULL) {
    return mrb_str_new_lit(mrb, "");
  }
  flen = (EC_GROUP_get_degree(grp) + 7) / 8;
  if (flen <= 0 || flen > (int)sizeof(buf)) {
    mrb_raise(mrb, E_RUNTIME_ERROR, "can't extract Private Key");
  }
  if (BN_bn2binpad(d, buf, flen) != flen) {
    ERR_clear_error();
    mrb_raise(mrb, E_RUNTIME_ERROR, "can't extract Private Key");
  }
  out = mrb_str_new(mrb, NULL, flen * 2);
  for (i = 0; i < flen; i++) {
    RSTRING_PTR(out)[i * 2] = hexd[buf[i] >> 4];
    RSTRING_PTR(out)[i * 2 + 1] = hexd[buf[i] & 0x0f];
  }
  return out;
}

static mrb_value ps_ec_sign(mrb_state *mrb, mrb_value self)
{
  mrb_value digest;
  EVP_PKEY *evp;
  EC_KEY *key;
  unsigned char *der;
  unsigned int der_len;
  mrb_value out;
  unsigned int i;
  static const char hexd[] = "0123456789ABCDEF";

  mrb_get_args(mrb, "S", &digest);
  evp = ps_ec_pkey(mrb, self);
  if (evp == NULL) {
    return mrb_fixnum_value(-20352); /* no key: the integer the old module returned */
  }
  key = (EC_KEY *)EVP_PKEY_get0_EC_KEY(evp); /* const in OpenSSL 3 */
  if (key == NULL) {
    return mrb_fixnum_value(-20352);
  }
  der = (unsigned char *)mrb_malloc(mrb, ECDSA_size(key));
  if (ECDSA_sign(0, (const unsigned char *)RSTRING_PTR(digest), (int)RSTRING_LEN(digest), der, &der_len,
                 key) != 1) {
    mrb_free(mrb, der);
    ERR_clear_error();
    mrb_raise(mrb, E_RUNTIME_ERROR, "ECDSA signing failed");
  }
  out = mrb_str_new(mrb, NULL, der_len * 2);
  for (i = 0; i < der_len; i++) {
    RSTRING_PTR(out)[i * 2] = hexd[der[i] >> 4];
    RSTRING_PTR(out)[i * 2 + 1] = hexd[der[i] & 0x0f];
  }
  mrb_free(mrb, der);
  return out;
}

/*
** Cipher::DES and Cipher::DES3
**
** OpenSSL 3 keeps three-key triple DES (DES-EDE3) in the default provider but
** moved single DES and two-key triple DES to the legacy provider. Every case
** below is carried out as DES-EDE3 over a 24-byte key: single DES uses the
** 8-byte key three times (which equals single DES), a two-key 3DES key becomes
** K1 K2 K1, and a three-key key is used as it is. So the default provider is
** enough and no legacy provider has to be loaded.
*/
/* Cipher::DES.encrypt(mode, key, data, iv) and the like, on the bytes:
** - the key: single DES takes its first 8 bytes; triple DES takes 16 (two
**   keys) or 24 (three keys). A shorter key gives nil.
** - ECB encrypts the first 8 bytes of the data, and gives nil for less.
** - CBC encrypts the whole data, whose length must be a multiple of 8; other
**   data gives as many NUL bytes as it has. An IV shorter than 8 bytes is
**   filled up with zero bytes. After a CBC run, the IV string holds the IV of
**   the next block (the last block of the ciphertext), so the next call
**   continues the chain; Cipher#update relies on this.
** - Another mode gives nil.
*/
static mrb_value ngx_des_run(mrb_state *mrb, int encrypt, int triple)
{
  mrb_value mode_s, key_s, data_s, iv_s, result;
  unsigned char k[24], ivbuf[8];
  const EVP_CIPHER *cipher;
  EVP_CIPHER_CTX *ctx;
  int is_cbc, inlen, outlen = 0, tmplen = 0;
  unsigned char *out;
  const unsigned char *next_iv;

  mrb_get_args(mrb, "SSSS", &mode_s, &key_s, &data_s, &iv_s);

  if (!triple) {
    if (RSTRING_LEN(key_s) < 8) {
      return mrb_nil_value();
    }
    memcpy(k, RSTRING_PTR(key_s), 8);
    memcpy(k + 8, RSTRING_PTR(key_s), 8);
    memcpy(k + 16, RSTRING_PTR(key_s), 8);
  } else if (RSTRING_LEN(key_s) == 16) {
    memcpy(k, RSTRING_PTR(key_s), 16);
    memcpy(k + 16, RSTRING_PTR(key_s), 8); /* K1 K2 K1 */
  } else if (RSTRING_LEN(key_s) == 24) {
    memcpy(k, RSTRING_PTR(key_s), 24);
  } else {
    return mrb_nil_value();
  }

  if (RSTRING_LEN(mode_s) == 3 && memcmp(RSTRING_PTR(mode_s), "CBC", 3) == 0) {
    is_cbc = 1;
    if (RSTRING_LEN(data_s) > INT_MAX - 16) {
      return mrb_nil_value();
    }
    inlen = (int)RSTRING_LEN(data_s);
    if (inlen % 8 != 0) {
      return mrb_str_new(mrb, NULL, inlen); /* NUL bytes; the IV is kept */
    }
    memset(ivbuf, 0, sizeof(ivbuf));
    memcpy(ivbuf, RSTRING_PTR(iv_s), (RSTRING_LEN(iv_s) < 8) ? (size_t)RSTRING_LEN(iv_s) : 8);
    cipher = EVP_des_ede3_cbc();
  } else if (RSTRING_LEN(mode_s) == 3 && memcmp(RSTRING_PTR(mode_s), "ECB", 3) == 0) {
    is_cbc = 0;
    if (RSTRING_LEN(data_s) < 8) {
      return mrb_nil_value();
    }
    inlen = 8;
    cipher = EVP_des_ede3_ecb();
  } else {
    return mrb_nil_value();
  }

  result = mrb_str_new(mrb, NULL, inlen);
  if (inlen == 0) {
    return result;
  }
  out = (unsigned char *)mrb_malloc(mrb, inlen + 16);
  ctx = EVP_CIPHER_CTX_new();
  if (ctx == NULL || EVP_CipherInit_ex(ctx, cipher, NULL, k, is_cbc ? ivbuf : NULL, encrypt) != 1 ||
      EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 ||
      EVP_CipherUpdate(ctx, out, &outlen, (const unsigned char *)RSTRING_PTR(data_s), inlen) != 1 ||
      EVP_CipherFinal_ex(ctx, out + outlen, &tmplen) != 1 || outlen + tmplen != inlen) {
    EVP_CIPHER_CTX_free(ctx);
    mrb_free(mrb, out);
    ERR_clear_error();
    return mrb_nil_value();
  }
  EVP_CIPHER_CTX_free(ctx);
  memcpy(RSTRING_PTR(result), out, inlen);
  mrb_free(mrb, out);

  if (is_cbc && !mrb_frozen_p(mrb_basic_ptr(iv_s))) {
    /* The last ciphertext block: the output when encrypting, the input when
    ** decrypting. */
    next_iv = (const unsigned char *)(encrypt ? RSTRING_PTR(result) : RSTRING_PTR(data_s)) + inlen - 8;
    memcpy(ivbuf, next_iv, 8);
    if (RSTRING_LEN(iv_s) != 8) {
      mrb_str_resize(mrb, iv_s, 8);
    }
    mrb_str_modify(mrb, mrb_str_ptr(iv_s));
    memcpy(RSTRING_PTR(iv_s), ivbuf, 8);
  }
  return result;
}

static mrb_value ps_des_encrypt(mrb_state *mrb, mrb_value self) { return ngx_des_run(mrb, 1, 0); }
static mrb_value ps_des_decrypt(mrb_state *mrb, mrb_value self) { return ngx_des_run(mrb, 0, 0); }
static mrb_value ps_des3_encrypt(mrb_state *mrb, mrb_value self) { return ngx_des_run(mrb, 1, 1); }
static mrb_value ps_des3_decrypt(mrb_state *mrb, mrb_value self) { return ngx_des_run(mrb, 0, 1); }

/*
** The parts of the API that hold plain values: the version, the exception
** classes, CtrDrbg#pers, the Cipher front end over DES and DES3, and how a
** PKey::EC is made from a curve name or a key. They keep the names, the
** arguments and the results that scripts of ngx_mruby 2.7 relied on.
*/

/* A method that returns one instance variable, and one that sets it. */
#define NGX_IV_READER(fn, ivar)                                                                      \
  static mrb_value fn(mrb_state *mrb, mrb_value self)                                                \
  {                                                                                                  \
    return mrb_iv_get(mrb, self, mrb_intern_lit(mrb, ivar));                                         \
  }
#define NGX_IV_WRITER(fn, ivar)                                                                      \
  static mrb_value fn(mrb_state *mrb, mrb_value self)                                                \
  {                                                                                                  \
    mrb_value v;                                                                                     \
                                                                                                     \
    mrb_get_args(mrb, "o", &v);                                                                      \
    mrb_iv_set(mrb, self, mrb_intern_lit(mrb, ivar), v);                                             \
    return v;                                                                                        \
  }

NGX_IV_READER(ps_drbg_pers, "@pers")

/* PolarSSL::Base64.encode(bytes) gives the Base64 text of the bytes, with
** padding and without line breaks. */
static mrb_value ps_base64_encode(mrb_state *mrb, mrb_value self)
{
  mrb_value in, out;
  mrb_int n;
  int len;

  mrb_get_args(mrb, "S", &in);
  n = RSTRING_LEN(in);
  if (n > (mrb_int)(INT_MAX / 4 * 3 - 3)) {
    mrb_raise(mrb, E_ARGUMENT_ERROR, "the data is too long to encode");
  }
  out = mrb_str_new(mrb, NULL, ((n + 2) / 3) * 4 + 1);
  len = EVP_EncodeBlock((unsigned char *)RSTRING_PTR(out), (const unsigned char *)RSTRING_PTR(in), (int)n);
  mrb_str_resize(mrb, out, len);
  return out;
}

static int ngx_base64_value(unsigned char c)
{
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

/* PolarSSL::Base64.decode(text) gives the bytes of a Base64 text. Line
** breaks (CR and LF) are skipped. A text whose length, without them, is not a
** multiple of 4, or that has a character outside the Base64 alphabet, or
** padding anywhere but at its end, gives an empty string. */
static mrb_value ps_base64_decode(mrb_state *mrb, mrb_value self)
{
  mrb_value in, out;
  const unsigned char *p;
  unsigned char *o;
  mrb_int i, n, count = 0, pad = 0, olen = 0;
  unsigned int acc = 0;

  mrb_get_args(mrb, "S", &in);
  p = (const unsigned char *)RSTRING_PTR(in);
  n = RSTRING_LEN(in);
  for (i = 0; i < n; i++) {
    if (p[i] == '\r' || p[i] == '\n') {
      continue;
    }
    if (p[i] == '=') {
      pad++;
    } else if (pad > 0 || ngx_base64_value(p[i]) < 0) {
      return mrb_str_new_lit(mrb, "");
    }
    count++;
  }
  if (count % 4 != 0 || pad > 2) {
    return mrb_str_new_lit(mrb, "");
  }

  out = mrb_str_new(mrb, NULL, count / 4 * 3);
  o = (unsigned char *)RSTRING_PTR(out);
  count = 0;
  for (i = 0; i < n; i++) {
    if (p[i] == '\r' || p[i] == '\n' || p[i] == '=') {
      continue;
    }
    acc = (acc << 6) | (unsigned int)ngx_base64_value(p[i]);
    if (++count % 4 == 0) {
      o[olen++] = (unsigned char)(acc >> 16);
      o[olen++] = (unsigned char)(acc >> 8);
      o[olen++] = (unsigned char)acc;
      acc = 0;
    }
  }
  if (count % 4 == 3) { /* one '=' */
    acc <<= 6;
    o[olen++] = (unsigned char)(acc >> 16);
    o[olen++] = (unsigned char)(acc >> 8);
  } else if (count % 4 == 2) { /* two '=' */
    acc <<= 12;
    o[olen++] = (unsigned char)(acc >> 16);
  }
  mrb_str_resize(mrb, out, olen);
  return out;
}

/* Cipher keeps the key, the data and the IV in two forms: the hex text that
** the script gave, and the bytes that the hex text stands for. */
NGX_IV_READER(ps_cipher_get_key, "@key")
NGX_IV_READER(ps_cipher_get_bkey, "@bkey")
NGX_IV_WRITER(ps_cipher_set_bkey, "@bkey")
NGX_IV_READER(ps_cipher_get_source, "@source")
NGX_IV_READER(ps_cipher_get_bsource, "@bsource")
NGX_IV_WRITER(ps_cipher_set_bsource, "@bsource")
NGX_IV_READER(ps_cipher_get_iv, "@iv")
NGX_IV_READER(ps_cipher_get_biv, "@biv")
NGX_IV_WRITER(ps_cipher_set_biv, "@biv")
NGX_IV_READER(ps_cipher_get_padding, "@padding")
NGX_IV_WRITER(ps_cipher_set_padding, "@padding")
NGX_IV_READER(ps_cipher_get_length, "@length")
NGX_IV_READER(ps_cipher_get_final, "@final")
NGX_IV_READER(ps_cipher_get_algorithm, "@algorithm")
NGX_IV_READER(ps_cipher_get_name, "@name")
NGX_IV_READER(ps_cipher_get_mode, "@mode")
NGX_IV_READER(ps_cipher_get_cipher, "@cipher")
NGX_IV_READER(ps_cipher_get_type, "@type")

NGX_IV_READER(ps_ec_get_curve, "@curve")
NGX_IV_READER(ps_ec_get_entropy, "@entropy")
NGX_IV_READER(ps_ec_get_ctr_drbg, "@ctr_drbg")
NGX_IV_READER(ps_ec_get_pem, "@pem")

static struct RClass *ngx_polarssl_class(mrb_state *mrb, const char *name)
{
  return mrb_class_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), name);
}

static struct RClass *ngx_cipher_class(mrb_state *mrb)
{
  return ngx_polarssl_class(mrb, "Cipher");
}

/* The algorithms that Cipher.new accepts, "<cipher>-<mode>". */
static const char *ngx_cipher_algorithms[] = {"DES-CBC", "DES-ECB", "DES3-CBC", "DES3-ECB", NULL};

static mrb_value ps_cipher_ciphers(mrb_state *mrb, mrb_value klass)
{
  mrb_value list = mrb_ary_new(mrb);
  int i;

  for (i = 0; ngx_cipher_algorithms[i] != NULL; i++) {
    mrb_ary_push(mrb, list, mrb_str_new_cstr(mrb, ngx_cipher_algorithms[i]));
  }
  return list;
}

/* The bytes that a hex text stands for, read as Array#pack("H*") reads it, so
** that an odd length or a letter outside a-f gives what it gave before. */
static mrb_value ngx_hex_decode(mrb_state *mrb, mrb_value hex)
{
  mrb_value text = mrb_obj_as_string(mrb, hex);
  mrb_value list = mrb_ary_new_from_values(mrb, 1, &text);

  return mrb_funcall(mrb, list, "pack", 1, mrb_str_new_lit(mrb, "H*"));
}

/* The uppercase hex of a byte string. */
static mrb_value ngx_hex_encode(mrb_state *mrb, mrb_value bytes)
{
  static const char digits[] = "0123456789ABCDEF";
  mrb_int i, n = RSTRING_LEN(bytes);
  mrb_value out = mrb_str_new(mrb, NULL, n * 2);
  const unsigned char *in = (const unsigned char *)RSTRING_PTR(bytes);
  char *o = RSTRING_PTR(out);

  for (i = 0; i < n; i++) {
    o[i * 2] = digits[in[i] >> 4];
    o[i * 2 + 1] = digits[in[i] & 0x0f];
  }
  return out;
}

/* key=, source= and iv= keep the hex text and the bytes it stands for. */
static mrb_value ngx_cipher_set_hex(mrb_state *mrb, mrb_value self, mrb_sym text_iv, mrb_sym bytes_iv)
{
  mrb_value hex;

  mrb_get_args(mrb, "o", &hex);
  mrb_iv_set(mrb, self, text_iv, hex);
  mrb_iv_set(mrb, self, bytes_iv, ngx_hex_decode(mrb, hex));
  return hex;
}

static mrb_value ps_cipher_set_key(mrb_state *mrb, mrb_value self)
{
  return ngx_cipher_set_hex(mrb, self, mrb_intern_lit(mrb, "@key"), mrb_intern_lit(mrb, "@bkey"));
}

static mrb_value ps_cipher_set_source(mrb_state *mrb, mrb_value self)
{
  return ngx_cipher_set_hex(mrb, self, mrb_intern_lit(mrb, "@source"), mrb_intern_lit(mrb, "@bsource"));
}

static mrb_value ps_cipher_set_iv(mrb_state *mrb, mrb_value self)
{
  return ngx_cipher_set_hex(mrb, self, mrb_intern_lit(mrb, "@iv"), mrb_intern_lit(mrb, "@biv"));
}

/* algorithm= takes "<cipher>-<mode>": the part before the dash names the class
** under Cipher that runs it (DES or DES3), and the part after it the mode. */
static mrb_value ps_cipher_set_algorithm(mrb_state *mrb, mrb_value self)
{
  mrb_value spec, parts, name, mode;

  mrb_get_args(mrb, "o", &spec);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@algorithm"), spec);
  parts = mrb_funcall(mrb, spec, "split", 1, mrb_str_new_lit(mrb, "-"));
  name = mrb_funcall(mrb, parts, "[]", 1, mrb_fixnum_value(0));
  mode = mrb_funcall(mrb, parts, "[]", 1, mrb_fixnum_value(1));
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@name"), name);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@mode"), mode);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@cipher"),
             mrb_funcall(mrb, mrb_obj_value(ngx_cipher_class(mrb)), "const_get", 1, name));
  return spec;
}

/* Cipher.new(algorithm) accepts only the names that Cipher.ciphers lists. */
static void ngx_cipher_init(mrb_state *mrb, mrb_value self, mrb_value algorithm)
{
  int i, known = 0;

  if (mrb_string_p(algorithm)) {
    for (i = 0; ngx_cipher_algorithms[i] != NULL; i++) {
      if (strlen(ngx_cipher_algorithms[i]) == (size_t)RSTRING_LEN(algorithm) &&
          memcmp(ngx_cipher_algorithms[i], RSTRING_PTR(algorithm), RSTRING_LEN(algorithm)) == 0) {
        known = 1;
        break;
      }
    }
  }
  if (!known) {
    mrb_raise(mrb, ngx_polarssl_class(mrb, "CipherError"), "Cipher not found");
  }
  mrb_funcall(mrb, self, "algorithm=", 1, algorithm);
}

static mrb_value ps_cipher_initialize(mrb_state *mrb, mrb_value self)
{
  mrb_value algorithm;

  mrb_get_args(mrb, "o", &algorithm);
  ngx_cipher_init(mrb, self, algorithm);
  return self;
}

static mrb_value ps_cipher_encrypt_mode(mrb_state *mrb, mrb_value self)
{
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@type"), mrb_symbol_value(mrb_intern_lit(mrb, "encrypt")));
  return self;
}

static mrb_value ps_cipher_decrypt_mode(mrb_state *mrb, mrb_value self)
{
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@type"), mrb_symbol_value(mrb_intern_lit(mrb, "decrypt")));
  return self;
}

/* update(hex = nil) runs the direction that encrypt or decrypt chose over the
** data (a hex argument replaces it first) with the cipher class of the
** algorithm, and returns the result as uppercase hex. The IV string is passed
** as it is, so the CBC IV that the class leaves in it carries to the next
** update. */
static mrb_value ps_cipher_update(mrb_state *mrb, mrb_value self)
{
  mrb_value data = mrb_nil_value();
  mrb_value args[5], out;

  mrb_get_args(mrb, "|o", &data);
  if (mrb_test(data)) {
    mrb_funcall(mrb, self, "source=", 1, data);
  }
  args[0] = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@type"));
  if (!mrb_symbol_p(args[0])) {
    mrb_raise(mrb, E_NOMETHOD_ERROR, "no direction was chosen; call encrypt or decrypt before update");
  }
  args[1] = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@mode"));
  args[2] = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@bkey"));
  args[3] = mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@bsource"));
  args[4] = mrb_obj_as_string(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@biv")));
  out = mrb_funcall_argv(mrb, mrb_iv_get(mrb, self, mrb_intern_lit(mrb, "@cipher")), mrb_intern_lit(mrb, "send"), 5,
                         args);
  return ngx_hex_encode(mrb, mrb_obj_as_string(mrb, out));
}

/* Cipher::DES.new(mode) and Cipher::DES3.new(mode) are Cipher.new of
** "DES-<mode>" and "DES3-<mode>", and their name is the class's. */
static mrb_value ngx_cipher_sub_initialize(mrb_state *mrb, mrb_value self, const char *name)
{
  mrb_value mode, algorithm;

  mrb_get_args(mrb, "o", &mode);
  algorithm = mrb_str_new_cstr(mrb, name);
  mrb_str_cat_lit(mrb, algorithm, "-");
  mrb_str_cat_str(mrb, algorithm, mrb_obj_as_string(mrb, mode));
  ngx_cipher_init(mrb, self, algorithm);
  return self;
}

static mrb_value ps_des_initialize(mrb_state *mrb, mrb_value self)
{
  return ngx_cipher_sub_initialize(mrb, self, "DES");
}

static mrb_value ps_des3_initialize(mrb_state *mrb, mrb_value self)
{
  return ngx_cipher_sub_initialize(mrb, self, "DES3");
}

static mrb_value ps_des_name(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, "DES");
}

static mrb_value ps_des3_name(mrb_state *mrb, mrb_value self)
{
  return mrb_str_new_lit(mrb, "DES3");
}

/* check_pem(arg) takes arg as a curve name when EC::CURVES has it, and sets
** curve to its id; any other value is loaded as a key. */
static mrb_value ps_ec_check_pem(mrb_state *mrb, mrb_value self)
{
  mrb_value arg, curves, curve;
  struct RClass *ec = mrb_class_get_under(mrb, mrb_module_get_under(mrb, mrb_module_get(mrb, "PolarSSL"), "PKey"), "EC");

  mrb_get_args(mrb, "o", &arg);
  curves = mrb_const_get(mrb, mrb_obj_value(ec), mrb_intern_lit(mrb, "CURVES"));
  curve = mrb_funcall(mrb, curves, "[]", 1, arg);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@curve"), curve);
  if (mrb_nil_p(curve)) {
    return mrb_funcall(mrb, self, "load_pem", 1, arg);
  }
  return mrb_nil_value();
}

/* PKey::EC.new(curve_or_key = "secp256k1") makes an EC with its own Entropy
** and CtrDrbg, then reads the argument with check_pem. */
static mrb_value ps_ec_initialize(mrb_state *mrb, mrb_value self)
{
  mrb_value arg = mrb_str_new_lit(mrb, "secp256k1");
  mrb_value entropy, drbg_args[2];

  mrb_get_args(mrb, "|o", &arg);
  ps_ec_alloc(mrb, self);
  entropy = mrb_obj_new(mrb, ngx_polarssl_class(mrb, "Entropy"), 0, NULL);
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@entropy"), entropy);
  drbg_args[0] = entropy;
  drbg_args[1] = mrb_str_new_lit(mrb, "ecdsa");
  mrb_iv_set(mrb, self, mrb_intern_lit(mrb, "@ctr_drbg"),
             mrb_obj_new(mrb, ngx_polarssl_class(mrb, "CtrDrbg"), 2, drbg_args));
  mrb_funcall(mrb, self, "check_pem", 1, arg);
  return self;
}

void mrb_mruby_polarssl_gem_init(mrb_state *mrb)
{
  struct RClass *mod, *entropy_c, *drbg_c, *ssl_c, *pkey_mod, *ec_c, *cipher_c, *des_c, *des3_c;

  mod = mrb_define_module(mrb, "PolarSSL");
  mrb_define_const(mrb, mod, "VERSION", mrb_str_new_lit(mrb, "0.0.1"));
  mrb_define_class_under(mrb, mod, "MallocFailed", E_STANDARD_ERROR);
  mrb_define_class_under(mrb, mod, "NetWantRead", E_STANDARD_ERROR);
  mrb_define_class_under(mrb, mod, "NetWantWrite", E_STANDARD_ERROR);
  mrb_define_class_under(mrb, mod, "CipherError", E_STANDARD_ERROR);
  pkey_mod = mrb_define_module_under(mrb, mod, "PKey");
  {
    struct RClass *b64 = mrb_define_module_under(mrb, mod, "Base64");

    mrb_define_module_function(mrb, b64, "encode", ps_base64_encode, MRB_ARGS_REQ(1));
    mrb_define_module_function(mrb, b64, "decode", ps_base64_decode, MRB_ARGS_REQ(1));
  }

  entropy_c = mrb_define_class_under(mrb, mod, "Entropy", mrb->object_class);
  MRB_SET_INSTANCE_TT(entropy_c, MRB_TT_DATA);
  mrb_define_method(mrb, entropy_c, "initialize", ps_entropy_initialize, MRB_ARGS_NONE());
  mrb_define_method(mrb, entropy_c, "gather", ps_entropy_gather, MRB_ARGS_NONE());

  drbg_c = mrb_define_class_under(mrb, mod, "CtrDrbg", mrb->object_class);
  MRB_SET_INSTANCE_TT(drbg_c, MRB_TT_DATA);
  mrb_define_method(mrb, drbg_c, "initialize", ps_drbg_initialize, MRB_ARGS_REQ(1) | MRB_ARGS_OPT(1));
  mrb_define_method(mrb, drbg_c, "pers", ps_drbg_pers, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, drbg_c, "self_test", ps_drbg_self_test, MRB_ARGS_NONE());

  ssl_c = mrb_define_class_under(mrb, mod, "SSL", mrb->object_class);
  MRB_SET_INSTANCE_TT(ssl_c, MRB_TT_DATA);
  mrb_define_class_under(mrb, ssl_c, "Error", E_RUNTIME_ERROR);
  mrb_define_method(mrb, ssl_c, "initialize", ps_ssl_initialize, MRB_ARGS_NONE());
  mrb_define_const(mrb, ssl_c, "SSL_IS_CLIENT", mrb_fixnum_value(NGX_POLARSSL_IS_CLIENT));
  mrb_define_const(mrb, ssl_c, "SSL_VERIFY_NONE", mrb_fixnum_value(NGX_POLARSSL_VERIFY_NONE));
  mrb_define_const(mrb, ssl_c, "SSL_VERIFY_OPTIONAL", mrb_fixnum_value(NGX_POLARSSL_VERIFY_OPTIONAL));
  mrb_define_const(mrb, ssl_c, "SSL_VERIFY_REQUIRED", mrb_fixnum_value(NGX_POLARSSL_VERIFY_REQUIRED));
  mrb_define_method(mrb, ssl_c, "set_endpoint", ps_ssl_set_endpoint, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_authmode", ps_ssl_set_authmode, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_rng", ps_ssl_set_rng, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_socket", ps_ssl_set_socket, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_hostname", ps_ssl_set_hostname, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_ca_file", ps_ssl_set_ca_file, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "set_ca_path", ps_ssl_set_ca_path, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "handshake", ps_ssl_handshake, MRB_ARGS_NONE());
  mrb_define_method(mrb, ssl_c, "write", ps_ssl_write, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "read", ps_ssl_read, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ssl_c, "bytes_available", ps_ssl_bytes_available, MRB_ARGS_NONE());
  mrb_define_method(mrb, ssl_c, "fileno", ps_ssl_fileno, MRB_ARGS_NONE());
  mrb_define_method(mrb, ssl_c, "close_notify", ps_ssl_close_notify, MRB_ARGS_NONE());
  mrb_define_method(mrb, ssl_c, "close", ps_ssl_close, MRB_ARGS_NONE());

  ec_c = mrb_define_class_under(mrb, pkey_mod, "EC", mrb->object_class);
  MRB_SET_INSTANCE_TT(ec_c, MRB_TT_DATA);
  {
    mrb_value curves = mrb_hash_new(mrb);
    size_t i;

    for (i = 0; i < NGX_EC_CURVES_N; i++) {
      mrb_define_const(mrb, ec_c, ngx_ec_curves[i].constant, mrb_fixnum_value(ngx_ec_curves[i].id));
      mrb_hash_set(mrb, curves, mrb_str_new_cstr(mrb, ngx_ec_curves[i].name),
                   mrb_fixnum_value(ngx_ec_curves[i].id));
    }
    mrb_define_const(mrb, ec_c, "CURVES", curves);
  }
  mrb_define_method(mrb, ec_c, "initialize", ps_ec_initialize, MRB_ARGS_OPT(1));
  mrb_define_method(mrb, ec_c, "check_pem", ps_ec_check_pem, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ec_c, "curve", ps_ec_get_curve, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "entropy", ps_ec_get_entropy, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "ctr_drbg", ps_ec_get_ctr_drbg, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "pem", ps_ec_get_pem, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "alloc", ps_ec_alloc, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "generate_key", ps_ec_generate_key, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "load_pem", ps_ec_load_pem, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, ec_c, "public_key", ps_ec_public_key, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "private_key", ps_ec_private_key, MRB_ARGS_NONE());
  mrb_define_method(mrb, ec_c, "sign", ps_ec_sign, MRB_ARGS_REQ(1));

  cipher_c = mrb_define_class_under(mrb, mod, "Cipher", mrb->object_class);
  mrb_define_class_method(mrb, cipher_c, "ciphers", ps_cipher_ciphers, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "initialize", ps_cipher_initialize, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "padding", ps_cipher_get_padding, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "padding=", ps_cipher_set_padding, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "key", ps_cipher_get_key, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "key=", ps_cipher_set_key, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "bkey", ps_cipher_get_bkey, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "bkey=", ps_cipher_set_bkey, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "source", ps_cipher_get_source, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "source=", ps_cipher_set_source, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "bsource", ps_cipher_get_bsource, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "bsource=", ps_cipher_set_bsource, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "iv", ps_cipher_get_iv, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "iv=", ps_cipher_set_iv, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "biv", ps_cipher_get_biv, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "biv=", ps_cipher_set_biv, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "length", ps_cipher_get_length, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "algorithm", ps_cipher_get_algorithm, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "algorithm=", ps_cipher_set_algorithm, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, cipher_c, "name", ps_cipher_get_name, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "mode", ps_cipher_get_mode, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "final", ps_cipher_get_final, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "cipher", ps_cipher_get_cipher, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "type", ps_cipher_get_type, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "encrypt", ps_cipher_encrypt_mode, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "decrypt", ps_cipher_decrypt_mode, MRB_ARGS_NONE());
  mrb_define_method(mrb, cipher_c, "update", ps_cipher_update, MRB_ARGS_OPT(1));

  des_c = mrb_define_class_under(mrb, cipher_c, "DES", cipher_c);
  mrb_define_method(mrb, des_c, "initialize", ps_des_initialize, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, des_c, "name", ps_des_name, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, des_c, "encrypt", ps_des_encrypt, MRB_ARGS_REQ(4));
  mrb_define_class_method(mrb, des_c, "decrypt", ps_des_decrypt, MRB_ARGS_REQ(4));

  des3_c = mrb_define_class_under(mrb, cipher_c, "DES3", cipher_c);
  mrb_define_method(mrb, des3_c, "initialize", ps_des3_initialize, MRB_ARGS_REQ(1));
  mrb_define_method(mrb, des3_c, "name", ps_des3_name, MRB_ARGS_NONE());
  mrb_define_class_method(mrb, des3_c, "encrypt", ps_des3_encrypt, MRB_ARGS_REQ(4));
  mrb_define_class_method(mrb, des3_c, "decrypt", ps_des3_decrypt, MRB_ARGS_REQ(4));
}

void mrb_mruby_polarssl_gem_final(mrb_state *mrb) {}
