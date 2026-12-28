/*
 * A header filter for the tests that answers a response with a status instead
 * of sending its header, as the image filter of nginx does with 415 for an
 * image larger than image_filter_buffer. The tests use it in place of that
 * filter, which needs libgd.
 *
 *   test_status_filter STATUS [always];     context: location
 *
 * The filter returns STATUS for the first header of a request. Like the image
 * filter, it keeps a module context then, and lets the next header pass, which
 * is that of the response for STATUS. With "always" it returns STATUS for
 * each header.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

typedef struct {
  ngx_uint_t status;
  ngx_flag_t always;
} ngx_http_test_status_filter_conf_t;

static void *ngx_http_test_status_filter_create_conf(ngx_conf_t *cf);
static char *ngx_http_test_status_filter(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_http_test_status_filter_init(ngx_conf_t *cf);

static ngx_command_t ngx_http_test_status_filter_commands[] = {
    {ngx_string("test_status_filter"), NGX_HTTP_LOC_CONF | NGX_CONF_TAKE12, ngx_http_test_status_filter,
     NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},
    ngx_null_command};

static ngx_http_module_t ngx_http_test_status_filter_module_ctx = {
    NULL,                                    /* preconfiguration */
    ngx_http_test_status_filter_init,        /* postconfiguration */
    NULL,                                    /* create main configuration */
    NULL,                                    /* init main configuration */
    NULL,                                    /* create server configuration */
    NULL,                                    /* merge server configuration */
    ngx_http_test_status_filter_create_conf, /* create location configuration */
    NULL                                     /* merge location configuration */
};

ngx_module_t ngx_http_test_status_filter_module = {NGX_MODULE_V1,
                                                   &ngx_http_test_status_filter_module_ctx, /* module context */
                                                   ngx_http_test_status_filter_commands,    /* module directives */
                                                   NGX_HTTP_MODULE,                         /* module type */
                                                   NULL,                                    /* init master */
                                                   NULL,                                    /* init module */
                                                   NULL,                                    /* init process */
                                                   NULL,                                    /* init thread */
                                                   NULL,                                    /* exit thread */
                                                   NULL,                                    /* exit process */
                                                   NULL,                                    /* exit master */
                                                   NGX_MODULE_V1_PADDING};

static ngx_http_output_header_filter_pt ngx_http_next_header_filter;

static ngx_int_t ngx_http_test_status_header_filter(ngx_http_request_t *r)
{
  ngx_http_test_status_filter_conf_t *conf = ngx_http_get_module_loc_conf(r, ngx_http_test_status_filter_module);

  if (conf->status == 0) {
    return ngx_http_next_header_filter(r);
  }

  if (!conf->always && ngx_http_get_module_ctx(r, ngx_http_test_status_filter_module) != NULL) {
    ngx_http_set_ctx(r, NULL, ngx_http_test_status_filter_module);
    return ngx_http_next_header_filter(r);
  }

  ngx_http_set_ctx(r, conf, ngx_http_test_status_filter_module);

  return (ngx_int_t)conf->status;
}

static void *ngx_http_test_status_filter_create_conf(ngx_conf_t *cf)
{
  return ngx_pcalloc(cf->pool, sizeof(ngx_http_test_status_filter_conf_t));
}

static char *ngx_http_test_status_filter(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
  ngx_http_test_status_filter_conf_t *tcf = conf;
  ngx_str_t *value = cf->args->elts;
  ngx_int_t status = ngx_atoi(value[1].data, value[1].len);

  if (status == NGX_ERROR || (cf->args->nelts == 3 && ngx_strcmp(value[2].data, "always") != 0)) {
    return "has an invalid parameter";
  }
  tcf->status = status;
  tcf->always = cf->args->nelts == 3;

  return NGX_CONF_OK;
}

static ngx_int_t ngx_http_test_status_filter_init(ngx_conf_t *cf)
{
  ngx_http_next_header_filter = ngx_http_top_header_filter;
  ngx_http_top_header_filter = ngx_http_test_status_header_filter;

  return NGX_OK;
}
