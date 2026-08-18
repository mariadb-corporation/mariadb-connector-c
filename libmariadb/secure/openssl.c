/************************************************************************************
  Copyright (C) 2012 Monty Program AB
  Copyright (C) 2014, 2026 MariaDB plc

  This library is free software; you can redistribute it and/or
  modify it under the terms of the GNU Library General Public
  License as published by the Free Software Foundation; either
  version 2 of the License, or (at your option) any later version.

  This library is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
  Library General Public License for more details.

  You should have received a copy of the GNU Library General Public
  License along with this library; if not see <http://www.gnu.org/licenses>
  or write to the Free Software Foundation, Inc.,
  51 Franklin St., Fifth Floor, Boston, MA 02110, USA

 *************************************************************************************/

/*
  Fix build with OpenSSL 4.1.0, which deprecates X509_check_host() and
  X509_check_ip_asc(): keep the API level at 1.1.0 to avoid -Werror failures.
*/
#ifndef OPENSSL_API_COMPAT
#define OPENSSL_API_COMPAT 0x10100000L
#endif

#include <ma_global.h>
#include <ma_sys.h>
#include <ma_common.h>
#include <ma_pvio.h>
#include <errmsg.h>
#include <string.h>
#include <mysql/client_plugin.h>
#include <string.h>
#include <openssl/ssl.h> /* SSL and SSL_CTX */
#include <openssl/err.h> /* error reporting */
#include <openssl/conf.h>
#include <openssl/md4.h>
#include <ma_tls.h>
#if OPENSSL_VERSION_NUMBER < 0x10100000L
#include <time.h>
#endif
#include <ma_crypt.h>

#if defined(_WIN32) && !defined(_OPENSSL_Applink) && defined(HAVE_OPENSSL_APPLINK_C)
#include <openssl/applink.c>
#endif

#if OPENSSL_VERSION_NUMBER >= 0x10002000L && !defined(LIBRESSL_VERSION_NUMBER)
#include <openssl/x509v3.h>
#define HAVE_OPENSSL_CHECK_HOST 1
#endif

#if OPENSSL_VERSION_NUMBER >= 0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
#define HAVE_OPENSSL_1_1_API
#endif

/* OpenSSL 1.1.0 and LibreSSL 2.7.0 made BIO_METHOD opaque and introduced
   the BIO_meth_new()/BIO_{get,set}_data()/BIO_set_init() accessor API. We
   use it to build a custom BIO that routes TLS traffic through the pvio
   read/write methods. */
#if OPENSSL_VERSION_NUMBER >= 0x10100000L || \
    (defined(LIBRESSL_VERSION_NUMBER) && LIBRESSL_VERSION_NUMBER >= 0x2070000fL)
#define HAVE_BIO_METH_NEW 1
#endif

#if OPENSSL_VERSION_NUMBER < 0x10101000L || defined(LIBRESSL_VERSION_NUMBER)
/* introduced in OpenSSL 1.1.1. Assuming a session is resumable only costs a
   handshake we would have done anyway */
#define SSL_SESSION_is_resumable(S) 1
#endif

#if OPENSSL_VERSION_NUMBER < 0x30400000L
#define SSL_SESSION_get_time_ex(S) SSL_SESSION_get_time(S)
#endif

#if OPENSSL_VERSION_NUMBER < 0x10000000L
#define SSL_OP_NO_TLSv1_1 0L
#define SSL_OP_NO_TLSv1_2 0L
#define CRYPTO_THREADID_set_callback CRYPTO_set_id_callback
#define CRYPTO_THREADID_get_callback CRYPTO_get_id_callback
#endif

#ifndef SSL_OP_IGNORE_UNEXPECTED_EOF
#define SSL_OP_IGNORE_UNEXPECTED_EOF 0
#endif

#ifndef HAVE_OPENSSL_DEFAULT
#include <memory.h>
#define ma_malloc(A,B) malloc((A))
#undef ma_free
#define ma_free(A) free((A))
#define ma_snprintf snprintf
#define ma_vsnprintf vsnprintf
#undef SAFE_MUTEX
#endif
#include <ma_pthread.h>

#include <mariadb_async.h>
#include <ma_context.h>

extern my_bool ma_tls_initialized;
extern unsigned int mariadb_deinitialize_ssl;

#define MAX_SSL_ERR_LEN 100
char tls_library_version[TLS_VERSION_LENGTH];

static pthread_mutex_t LOCK_openssl_config;
#ifndef HAVE_OPENSSL_1_1_API
static pthread_mutex_t *LOCK_crypto= NULL;
#endif
/* Custom BIO that funnels all TLS traffic through the pvio read/write
   methods (and therefore through the always non-blocking socket and its
   poll()/select() based timeout handling). */
#ifndef HAVE_BIO_METH_NEW
/* Pre-1.1 OpenSSL: BIO_METHOD is a public struct and lacks the accessors. */
#define BIO_get_data(b)      ((b)->ptr)
#define BIO_set_data(b, v)   ((b)->ptr= (v))
#define BIO_set_init(b, v)   ((b)->init= (v))
#endif

static int ma_bio_read(BIO *bio, char *buf, int size);
static int ma_bio_write(BIO *bio, const char *buf, int size);
static long ma_bio_ctrl(BIO *bio, int cmd, long larg, void *parg);
static int ma_bio_create(BIO *bio);
static int ma_bio_destroy(BIO *bio);

#ifdef HAVE_BIO_METH_NEW
static BIO_METHOD *ma_BIO_method= NULL;
#define MA_BIO_METHOD ma_BIO_method
#else
static BIO_METHOD ma_BIO_method;
#define MA_BIO_METHOD (&ma_BIO_method)
#endif

static int ma_verification_callback(int preverify_ok, X509_STORE_CTX *ctx);

/* {{{ custom BIO routing TLS traffic through the pvio read/write methods */
/*
   pvio_socket_read/write block internally on the always non-blocking socket:
   in synchronous mode via poll()/select(), in asynchronous mode by suspending
   the fiber (my_context_yield()) inside ma_pvio_wait_io_or_timeout().  Either
   way OpenSSL sees an ordinary blocking transport, so a single SSL_read()/
   SSL_write() is enough and there is no async-specific BIO path.
*/
static int ma_bio_read(BIO *bio, char *buf, int size)
{
  MARIADB_PVIO *pvio= (MARIADB_PVIO *)BIO_get_data(bio);
  BIO_clear_retry_flags(bio);
  return (int)pvio->methods->read(pvio, (uchar *)buf, (size_t)size);
}

static int ma_bio_write(BIO *bio, const char *buf, int size)
{
  MARIADB_PVIO *pvio= (MARIADB_PVIO *)BIO_get_data(bio);
  BIO_clear_retry_flags(bio);
  return (int)pvio->methods->write(pvio, (const uchar *)buf, (size_t)size);
}

static long ma_bio_ctrl(BIO *bio __attribute__((unused)),
                        int cmd,
                        long larg __attribute__((unused)),
                        void *parg __attribute__((unused)))
{
  switch (cmd)
  {
  case BIO_CTRL_FLUSH:
  case BIO_CTRL_DUP:
    return 1;
  default:
    return 0;
  }
}

static int ma_bio_create(BIO *bio)
{
  BIO_set_init(bio, 1);
  BIO_set_data(bio, NULL);
  return 1;
}

static int ma_bio_destroy(BIO *bio)
{
  if (bio)
    BIO_set_data(bio, NULL);
  return 1;
}

/* Build the custom BIO_METHOD once at library initialization. */
static int ma_bio_method_init(void)
{
#ifdef HAVE_BIO_METH_NEW
  if (ma_BIO_method)
    return 0;
  ma_BIO_method= BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK,
                              "mariadb pvio");
  if (!ma_BIO_method)
    return 1;
  BIO_meth_set_write(ma_BIO_method, ma_bio_write);
  BIO_meth_set_read(ma_BIO_method, ma_bio_read);
  BIO_meth_set_ctrl(ma_BIO_method, ma_bio_ctrl);
  BIO_meth_set_create(ma_BIO_method, ma_bio_create);
  BIO_meth_set_destroy(ma_BIO_method, ma_bio_destroy);
#else
  memset(&ma_BIO_method, 0, sizeof(ma_BIO_method));
  ma_BIO_method.type= BIO_TYPE_SOURCE_SINK;
  ma_BIO_method.name= "mariadb pvio";
  ma_BIO_method.bwrite= ma_bio_write;
  ma_BIO_method.bread= ma_bio_read;
  ma_BIO_method.ctrl= ma_bio_ctrl;
  ma_BIO_method.create= ma_bio_create;
  ma_BIO_method.destroy= ma_bio_destroy;
#endif
  return 0;
}

static void ma_bio_method_deinit(void)
{
#ifdef HAVE_BIO_METH_NEW
  if (ma_BIO_method)
  {
    BIO_meth_free(ma_BIO_method);
    ma_BIO_method= NULL;
  }
#endif
}
/* }}} */

static long ma_tls_version_options(const char *version)
{
  long protocol_options,
       disable_all_protocols;

  protocol_options= disable_all_protocols=
    SSL_OP_NO_SSLv2 |
    SSL_OP_NO_SSLv3 |
    SSL_OP_NO_TLSv1 |
    SSL_OP_NO_TLSv1_1 |
    SSL_OP_NO_TLSv1_2
#ifdef TLS1_3_VERSION
    | SSL_OP_NO_TLSv1_3
#endif
    ;

  if (!version)
    return 0;

  if (strstr(version, "TLSv1.1"))
    protocol_options&= ~SSL_OP_NO_TLSv1_1;
  if (strstr(version, "TLSv1.2"))
    protocol_options&= ~SSL_OP_NO_TLSv1_2;
#ifdef TLS1_3_VERSION
  if (strstr(version, "TLSv1.3"))
    protocol_options&= ~SSL_OP_NO_TLSv1_3;
#endif

  if (protocol_options != disable_all_protocols)
    return protocol_options | SSL_OP_IGNORE_UNEXPECTED_EOF;
  return 0;
}

static void ma_tls_set_error(MYSQL *mysql)
{
  ulong ssl_errno= ERR_get_error();
  char  ssl_error[MAX_SSL_ERR_LEN];
  const char *ssl_error_reason;
  MARIADB_PVIO *pvio= mysql->net.pvio;
  int save_errno= errno;

  if (ssl_errno && (ssl_error_reason= ERR_reason_error_string(ssl_errno)))
  {
    pvio->set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN, 
                   0, ssl_error_reason);
    return;
  } else if (!save_errno) {
    pvio->set_error(mysql, CR_SERVER_LOST, SQLSTATE_UNKNOWN,
                    ER(CR_SERVER_LOST));
    return;
  }

  strerror_r(save_errno, ssl_error, MAX_SSL_ERR_LEN);
  pvio->set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN, "TLS/SSL error: %s (%d)",
                  ssl_error, save_errno);
  return;
}

#ifndef HAVE_OPENSSL_1_1_API
static void my_cb_locking(int mode, int n,
                          const char *file __attribute__((unused)),
                          int line __attribute__((unused)))
{
  if (mode & CRYPTO_LOCK)
    pthread_mutex_lock(&LOCK_crypto[n]);
  else
    pthread_mutex_unlock(&LOCK_crypto[n]);
}

static int ssl_thread_init()
{
  if (LOCK_crypto == NULL)
  {
    int i, max= CRYPTO_num_locks();

    if (!(LOCK_crypto=
           (pthread_mutex_t *)ma_malloc(sizeof(pthread_mutex_t) * max, MYF(0))))
      return 1;

    for (i=0; i < max; i++)
      pthread_mutex_init(&LOCK_crypto[i], NULL);

    CRYPTO_set_locking_callback(my_cb_locking);
  }
  return 0;
}
#endif

#if defined(_WIN32) || !defined(DISABLE_SIGPIPE)
#define disable_sigpipe()
#else
#include  <signal.h>
static void ma_sigpipe_handler()
{
}

static void disable_sigpipe()
{
  struct sigaction old_handler, new_handler={NULL};
  if (!sigaction (SIGPIPE, NULL, &old_handler) &&
    !old_handler.sa_handler)
  {
    new_handler.sa_handler= ma_sigpipe_handler;
    new_handler.sa_flags= 0;
    if (!sigemptyset(&new_handler.sa_mask))
      sigaction(SIGPIPE, &new_handler, NULL);
  }
}
#endif

/*
  Initializes SSL

  SYNOPSIS
    my_ssl_start
      mysql        connection handle

  RETURN VALUES
    0  success
    1  error
*/
int ma_tls_start(char *errmsg __attribute__((unused)), size_t errmsg_len __attribute__((unused)))
{
  int rc= 1;
  char *p;
  if (ma_tls_initialized)
    return 0;

  /* lock mutex to prevent multiple initialization */
  pthread_mutex_init(&LOCK_openssl_config, NULL);
  pthread_mutex_lock(&LOCK_openssl_config);
#ifdef HAVE_OPENSSL_1_1_API
  if (!OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL))
    goto end;
#else
  if (ssl_thread_init())
  {
    strncpy(errmsg, "Not enough memory", errmsg_len);
    goto end;
  }
  SSL_library_init();
#if SSLEAY_VERSION_NUMBER >= 0x00907000L
  OPENSSL_config(NULL);
#endif
#endif
#ifndef HAVE_OPENSSL_1_1_API
  /* load errors */
  SSL_load_error_strings();
  /* digests and ciphers */
  OpenSSL_add_all_algorithms();
#endif
  disable_sigpipe();
  if (ma_bio_method_init())
    goto end;
  snprintf(tls_library_version, TLS_VERSION_LENGTH - 1, "%s",
#if defined(LIBRESSL_VERSION_NUMBER) || !defined(HAVE_OPENSSL_1_1_API)
           SSLeay_version(SSLEAY_VERSION));
#else
           OpenSSL_version(OPENSSL_VERSION));
#endif
  /* remove date from version */
  if ((p= strstr(tls_library_version, "  ")))
    *p= 0;
  rc= 0;
  ma_tls_initialized= TRUE;
end:
  pthread_mutex_unlock(&LOCK_openssl_config);
  return rc;
}

/*
   Release SSL and free resources
   Will be automatically executed by 
   mysql_server_end() function

   SYNOPSIS
     my_ssl_end()
       void

   RETURN VALUES
     void
*/
void ma_tls_end()
{
  if (ma_tls_initialized)
  {
#ifndef HAVE_OPENSSL_1_1_API
    if (LOCK_crypto)
    {
      int i;
      CRYPTO_set_locking_callback(NULL);
      CRYPTO_THREADID_set_callback(NULL);

      for (i=0; i < CRYPTO_num_locks(); i++)
        pthread_mutex_destroy(&LOCK_crypto[i]);
      ma_free((gptr)LOCK_crypto);
      LOCK_crypto= NULL;
    }
#endif
    if (mariadb_deinitialize_ssl)
    {
#ifndef HAVE_OPENSSL_1_1_API
      ERR_remove_thread_state(NULL);
      EVP_cleanup();
      CRYPTO_cleanup_all_ex_data();
      ERR_free_strings();
      CONF_modules_free();
      CONF_modules_unload(1);
#endif
    }
    ma_bio_method_deinit();
    ma_tls_initialized= FALSE;
    pthread_mutex_destroy(&LOCK_openssl_config);
  }
  return;
}

int ma_tls_get_password(char *buf, int size,
                        int rwflag __attribute__((unused)),
                        void *userdata)
{
  memset(buf, 0, size);
  if (userdata)
    strncpy(buf, (char *)userdata, size);
  return (int)strlen(buf);
}


static int ma_tls_set_certs(MYSQL *mysql, SSL_CTX *ctx)
{
  char *certfile= mysql->options.ssl_cert,
       *keyfile= mysql->options.ssl_key;
  char *pw= (mysql->options.extension) ?
            mysql->options.extension->tls_pw : NULL;

  /* add cipher */
  if ((mysql->options.ssl_cipher &&
        mysql->options.ssl_cipher[0] != 0))
  {
    if(
#ifdef TLS1_3_VERSION
       SSL_CTX_set_ciphersuites(ctx, mysql->options.ssl_cipher) == 0 &&
#endif
       SSL_CTX_set_cipher_list(ctx, mysql->options.ssl_cipher) == 0)
      goto error;
  }

  /* ca_file and ca_path */
  if (!SSL_CTX_load_verify_locations(ctx,
                                    mysql->options.ssl_ca,
                                    mysql->options.ssl_capath))
  {
    if (mysql->options.ssl_ca || mysql->options.ssl_capath)
      goto error;
    if (SSL_CTX_set_default_verify_paths(ctx) == 0)
      goto error;
  }

  if (mysql->options.extension &&
     (mysql->options.extension->ssl_crl || mysql->options.extension->ssl_crlpath))
  {
    X509_STORE *certstore;

    if ((certstore= SSL_CTX_get_cert_store(ctx)))
    {
      if (X509_STORE_load_locations(certstore, mysql->options.extension->ssl_crl,
                                               mysql->options.extension->ssl_crlpath) == 0)
        goto error;

      if (X509_STORE_set_flags(certstore, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) == 0)
        goto error;
    }
  } 

  if (keyfile && !certfile)
    certfile= keyfile;
  if (certfile && !keyfile)
    keyfile= certfile;

  /* set cert */
  if (certfile  && certfile[0] != 0)
  {
    if (SSL_CTX_use_certificate_chain_file(ctx, certfile) != 1)
    {
      goto error; 
    }
  }

  if (keyfile && keyfile[0])
  {
    FILE *fp;
    if ((fp= fopen(keyfile, "rb")))
    {
      EVP_PKEY *key= EVP_PKEY_new();
      PEM_read_PrivateKey(fp, &key, NULL, pw);
      fclose(fp);
      if (SSL_CTX_use_PrivateKey(ctx, key) != 1)
      {
        unsigned long err= ERR_peek_error();
        EVP_PKEY_free(key);
        if (!(ERR_GET_LIB(err) == ERR_LIB_X509 &&
	            ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE))
          goto error;
      }
      EVP_PKEY_free(key);
    } else {
      my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN, 
                   CER(CR_FILE_NOT_FOUND), keyfile);
      return 1;
    }
  }
  /* verify key */
  if (certfile && SSL_CTX_check_private_key(ctx) != 1)
    goto error;
  
  SSL_CTX_set_verify(ctx, (mysql->options.ssl_ca || mysql->options.ssl_capath) ? 
                     SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
  return 0;

error:
  ma_tls_set_error(mysql);
  return 1;
}

/*
  Keeps a session of this connection, to be cached once the connection is
  known to be authenticated - see ma_pvio_cache_tls_session().

  Takes over a reference to the session, the object is shared with the
  connection it came from.
*/
static void ma_tls_session_keep(MARIADB_TLS *ctls, SSL_SESSION *session)
{
  if (!session)
    return;

  if (!SSL_SESSION_is_resumable(session) ||
      ma_tls_session_received(ctls, session,
                              SSL_SESSION_get_time_ex(session) +
                              SSL_SESSION_get_timeout(session)))
    SSL_SESSION_free(session);
}

/*
  A session becomes available before server's OK packet, which can verify the
  certificate - so we don't want to cache before it.
  Keep the session, but don't cache yet.
*/
static int ma_tls_new_session_cb(SSL *ssl, SSL_SESSION *session)
{
  MYSQL *mysql= (MYSQL *)SSL_get_app_data(ssl);

  if (!mysql || !mysql->net.pvio || !mysql->net.pvio->ctls)
    return 0;                       /* OpenSSL drops its reference */

  ma_tls_session_keep(mysql->net.pvio->ctls, session);

  return 1;                         /* the reference is ours now */
}

void ma_tls_session_free(SSL_SESSION *session)
{
  SSL_SESSION_free(session);
}

void *ma_tls_init(MYSQL *mysql, MARIADB_TLS *ctls)
{
  SSL *ssl= NULL;
  SSL_CTX *ctx= NULL;
  long default_options= SSL_OP_IGNORE_UNEXPECTED_EOF |
                        SSL_OP_ALL |
                        SSL_OP_NO_SSLv2 |
                        SSL_OP_NO_SSLv3 |
                        SSL_OP_NO_TLSv1;
  long options= 0;
  pthread_mutex_lock(&LOCK_openssl_config);

  #if OPENSSL_VERSION_NUMBER >= 0x10100000L
  if (!(ctx= SSL_CTX_new(TLS_client_method())))
#else
  if (!(ctx= SSL_CTX_new(SSLv23_client_method())))
#endif
    goto error;
  if (mysql->options.extension) 
    options= ma_tls_version_options(mysql->options.extension->tls_version);
  SSL_CTX_set_options(ctx, options ? options : default_options);

  if (ma_tls_set_certs(mysql, ctx))
  {
    goto error;
  }

  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT |
                                      SSL_SESS_CACHE_NO_INTERNAL_STORE);
  SSL_CTX_sess_set_new_cb(ctx, ma_tls_new_session_cb);

  if (!(ssl= SSL_new(ctx)))
    goto error;

#if !defined(OPENSSL_NO_TLSEXT)
  if (mysql->host && !ma_is_ip_address(mysql->host))
    if (!SSL_set_tlsext_host_name(ssl, mysql->host))
      goto error;
#endif

  if (!SSL_set_app_data(ssl, mysql))
    goto error;

  pthread_mutex_unlock(&LOCK_openssl_config);
  return (void *)ssl;
error:
  pthread_mutex_unlock(&LOCK_openssl_config);
  if (ctx)
    SSL_CTX_free(ctx);
  if (ssl)
    SSL_free(ssl);
  return NULL;
}

unsigned int ma_tls_get_peer_cert_info(MARIADB_TLS *ctls, uint hash_size)
{
  X509 *cert;
  unsigned int hash_alg;
  SSL *ssl;
  char fp[129] = {0};

  switch (hash_size) {
    case 0:
    case 256:
      hash_alg= MA_HASH_SHA256;
      break;
    case 384:
      hash_alg= MA_HASH_SHA384;
      break;
    case 512:
      hash_alg= MA_HASH_SHA512;
      break;
    default:
      return 1;
  }

  if (!ctls || !ctls->ssl)
    return 1;

  ssl= (SSL *)ctls->ssl;

  /* Store peer certificate information */
  if (!ctls->cert_info.version)
  {
    if ((cert= SSL_get_peer_certificate(ssl)))
    {
  #if OPENSSL_VERSION_NUMBER >= 0x10101000L
      const ASN1_TIME *not_before= X509_get0_notBefore(cert),
                      *not_after= X509_get0_notAfter(cert);
      ASN1_TIME_to_tm(not_before, (struct tm *)&ctls->cert_info.not_before);
      ASN1_TIME_to_tm(not_after, (struct tm *)&ctls->cert_info.not_after);
  #else
      const ASN1_TIME *not_before= X509_get_notBefore(cert),
                      *not_after= X509_get_notAfter(cert);
      time_t  now, from, to;
      int pday, psec;
      /* ANS1_TIME_diff returns days and seconds between now and the
         specified ASN1_TIME */
      time(&now);
      ASN1_TIME_diff(&pday, &psec, not_before, NULL);
      from= now - (pday * 86400 + psec);
      gmtime_r(&from, &ctls->cert_info.not_before);
      ASN1_TIME_diff(&pday, &psec, NULL, not_after);
      to= now + (pday * 86400 + psec);
      gmtime_r(&to, &ctls->cert_info.not_after);
  #endif
      ctls->cert_info.subject= X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);
      ctls->cert_info.issuer= X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
      ctls->cert_info.version= X509_get_version(cert) + 1;
      ctls->cert_info.fingerprint[0]= 0;
      X509_free(cert);
    }
    else
      return 1;
  }
  if (strlen(ctls->cert_info.fingerprint) != hash_size/4)
  {
    ma_tls_get_finger_print(ctls, hash_alg, fp, sizeof(fp));
    mysql_hex_string(ctls->cert_info.fingerprint, fp, hash_size/8);
  }

  return 0;
}

my_bool ma_tls_connect(MARIADB_TLS *ctls)
{
  SSL *ssl = (SSL *)ctls->ssl;
  my_bool try_connect= 1;
  MYSQL *mysql;
  MARIADB_PVIO *pvio;
  SSL_SESSION *session;
  int rc;
  BIO *bio;

  mysql= (MYSQL *)SSL_get_app_data(ssl);
  pvio= mysql->net.pvio;

  SSL_clear(ssl);

  if ((session= ma_tls_session_cache_get(ctls)))
    SSL_set_session(ssl, session);
  else
    ctls->early_data= NULL;   /* nothing to resume, so no early data either */

  /* Route all TLS I/O through the pvio read/write methods (and thus through
     the always non-blocking socket with poll()/select() based timeouts)
     rather than letting OpenSSL operate on the file descriptor directly. */
  if (!(bio= BIO_new(MA_BIO_METHOD)))
  {
    ma_tls_set_error(mysql);
    return 1;
  }
  BIO_set_data(bio, pvio);
  SSL_set_bio(ssl, bio, bio);

  /* CONC-732: Always set verification callback to avoid OpenSSL output */
  SSL_set_verify(ssl, SSL_VERIFY_PEER, ma_verification_callback);

#ifdef TLS1_3_VERSION
  if (ctls->early_data)
  {
    size_t written;
    if (SSL_SESSION_get_max_early_data(session) < ctls->early_data_len ||
        !SSL_write_early_data(ssl, ctls->early_data, ctls->early_data_len,
                              &written))
      ctls->early_data= NULL;
  }
#else
  ctls->early_data= NULL;
#endif

  /* The BIO blocks (poll() in sync, fiber yield in async), so SSL_connect()
     normally completes in one shot. The loop is kept defensive: should the
     BIO ever report WANT_READ/WANT_WRITE, wait the requested direction
     (ma_pvio_wait_io_or_timeout() yields in async mode). */
  while (try_connect && (rc= SSL_connect(ssl)) == -1)
  {
    switch((SSL_get_error(ssl, rc))) {
    case SSL_ERROR_WANT_READ:
      if (ma_pvio_wait_io_or_timeout(pvio, TRUE,
            pvio->timeout[PVIO_CONNECT_TIMEOUT]) < 1)
        try_connect= 0;
      break;
    case SSL_ERROR_WANT_WRITE:
      if (ma_pvio_wait_io_or_timeout(pvio, FALSE,
            pvio->timeout[PVIO_CONNECT_TIMEOUT]) < 1)
        try_connect= 0;
      break;
    default:
      try_connect= 0;
    }
  }

  if (rc != 1)
  {
    SSL_SESSION_free(session);
    ma_tls_set_error(mysql);
    return 1;
  }

  /* TLS 1.3 sends a new session after handshake to replace the used
     one (which should not be re-used), and it arrives through the new
     session callback also for a handshake that resumed. TLS < 1.3 don't do
     that, the session stays usable and has to be kept here. */
  if (session)
  {
    if (SSL_version(ssl) <= TLS1_2_VERSION && SSL_session_reused(ssl))
      ma_tls_session_keep(ctls, SSL_get1_session(ssl));
    SSL_SESSION_free(session);
  }

  pvio->ctls->ssl= ctls->ssl= (void *)ssl;

  return 0;
}


my_bool ma_tls_early_data_accepted(MARIADB_TLS *ctls)
{
#ifdef TLS1_3_VERSION
  return ctls->early_data &&
         SSL_get_early_data_status((SSL *)ctls->ssl) == SSL_EARLY_DATA_ACCEPTED;
#else
  return 0;
#endif
}

ssize_t ma_tls_read(MARIADB_TLS *ctls, const uchar* buffer, size_t length)
{
  /* The custom BIO blocks (via poll()) in synchronous mode and performs
     timeout handling and renegotiation transparently, so a single SSL_read
     is sufficient. */
  int rc= SSL_read((SSL *)ctls->ssl, (void *)buffer, (int)length);
  if (rc <= 0)
  {
    int error= SSL_get_error((SSL *)ctls->ssl, rc);
    /*
      Peer closed the connection.  Return 0 so the caller reports
      CR_SERVER_LOST instead of a misleading CR_SSL_CONNECTION_ERROR.

      - SSL_ERROR_ZERO_RETURN: orderly TLS shutdown (close_notify
        received).  Mirrors schannel.c SEC_I_CONTEXT_EXPIRED handling.
      - SSL_ERROR_SYSCALL with empty error queue: unexpected EOF
        without close_notify (OpenSSL 1.x).
      - SSL_ERROR_SSL with SSL_R_UNEXPECTED_EOF_WHILE_READING:
        same EOF, reported differently by OpenSSL 3.x.
    */
    if (error == SSL_ERROR_ZERO_RETURN)
      return 0;
    if (error == SSL_ERROR_SYSCALL && !ERR_peek_error())
      return 0;
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (error == SSL_ERROR_SSL &&
        ERR_GET_REASON(ERR_peek_error()) ==
          SSL_R_UNEXPECTED_EOF_WHILE_READING)
    {
      ERR_clear_error();
      return 0;
    }
#endif
    {
      MYSQL *mysql= SSL_get_app_data(ctls->ssl);
      ma_tls_set_error(mysql);
    }
  }
  return rc;
}

ssize_t ma_tls_write(MARIADB_TLS *ctls, const uchar* buffer, size_t length)
{
  int rc= SSL_write((SSL *)ctls->ssl, (void *)buffer, (int)length);
  if (rc <= 0)
  {
    MYSQL *mysql= SSL_get_app_data(ctls->ssl);
    ma_tls_set_error(mysql);
  }
  return rc;
}

my_bool ma_tls_close(MARIADB_TLS *ctls)
{
  int i, rc;
  SSL *ssl;
  SSL_CTX *ctx= NULL;

  if (!ctls || !ctls->ssl)
    return 1;
  ssl= (SSL *)ctls->ssl;
  ctx= SSL_get_SSL_CTX(ssl);
  if (ctx)
    SSL_CTX_free(ctx);

  SSL_set_quiet_shutdown(ssl, 1); 
  /* 2 x pending + 2 * data = 4 */ 
  for (i=0; i < 4; i++)
    if ((rc= SSL_shutdown(ssl)))
      break;

  /* Since we transferred ownership of BIO to ssl, BIO will
     automatically freed - no need for an explicit BIO_free_all */

  SSL_free(ssl);
  ctls->ssl= NULL;

  OPENSSL_free(ctls->cert_info.issuer);
  OPENSSL_free(ctls->cert_info.subject);

  return rc;
}

/** Check for possible errors, and store the result in net.tls_verify_status.
    verification will happen after handshake by ma_tls_verify_server_cert().
    To retrieve all errors, this callback function returns always true.
    (By default OpenSSL stops verification after first error
*/
static int ma_verification_callback(int preverify_ok __attribute__((unused)), X509_STORE_CTX *ctx)
{
  SSL *ssl;

  if ((ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx())))
  {
    MYSQL *mysql= (MYSQL *)SSL_get_app_data(ssl);
    int x509_err= X509_STORE_CTX_get_error(ctx);
    my_bool verify_status= MARIADB_TLS_VERIFY_OK;

    if ((x509_err == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ||
         x509_err == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
         x509_err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
         x509_err == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY ||
         x509_err == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE))
      verify_status= MARIADB_TLS_VERIFY_TRUST;
    else if (x509_err == X509_V_ERR_CERT_REVOKED)
      verify_status= MARIADB_TLS_VERIFY_REVOKED;
    else if (x509_err == X509_V_ERR_CERT_NOT_YET_VALID ||
            x509_err == X509_V_ERR_CERT_HAS_EXPIRED)
      verify_status= MARIADB_TLS_VERIFY_PERIOD;
    else if (x509_err != X509_V_OK)
      verify_status= MARIADB_TLS_VERIFY_UNKNOWN;

    if (verify_status)
    {
      if (mysql->net.tls_verify_status < verify_status)
      {
        my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
           ER(CR_SSL_CONNECTION_ERROR), X509_verify_cert_error_string(x509_err));
      }
      mysql->net.tls_verify_status|= verify_status;
    }
  }

  /* continue verification */
  return 1;
}

int ma_tls_verify_server_cert(MARIADB_TLS *ctls, unsigned int verify_flags)
{
  X509 *cert= NULL;
  MYSQL *mysql;
  SSL *ssl;
  MARIADB_PVIO *pvio;
#if !defined(HAVE_OPENSSL_CHECK_HOST)
  X509_NAME *x509sn;
  int cn_pos;
  X509_NAME_ENTRY *cn_entry;
  ASN1_STRING *cn_asn1;
  const char *cn_str;
#endif
  if (!ctls || !ctls->ssl)
    return 1;
  ssl= (SSL *)ctls->ssl;

  mysql= (MYSQL *)SSL_get_app_data(ssl);
  pvio= mysql->net.pvio;

  if ((mysql->net.tls_verify_status > MARIADB_TLS_VERIFY_FINGERPRINT) ||
      (mysql->net.tls_verify_status & verify_flags))
  {
    return MARIADB_TLS_VERIFY_ERROR;
  }

  if (verify_flags & MARIADB_TLS_VERIFY_HOST)
  {
    if (!mysql->host)
    {
      pvio->set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
                      ER(CR_SSL_CONNECTION_ERROR), "Invalid (empty) hostname");
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      return MARIADB_TLS_VERIFY_ERROR;
    }

    if (!(cert= SSL_get_peer_certificate(ssl)))
    {
      pvio->set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
                      ER(CR_SSL_CONNECTION_ERROR), "Unable to get server certificate");
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_UNKNOWN;
      return MARIADB_TLS_VERIFY_ERROR;
    }

  #ifdef HAVE_OPENSSL_CHECK_HOST
    if (X509_check_host(cert, mysql->host, strlen(mysql->host), 0, 0) != 1
       && X509_check_ip_asc(cert, mysql->host, 0) != 1)
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }
  #else
    x509sn= X509_get_subject_name(cert);

    if ((cn_pos= X509_NAME_get_index_by_NID(x509sn, NID_commonName, -1)) < 0)
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }

    if (!(cn_entry= X509_NAME_get_entry(x509sn, cn_pos)))
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }

    if (!(cn_asn1 = X509_NAME_ENTRY_get_data(cn_entry)))
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }

    cn_str = (char *)ASN1_STRING_data(cn_asn1);

    /* Make sure there is no embedded \0 in the CN */
    if ((size_t)ASN1_STRING_length(cn_asn1) != strlen(cn_str))
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }

    if (strcmp(cn_str, mysql->host))
    {
      mysql->net.tls_verify_status|= MARIADB_TLS_VERIFY_HOST;
      goto error;
    }
  #endif
    X509_free(cert);
  }
  return 0;
error:
  X509_free(cert);

  return 1;
}

const char *ma_tls_get_cipher(MARIADB_TLS *ctls)
{
  if (!ctls || !ctls->ssl)
    return NULL;
  return SSL_get_cipher_name(ctls->ssl);
}

unsigned int ma_tls_get_finger_print(MARIADB_TLS *ctls, uint hash_type, char *fp, unsigned int len)
{
  X509 *cert= NULL;
  MYSQL *mysql;
  unsigned int fp_len= 0;
  const EVP_MD *hash_alg;
  unsigned int max_len= EVP_MAX_MD_SIZE;

  if (!ctls || !ctls->ssl)
    return 0;

  mysql = SSL_get_app_data(ctls->ssl);

  switch (hash_type)
  {
  case MA_HASH_SHA1:
    hash_alg = EVP_sha1();
    max_len= 20;
    break;
  case MA_HASH_SHA224:
    hash_alg = EVP_sha224();
    max_len= 28;
    break;
  case MA_HASH_SHA256:
    hash_alg = EVP_sha256();
    max_len= 32;
    break;
  case MA_HASH_SHA384:
    hash_alg = EVP_sha384();
    max_len= 48;
    break;
  case MA_HASH_SHA512:
    hash_alg = EVP_sha512();
    break;
  default:
    my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
      ER(CR_SSL_CONNECTION_ERROR),
      "Cannot detect hash algorithm for fingerprint verification");
    return 0;
  }

  if (len < max_len)
  {
    my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
                        ER(CR_SSL_CONNECTION_ERROR), 
                        "Finger print buffer too small");
    return 0;
  }
  
  if (!(cert= SSL_get_peer_certificate(ctls->ssl)))
  {
    my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
                        ER(CR_SSL_CONNECTION_ERROR), 
                        "Unable to get server certificate");
    goto end;
  }

  if (!X509_digest(cert, hash_alg, (unsigned char *)fp, &fp_len))
  {
    my_set_error(mysql, CR_SSL_CONNECTION_ERROR, SQLSTATE_UNKNOWN,
                        ER(CR_SSL_CONNECTION_ERROR), 
                        "invalid finger print of server certificate");
    goto end;
  }

  X509_free(cert);
  return (fp_len);
end:  
  X509_free(cert);
  return 0;
}


int ma_tls_get_protocol_version(MARIADB_TLS *ctls)
{
  if (!ctls || !ctls->ssl)
    return -1;

  return SSL_version(ctls->ssl) & 0xFF;
}

void ma_tls_set_connection(MYSQL *mysql)
{
  (void)SSL_set_app_data(mysql->net.pvio->ctls->ssl, mysql);
}

