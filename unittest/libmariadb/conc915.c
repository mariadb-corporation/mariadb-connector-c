/*
  CONC-915: a server (e.g. one started with --skip-grant-tables) may answer
  the client's handshake response with an OK packet before the client's
  authentication plugin got the plugin data it waits for.

  The client accepts that only if the plugin it is running implements
  hash_password_bin, i.e. if the OK can still be checked by the TLS proof.
  Plugins without it (GSSAPI/SSPI rely on the server's final token for mutual
  authentication, caching_sha2, sha256, dialog, ...) must keep rejecting it.
  The decision is taken from the plugin the client is running, never from
  what the server sends.

  The tests run against a small mock server in this file (POSIX only):
  it sends the handshake, reads the client's handshake response and replies
  with OK, ERR or an auth switch request, without any plugin data.
*/
#include "my_test.h"

#ifndef _WIN32
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <mysql/client_plugin.h>

enum reply_kind { REPLY_OK, REPLY_ERR, REPLY_SWITCH };
enum after_kind { AFTER_NONE, AFTER_QUIT, AFTER_OTHER };

struct mock {
  int listen_fd;
  int port;
  enum reply_kind reply;
  const char *adv_plugin;     /* plugin name in the initial handshake */
  const char *switch_to;      /* plugin for REPLY_SWITCH */
  enum after_kind after;      /* what the client sent after our reply */
};

static int read_full(int fd, unsigned char *buf, size_t len)
{
  while (len)
  {
    ssize_t n= read(fd, buf, len);
    if (n <= 0)
      return -1;
    buf+= n;
    len-= (size_t)n;
  }
  return 0;
}

static int send_packet(int fd, unsigned char seq,
                       const unsigned char *payload, size_t len)
{
  unsigned char buf[4 + 512];
  const unsigned char *b= buf;
  size_t n= 4 + len;

  if (len > 512)
    return -1;
  buf[0]= (unsigned char)len;
  buf[1]= (unsigned char)(len >> 8);
  buf[2]= (unsigned char)(len >> 16);
  buf[3]= seq;
  memcpy(buf + 4, payload, len);
  while (n)
  {
    ssize_t w= write(fd, b, n);
    if (w <= 0)
      return -1;
    b+= w;
    n-= (size_t)w;
  }
  return 0;
}

/* reads one packet, keeps at most bufsize bytes, *len is the real length */
static int recv_packet(int fd, unsigned char *seq, unsigned char *buf,
                       size_t bufsize, size_t *len)
{
  unsigned char hdr[4], tmp[256];
  size_t n, got, skip;

  if (read_full(fd, hdr, 4))
    return -1;
  n= hdr[0] | (hdr[1] << 8) | (hdr[2] << 16);
  *seq= hdr[3];
  got= n < bufsize ? n : bufsize;
  if (read_full(fd, buf, got))
    return -1;
  for (skip= n - got; skip;)
  {
    size_t k= skip < sizeof(tmp) ? skip : sizeof(tmp);
    if (read_full(fd, tmp, k))
      return -1;
    skip-= k;
  }
  *len= n;
  return 0;
}

static void *mock_server(void *arg)
{
  struct mock *m= (struct mock *)arg;
  static const unsigned char ok[]= {0, 0, 0, 2, 0, 0, 0};
  static const unsigned char err[]=
    {0xFF, 0x15, 0x04, '#', '2', '8', '0', '0', '0', 'd', 'e', 'n', 'i', 'e', 'd'};
  unsigned char pkt[512], *p= pkt, buf[4096], seq;
  size_t len;
  struct timeval tv= {3, 0};
  int fd= accept(m->listen_fd, NULL, NULL);

  if (fd < 0)
    return NULL;
  /* never hang the test run if the client stops talking */
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  /* initial handshake, protocol 10 */
  *p++= 10;
  memcpy(p, "10.11.0-mock", 13); p+= 13;
  memcpy(p, "\1\0\0\0", 4); p+= 4;                 /* thread id */
  memcpy(p, "abcdefgh", 8); p+= 8;                 /* scramble, part 1 */
  *p++= 0;
  *p++= 0x05; *p++= 0x82;                          /* capabilities, low */
  *p++= 33;                                        /* charset */
  *p++= 2; *p++= 0;                                /* status */
  *p++= 0x08; *p++= 0x00;                          /* capabilities, high: PLUGIN_AUTH */
  *p++= 21;                                        /* auth data length */
  memset(p, 0, 10); p+= 10;
  memcpy(p, "ijklmnopqrst", 12); p+= 12;           /* scramble, part 2 */
  *p++= 0;
  memcpy(p, m->adv_plugin, strlen(m->adv_plugin) + 1);
  p+= strlen(m->adv_plugin) + 1;
  if (send_packet(fd, 0, pkt, (size_t)(p - pkt)))
    goto end;

  /* the client's handshake response, the content is irrelevant */
  if (recv_packet(fd, &seq, buf, sizeof(buf), &len))
    goto end;

  /* reply at once, without any plugin data */
  switch (m->reply) {
  case REPLY_OK:
    send_packet(fd, (unsigned char)(seq + 1), ok, sizeof(ok));
    break;
  case REPLY_ERR:
    send_packet(fd, (unsigned char)(seq + 1), err, sizeof(err));
    break;
  case REPLY_SWITCH:
    p= pkt;
    *p++= 0xFE;
    memcpy(p, m->switch_to, strlen(m->switch_to) + 1);
    p+= strlen(m->switch_to) + 1;
    memcpy(p, "abcdefghijklmnopqrst", 21);          /* data incl. \0 */
    p+= 21;
    if (send_packet(fd, (unsigned char)(seq + 1), pkt, (size_t)(p - pkt)))
      goto end;
    if (recv_packet(fd, &seq, buf, sizeof(buf), &len))   /* client's answer */
      goto end;
    send_packet(fd, (unsigned char)(seq + 1), ok, sizeof(ok));
    break;
  }

  /*
    Whatever the client sends next: COM_QUIT from mysql_close() after a
    successful connect. Anything else, e.g. an empty packet written after the
    OK, means the client did not treat the OK as the end of authentication.
  */
  m->after= AFTER_NONE;
  if (!recv_packet(fd, &seq, buf, sizeof(buf), &len))
    m->after= (len == 1 && buf[0] == 0x01) ? AFTER_QUIT : AFTER_OTHER;
end:
  close(fd);
  return NULL;
}

static int start_mock(struct mock *m, pthread_t *th)
{
  struct sockaddr_in a;
  socklen_t alen= sizeof(a);
  int one= 1;

  memset(&a, 0, sizeof(a));
  a.sin_family= AF_INET;
  a.sin_addr.s_addr= htonl(INADDR_LOOPBACK);
  m->listen_fd= socket(AF_INET, SOCK_STREAM, 0);
  setsockopt(m->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(m->listen_fd, (struct sockaddr *)&a, sizeof(a)) ||
      listen(m->listen_fd, 1) ||
      getsockname(m->listen_fd, (struct sockaddr *)&a, &alen))
    return 1;
  m->port= ntohs(a.sin_port);
  return pthread_create(th, NULL, mock_server, m);
}

/*
  Test plugin that behaves like parsec: it needs a second packet with data.
  An OK (leading 0) in its place is not valid plugin data.
*/
static int wait_data_auth(MYSQL_PLUGIN_VIO *vio, MYSQL *mysql)
{
  unsigned char *pkt;
  int len;
  (void)mysql;

  if (vio->read_packet(vio, &pkt) < 0)           /* handshake or switch data */
    return CR_ERROR;
  if (vio->write_packet(vio, (const unsigned char *)"x", 1))
    return CR_ERROR;
  if ((len= vio->read_packet(vio, &pkt)) < 0)    /* the plugin data it waits for */
    return CR_ERROR;
  if (len < 2 || pkt[0] == 0)
    return CR_SERVER_HANDSHAKE_ERR;
  return CR_OK;
}

/* never called here: only used by the client for the TLS proof */
static int dummy_hash(MYSQL *mysql, unsigned char *hash, size_t *hash_length)
{
  (void)mysql; (void)hash; (void)hash_length;
  return 1;
}

#define WAIT_PLUGIN(var, plugin_name, hash_fn)                               \
  static struct st_mysql_client_plugin_AUTHENTICATION var=                   \
  {                                                                          \
    MYSQL_CLIENT_AUTHENTICATION_PLUGIN,                                      \
    MYSQL_CLIENT_AUTHENTICATION_PLUGIN_INTERFACE_VERSION,                    \
    plugin_name, "test", "waits for plugin data", {1, 0, 0}, "LGPL",         \
    NULL, NULL, NULL, NULL,                                                  \
    wait_data_auth, hash_fn                                                  \
  }

/* same plugin twice, the only difference is hash_password_bin */
WAIT_PLUGIN(hashing_plugin, "test_wait_hashing", dummy_hash);
WAIT_PLUGIN(nohash_plugin,  "test_wait_nohash",  NULL);

static int register_plugins(MYSQL *mysql)
{
  static int done;
  if (done)
    return 0;
  if (!mysql_client_register_plugin(mysql, (struct st_mysql_client_plugin *)&hashing_plugin) ||
      !mysql_client_register_plugin(mysql, (struct st_mysql_client_plugin *)&nohash_plugin))
    return 1;
  done= 1;
  return 0;
}

/*
  The mock server has no TLS. Turn off whatever the client enforces by
  default. Adjust to the way the other tests in this tree do it.
*/
static void disable_tls(MYSQL *mysql)
{
  my_bool verify= 0;
  mysql_options(mysql, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &verify);
}

struct test_case {
  const char *adv;            /* plugin advertised in the handshake */
  enum reply_kind reply;
  const char *switch_to;      /* REPLY_SWITCH: plugin to switch to */
  const char *forced;         /* client plugin set with MYSQL_DEFAULT_AUTH, or NULL */
  int expect_connect;
  unsigned expect_errno;      /* for failures: 0 = any error */
};

static int run_case(const struct test_case *c)
{
  struct mock m;
  pthread_t th;
  unsigned int timeout= 2;
  const char *plugin_dir= getenv("MARIADB_PLUGIN_DIR");
  int result= OK;
  MYSQL *rc, *mysql= mysql_init(NULL);

  FAIL_IF(!mysql, "mysql_init failed");
  mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout);
  if (plugin_dir)
    mysql_options(mysql, MYSQL_PLUGIN_DIR, plugin_dir);
  disable_tls(mysql);
  FAIL_IF(register_plugins(mysql), "cannot register the test plugins");

  if (c->forced)
  {
    if (!mysql_client_find_plugin(mysql, c->forced,
                                  MYSQL_CLIENT_AUTHENTICATION_PLUGIN))
    {
      diag("client plugin %s not available: %s", c->forced, mysql_error(mysql));
      mysql_close(mysql);
      return SKIP;
    }
    mysql_options(mysql, MYSQL_DEFAULT_AUTH, c->forced);
  }

  memset(&m, 0, sizeof(m));
  m.reply= c->reply;
  m.adv_plugin= c->adv;
  m.switch_to= c->switch_to ? c->switch_to : "mysql_native_password";
  FAIL_IF(start_mock(&m, &th), "cannot start the mock server");

  rc= mysql_real_connect(mysql, "127.0.0.1", "u", "p", NULL, m.port, NULL, 0);

  if (c->expect_connect)
  {
    if (!rc)
    {
      diag("connect failed: %u %s", mysql_errno(mysql), mysql_error(mysql));
      result= FAIL;
    }
    else if (mysql_errno(mysql))
    {
      diag("errno must be clear after a successful connect, got %u",
           mysql_errno(mysql));
      result= FAIL;
    }
  }
  else
  {
    if (rc)
    {
      diag("connected, but the connection must be refused");
      result= FAIL;
    }
    else if (!mysql_errno(mysql))
    {
      diag("a refused connection must set an error");
      result= FAIL;
    }
    else if (c->expect_errno && mysql_errno(mysql) != c->expect_errno)
    {
      diag("expected error %u, got %u %s", c->expect_errno,
           mysql_errno(mysql), mysql_error(mysql));
      result= FAIL;
    }
  }
  mysql_close(mysql);
  pthread_join(th, NULL);
  close(m.listen_fd);

  if (result == OK && c->expect_connect && m.after == AFTER_OTHER)
  {
    diag("the client sent a packet after the OK");
    result= FAIL;
  }
  return result;
}

#define U __attribute__((unused))
#define NATIVE "mysql_native_password"

/* the normal flow: the OK is the expected answer to native's response */
static int test_native_baseline(MYSQL *u U)
{
  static const struct test_case c= {NATIVE, REPLY_OK, NULL, NULL, 1, 0};
  return run_case(&c);
}

/* plugin with hash_password_bin: an OK in place of the plugin data is accepted */
static int test_hashing_plugin_accepts(MYSQL *u U)
{
  static const struct test_case c= {"test_wait_hashing", REPLY_OK, NULL, NULL, 1, 0};
  return run_case(&c);
}

/* default deny: a plugin without hash_password_bin must still reject it */
static int test_plugin_without_hash_rejects(MYSQL *u U)
{
  static const struct test_case c= {"test_wait_nohash", REPLY_OK, NULL, NULL, 0, 0};
  return run_case(&c);
}

/*
  The server can make the client run any plugin with an auth switch request.
  The decision is taken from the plugin that runs, so switching to one
  without a hash function and sending OK must not get through (this is the
  GSSAPI/SSPI case).
*/
static int test_switch_to_plugin_without_hash_rejects(MYSQL *u U)
{
  static const struct test_case c=
    {NATIVE, REPLY_SWITCH, "test_wait_nohash", NULL, 0, 0};
  return run_case(&c);
}

static int test_switch_to_hashing_plugin_accepts(MYSQL *u U)
{
  static const struct test_case c=
    {NATIVE, REPLY_SWITCH, "test_wait_hashing", NULL, 1, 0};
  return run_case(&c);
}

/* a real error must still reach the user, with its code */
static int test_err_is_kept(MYSQL *u U)
{
  static const struct test_case c= {"test_wait_hashing", REPLY_ERR, NULL, NULL, 0, 1045};
  return run_case(&c);
}

/*
  Built-in plugins forced on a connection whose handshake says native, as it
  happens with --default-auth against a --skip-grant-tables server. They SKIP
  if the plugin is not available (plugin dir, TLS library, 3.4+ for parsec).
*/
#define FORCED(fn, plugin, connects)                                        \
  static int fn(MYSQL *u U)                                                 \
  {                                                                         \
    static const struct test_case c=                                        \
      {NATIVE, REPLY_OK, NULL, plugin, connects, 0};                        \
    return run_case(&c);                                                    \
  }

/* have hash_password_bin: accepted */
FORCED(test_forced_ed25519, "client_ed25519", 1)
FORCED(test_forced_parsec,  "parsec", 1)

/*
  No hash_password_bin: still refused (caching_sha2/sha256 give the client no
  proof of the server either; this is deliberate, not a to-do). These guard
  against someone adding a hash function to them without noticing what else it
  enables. The GSSAPI one is weak on its own, the plugin may fail for other
  reasons (no service principal in the data): the two test plugins above are
  what proves the rule.
*/
FORCED(test_forced_caching_rejects, "caching_sha2_password", 0)
FORCED(test_forced_sha256_rejects,  "sha256_password", 0)
FORCED(test_forced_gssapi_rejects,  "auth_gssapi_client", 0)
#else
#define STUB(n) static int n(MYSQL *u __attribute__((unused))) { return SKIP; }
STUB(test_native_baseline) STUB(test_hashing_plugin_accepts)
STUB(test_plugin_without_hash_rejects) STUB(test_switch_to_plugin_without_hash_rejects)
STUB(test_switch_to_hashing_plugin_accepts) STUB(test_err_is_kept)
STUB(test_forced_ed25519) STUB(test_forced_parsec)
STUB(test_forced_caching_rejects) STUB(test_forced_sha256_rejects)
STUB(test_forced_gssapi_rejects)
#endif

struct my_tests_st my_tests[]= {
  {"test_native_baseline", test_native_baseline, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_hashing_plugin_accepts", test_hashing_plugin_accepts, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_plugin_without_hash_rejects", test_plugin_without_hash_rejects, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_switch_to_plugin_without_hash_rejects", test_switch_to_plugin_without_hash_rejects, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_switch_to_hashing_plugin_accepts", test_switch_to_hashing_plugin_accepts, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_err_is_kept", test_err_is_kept, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_forced_ed25519", test_forced_ed25519, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_forced_parsec", test_forced_parsec, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_forced_caching_rejects", test_forced_caching_rejects, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_forced_sha256_rejects", test_forced_sha256_rejects, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {"test_forced_gssapi_rejects", test_forced_gssapi_rejects, TEST_CONNECTION_NONE, 0, NULL, NULL},
  {NULL, NULL, 0, 0, NULL, NULL}
};

int main(int argc, char **argv)
{
  if (argc > 1)
    get_options(argc, argv);
  get_envvars();
  run_tests(my_tests);
  mysql_server_end();
  return exit_status();
}
