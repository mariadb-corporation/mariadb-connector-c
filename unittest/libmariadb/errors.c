/*
Copyright (c) 2009, 2010, Oracle and/or its affiliates. All rights reserved.

The MySQL Connector/C is licensed under the terms of the GPLv2
<http://www.gnu.org/licenses/old-licenses/gpl-2.0.html>, like most
MySQL Connectors. There are special exceptions to the terms and
conditions of the GPLv2 as it is applied to this software, see the
FLOSS License Exception
<http://www.mysql.com/about/legal/licensing/foss-exception.html>.

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published
by the Free Software Foundation; version 2 of the License.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
for more details.

You should have received a copy of the GNU General Public License along
with this program; if not, write to the Free Software Foundation, Inc.,
51 Franklin St, Fifth Floor, Boston, MA 02110-1301  USA
*/
#include "my_test.h"

/* Test warnings */

static int test_client_warnings(MYSQL *mysql)
{
  int        rc;

  SKIP_XPAND;

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 
  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 

  FAIL_IF(!mysql_warning_count(mysql), "Warning expected");

  return OK;
}


static int test_ps_client_warnings(MYSQL *mysql)
{
  int        rc;
  MYSQL_STMT *stmt;
  const char *query= "DROP TABLE IF EXISTS test_non_exists";

  SKIP_XPAND;

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 

  stmt= mysql_stmt_init(mysql);
  rc= mysql_stmt_prepare(stmt, SL(query));
  FAIL_IF(rc, mysql_stmt_error(stmt));

  rc= mysql_stmt_execute(stmt);
  FAIL_IF(rc, mysql_stmt_error(stmt));

  FAIL_IF(!mysql_warning_count(mysql), "Warning expected");

  mysql_stmt_close(stmt);

  return OK;
}

static int test_server_warnings(MYSQL *mysql)
{
  int        rc;
  MYSQL_RES  *result;

  SKIP_XPAND;

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 
  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 

  rc= mysql_query(mysql, "SHOW WARNINGS");
  check_mysql_rc(rc, mysql); 

  result= mysql_store_result(mysql);
  FAIL_IF(!result, mysql_error(mysql));
  FAIL_IF(!mysql_num_rows(result), "Empty resultset");

  mysql_free_result(result);

  return OK;
}


/* Test errors */

static int test_client_errors(MYSQL *mysql)
{
  int        rc;

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 

  rc= mysql_query(mysql, "DROP TABLE test_non_exists");
  FAIL_IF(!rc, "Error expected"); 

  FAIL_IF(!mysql_errno(mysql), "Error expected");
  FAIL_IF(!strlen(mysql_error(mysql)), "Empty errormsg");
  FAIL_IF(strcmp(mysql_sqlstate(mysql), "00000") == 0, "Invalid SQLstate");

  return OK;
}

static int test_ps_client_errors(MYSQL *mysql)
{
  int rc;
  MYSQL_STMT *stmt;
  const char *query= "DROP TABLE test_non_exists";

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql);

  stmt= mysql_stmt_init(mysql);
  rc= mysql_stmt_prepare(stmt, SL(query));
  FAIL_IF(rc, mysql_stmt_error(stmt));

  rc= mysql_stmt_execute(stmt);
  FAIL_IF(!rc, mysql_stmt_error(stmt));

  FAIL_IF(!mysql_stmt_errno(stmt), "Error expected");
  FAIL_IF(!strlen(mysql_stmt_error(stmt)), "Empty errormsg");
  FAIL_IF(strcmp(mysql_stmt_sqlstate(stmt), "00000") == 0, "Invalid SQLstate");

  mysql_stmt_close(stmt);

  return OK;
}

static int test_server_errors(MYSQL *mysql)
{
  int        rc;
  MYSQL_RES  *result;

  rc= mysql_query(mysql, "DROP TABLE if exists test_non_exists");
  check_mysql_rc(rc, mysql); 

  rc= mysql_query(mysql, "DROP TABLE test_non_exists");
  check_mysql_rc(rc, mysql); 

  rc= mysql_query(mysql, "SHOW ERRORS");
  check_mysql_rc(rc, mysql); 

  result= mysql_store_result(mysql);
  FAIL_IF(!result, mysql_error(mysql));
  FAIL_IF(!mysql_num_rows(result), "Empty resultset");
  mysql_free_result(result);

  return OK;
}

/* Bug #16143: mysql_stmt_sqlstate returns an empty string instead of '00000' */

static int test_bug16143(MYSQL *mysql)
{
  MYSQL_STMT *stmt;
  stmt= mysql_stmt_init(mysql);
  FAIL_IF(!stmt, mysql_error(mysql));
  /* Check mysql_stmt_sqlstate return "no error" */
  FAIL_UNLESS(strcmp(mysql_stmt_sqlstate(stmt), "00000") == 0, "Expected SQLstate 000000");
  mysql_stmt_close(stmt);
  return OK;
}

/* Test warnings for cuted rows */

static int test_cuted_rows(MYSQL *mysql)
{
  int        rc, count;
  MYSQL_RES  *result;

  if (!is_mariadb)
    return SKIP;

  rc= mysql_query(mysql, "DROP TABLE if exists t1");
  check_mysql_rc(rc, mysql);
  mysql_query(mysql, "DROP TABLE if exists t2");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "CREATE TABLE t1(c1 tinyint)");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "CREATE TABLE t2(c1 int not null)");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "FLUSH TABLES");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "START TRANSACTION");
  check_mysql_rc(rc, mysql);

  rc= mysql_query(mysql, "INSERT INTO t1 values(10), (NULL), (NULL)");
  check_mysql_rc(rc, mysql);

  count= mysql_warning_count(mysql);
  FAIL_UNLESS(count == 0, "warnings != 0");

  rc= mysql_query(mysql, "INSERT INTO t2 SELECT * FROM t1");
  check_mysql_rc(rc, mysql);

  count= mysql_warning_count(mysql);
  FAIL_UNLESS(count == 2, "warnings != 2");

  rc= mysql_query(mysql, "SHOW WARNINGS");
  check_mysql_rc(rc, mysql);

  result= mysql_store_result(mysql);
  FAIL_IF(!result, "Invalid result set");

  rc= 0;
  while (mysql_fetch_row(result))
    rc++;
  FAIL_UNLESS(rc == 2, "rowcount != 2");
  mysql_free_result(result);

  rc= mysql_query(mysql, "INSERT INTO t1 VALUES('junk'), (876789)");
  check_mysql_rc(rc, mysql);

  count= mysql_warning_count(mysql);
  FAIL_UNLESS(count == 2, "warnings != 2");

  rc= mysql_query(mysql, "SHOW WARNINGS");
  check_mysql_rc(rc, mysql);

  result= mysql_store_result(mysql);
  FAIL_IF(!result, "Invalid result set");

  rc= 0;
  while (mysql_fetch_row(result))
    rc++;
  FAIL_UNLESS(rc == 2, "rowcount != 2");
  mysql_free_result(result);

  rc= mysql_query(mysql, "DROP TABLE t1, t2");
  check_mysql_rc(rc, mysql);
  return OK;
}

static int test_parse_error_and_bad_length(MYSQL *mysql)
{
  MYSQL_STMT *stmt;
  int rc;
  char stmt_str[128];

  /* check that we get 4 syntax errors over the 4 calls */

  rc= mysql_query(mysql, "SHOW DATABAAAA");
  FAIL_UNLESS(rc, "Error expected");
  rc= mysql_real_query(mysql, SL_BIN("SHOW DATABASES\0AAA"));
  FAIL_UNLESS(rc, "Error expected");

  stmt= mysql_stmt_init(mysql);
  FAIL_IF(!stmt, mysql_error(mysql));
  rc= mysql_stmt_prepare(stmt, SL("SHOW DATABAAAA"));
  FAIL_IF(!rc, "Error expected");
  mysql_stmt_close(stmt);
  stmt= mysql_stmt_init(mysql);
  FAIL_UNLESS(stmt, "");
  memset(stmt_str, 0, 100);

  SKIP_XPAND;

  strcpy(stmt_str, "SHOW DATABASES");
  rc= mysql_stmt_prepare(stmt, stmt_str, 99);
  FAIL_IF(!rc, "Error expected");
  mysql_stmt_close(stmt);
  return OK;
}

#define TEST_ARRAY_SIZE 1024

static int test_mdev35935(MYSQL *mysql)
{
  MYSQL_STMT *stmt= mysql_stmt_init(mysql);
  const char *stmt_str= "INSERT INTO bulk1 (a,b) VALUES (?,?)";
  unsigned int array_size= TEST_ARRAY_SIZE;
  int rc;
  unsigned int i;
  char **buffer;
  unsigned long *lengths;
  unsigned int *vals;
  MYSQL_BIND bind[2];
  const char *data= "test";

  SKIP_MAXSCALE;
  SKIP_MYSQL(mysql);

  rc= mysql_select_db(mysql, schema);

  rc= mysql_query(mysql, "DROP TABLE IF EXISTS bulk1");
  check_mysql_rc(rc, mysql);

  rc= mysql_query(mysql, "CREATE TABLE bulk1 (a int , b VARCHAR(255))");
  check_mysql_rc(rc, mysql);

  rc= mysql_stmt_prepare(stmt, SL(stmt_str));
  check_stmt_rc(rc, stmt);

  rc= mysql_query(mysql, "ALTER TABLE bulk1 ADD c int");
  check_mysql_rc(rc, mysql);

  /* allocate memory */
  buffer= calloc(TEST_ARRAY_SIZE, sizeof(char *));
  lengths= calloc(TEST_ARRAY_SIZE, sizeof *lengths);
  vals= calloc(TEST_ARRAY_SIZE, sizeof *vals);

  for (i=0; i < TEST_ARRAY_SIZE; i++)
  {
    buffer[i]= (void *)data;
    lengths[i]= -1;
    vals[i]= i;
  }

  memset(bind, 0, sizeof(MYSQL_BIND) * 2);
  bind[0].buffer_type= MYSQL_TYPE_LONG;
  bind[0].buffer= vals;
  bind[1].buffer_type= MYSQL_TYPE_STRING;
  bind[1].buffer= (void *)buffer;
  bind[1].length= (unsigned long *)lengths;

  rc= mysql_stmt_attr_set(stmt, STMT_ATTR_ARRAY_SIZE, &array_size);
  check_stmt_rc(rc, stmt);

  rc= mysql_stmt_bind_param(stmt, bind);
  check_stmt_rc(rc, stmt);

  if ((rc= mysql_stmt_execute(stmt)))
  {
    FAIL_IF((!mysql_stmt_errno(stmt) || !mysql_errno(mysql)), "Error number > 0 expected");
  }

  mysql_stmt_close(stmt);
  rc= mysql_query(mysql, "DROP TABLE IF EXISTS bulk1");
  check_mysql_rc(rc, mysql);

  free(buffer);
  free(lengths);
  free(vals);
  return OK;
}

#define EVIL "%s%s%n"

static int conc882_prepare_table(MYSQL *mysql)
{
  int rc= mysql_query(mysql, "DROP TABLE IF EXISTS t_conc882");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "CREATE TABLE t_conc882 (a VARCHAR(20) PRIMARY KEY)");
  check_mysql_rc(rc, mysql);
  return OK;
}

/* server error (1062) copied from connection to statement.
   Also guards the CONC-627 removal: the real text must come back, not "%s" */
static int test_conc882_stmt_server_error(MYSQL *mysql)
{
  MYSQL_STMT *stmt;
  const char *q= "INSERT INTO t_conc882 VALUES ('" EVIL "')";
  int rc;

  if (conc882_prepare_table(mysql) != OK)
    return FAIL;

  stmt= mysql_stmt_init(mysql);
  FAIL_IF(!stmt, "mysql_stmt_init failed");
  rc= mysql_stmt_prepare(stmt, q, (unsigned long)strlen(q));
  check_stmt_rc(rc, stmt);
  rc= mysql_stmt_execute(stmt);
  check_stmt_rc(rc, stmt);

  rc= mysql_stmt_execute(stmt);          /* duplicate key */
  FAIL_IF(rc == 0, "duplicate key error expected");
  FAIL_IF(mysql_stmt_errno(stmt) != 1062, "errno 1062 expected");
  diag("stmt error: %s", mysql_stmt_error(stmt));
  FAIL_IF(!strstr(mysql_stmt_error(stmt), "Duplicate entry '" EVIL "'"),
          "server message not returned verbatim");

  mysql_stmt_close(stmt);
  rc= mysql_query(mysql, "DROP TABLE t_conc882");
  check_mysql_rc(rc, mysql);
  return OK;
}

/* CONC-633 path: stmt error copied to the connection */
static int test_conc882_execute_direct(MYSQL *mysql)
{
  MYSQL_STMT *stmt= mysql_stmt_init(mysql);
  const char *q= "SELECT * FROM `" EVIL "`";
  int rc;

  FAIL_IF(!stmt, "mysql_stmt_init failed");
  rc= mariadb_stmt_execute_direct(stmt, q, (size_t)-1);
  FAIL_IF(rc == 0, "error expected (table does not exist)");
  diag("stmt error: %s", mysql_stmt_error(stmt));
  diag("conn error: %s", mysql_error(mysql));
  FAIL_IF(!strstr(mysql_stmt_error(stmt), EVIL), "stmt error not verbatim");
  FAIL_IF(!strstr(mysql_error(mysql), EVIL), "conn error not verbatim");
  mysql_stmt_close(stmt);
  return OK;
}

/* local infile: file name requested ends up in the error message */
static int test_conc882_local_infile(MYSQL *unused __attribute__((unused)))
{
  MYSQL *mysql= mysql_init(NULL);
  const char *q= "LOAD DATA LOCAL INFILE '/nonexistent/%s%p%n' INTO TABLE t_conc882";
  unsigned int opt= 1;
  int rc;

  mysql_options(mysql, MYSQL_OPT_LOCAL_INFILE, &opt);
  if (!my_test_connect(mysql, hostname, username, password, schema,
                       port, socketname, 0, 1))
  {
    diag("connect failed: %s", mysql_error(mysql));
    mysql_close(mysql);
    return FAIL;
  }
  if (conc882_prepare_table(mysql) != OK)
    return FAIL;

  rc= mysql_query(mysql, q);
  FAIL_IF(rc == 0, "error expected");
  if (mysql_errno(mysql) == 1148 || mysql_errno(mysql) == 3948)
  {
    diag("local infile disabled on server, skipping");
    mysql_close(mysql);
    return SKIP;
  }
  diag("error: %s", mysql_error(mysql));
  FAIL_IF(!strstr(mysql_error(mysql), "/nonexistent/%s%p%n"),
          "file name not returned verbatim");

  mysql_query(mysql, "DROP TABLE t_conc882");
  mysql_close(mysql);
  return OK;
}

/* reconnect: "Access denied for user '%s%s%n'" copied by mariadb_reconnect() */
static int test_conc882_reconnect(MYSQL *mysql)
{
  MYSQL *conn;
  my_bool reconnect= 1;
  unsigned long tid;

  mysql_query(mysql, "DROP USER IF EXISTS '" EVIL "'@'%'");
  mysql_query(mysql, "DROP USER IF EXISTS '" EVIL "'@'localhost'");
  if (mysql_query(mysql, "CREATE USER '" EVIL "'@'%' IDENTIFIED BY 'pw882'") ||
      mysql_query(mysql, "CREATE USER '" EVIL "'@'localhost' IDENTIFIED BY 'pw882'"))
  {
    diag("cannot create user (%s), skipping", mysql_error(mysql));
    return SKIP;
  }

  conn= mysql_init(NULL);
  mysql_options(conn, MYSQL_OPT_RECONNECT, &reconnect);
  if (!my_test_connect(conn, hostname, EVIL, "pw882", NULL,
                       port, socketname, 0, 1))
  {
    diag("connect as test user failed: %s", mysql_error(conn));
    mysql_close(conn);
    mysql_query(mysql, "DROP USER IF EXISTS '" EVIL "'@'%'");
    mysql_query(mysql, "DROP USER IF EXISTS '" EVIL "'@'localhost'");
    return SKIP;
  }
  tid= mysql_thread_id(conn);

  /* make the next reconnect fail with "Access denied for user '%s%s%n'" */
  mysql_query(mysql, "DROP USER '" EVIL "'@'%'");
  mysql_query(mysql, "DROP USER '" EVIL "'@'localhost'");
  {
    char kill_q[64];
    snprintf(kill_q, sizeof(kill_q), "KILL %lu", tid);
    check_mysql_rc(mysql_query(mysql, kill_q), mysql);
  }

  FAIL_IF(mysql_ping(conn) == 0, "ping must fail, reconnect is impossible");
  diag("error: %u %s", mysql_errno(conn), mysql_error(conn));
  FAIL_IF(!strstr(mysql_error(conn), EVIL),
          "reconnect error not returned verbatim");
  mysql_close(conn);
  return OK;
}

static int test_conc882_client_error_format(MYSQL *unused __attribute__((unused)))
{
#ifndef _WIN32
  const char *sock= "/nonexistent/conc882.sock";
  MYSQL *m= mysql_init(NULL);

  FAIL_IF(!m, "mysql_init failed");
  FAIL_IF(mysql_real_connect(m, "localhost", username, password, NULL,
                             0, sock, 0) != NULL, "connect must fail");
  diag("error: %u %s", mysql_errno(m), mysql_error(m));
  FAIL_IF(mysql_errno(m) != CR_CONNECTION_ERROR && mysql_errno(m) != CR_CONN_HOST_ERROR,
          "connection error expected");
  FAIL_IF(!strstr(mysql_error(m), sock), "socket name missing in message");
  FAIL_IF(strchr(mysql_error(m), '%'), "unformatted conversion left over");
  mysql_close(m);
#endif
  {
    MYSQL *m2= mysql_init(NULL);
    FAIL_IF(mysql_real_connect(m2, "127.0.0.1", username, password, NULL,
                               1, NULL, 0) != NULL, "connect must fail");
    diag("error: %u %s", mysql_errno(m2), mysql_error(m2));
    FAIL_IF(mysql_errno(m2) != CR_CONN_HOST_ERROR && mysql_errno(m2) != CR_CONNECTION_ERROR, "connection error expected");
    FAIL_IF(!strstr(mysql_error(m2), "127.0.0.1"), "host missing in message");
    FAIL_IF(strchr(mysql_error(m2), '%'), "unformatted conversion left over");
    mysql_close(m2);
  }
  return OK;
}

/* client error with the default message (format == NULL / 0) in
   stmt_set_error(): text must come from the client error table */
static int test_conc882_stmt_default_message(MYSQL *mysql)
{
  MYSQL_STMT *stmt= mysql_stmt_init(mysql);
  const char *q= "SELECT ?";
  int rc;

  FAIL_IF(!stmt, "mysql_stmt_init failed");
  rc= mysql_stmt_prepare(stmt, q, (unsigned long)strlen(q));
  check_stmt_rc(rc, stmt);

  rc= mysql_stmt_execute(stmt);            /* no parameters bound */
  FAIL_IF(rc == 0, "execute without bound params must fail");
  diag("stmt error: %u %s", mysql_stmt_errno(stmt), mysql_stmt_error(stmt));
  FAIL_IF(mysql_stmt_errno(stmt) != CR_PARAMS_NOT_BOUND, "errno 2031 expected");
  FAIL_IF(!strstr(mysql_stmt_error(stmt), "No data supplied"),
          "client error text missing");
  mysql_stmt_close(stmt);
  return OK;
}

/* server text containing a single, legitimate '%' must come back unchanged
   through conn->stmt and stmt->conn copies (also guards CONC-627 removal) */
static int test_conc882_percent_in_server_text(MYSQL *mysql)
{
  static const char *vals[]= {"100%", "50%% off", "%d", "a%", NULL};
  int i, rc;

  rc= mysql_query(mysql, "DROP TABLE IF EXISTS t_conc882b");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "CREATE TABLE t_conc882b (a VARCHAR(20) PRIMARY KEY)");
  check_mysql_rc(rc, mysql);

  for (i= 0; vals[i]; i++)
  {
    char q[128];
    MYSQL_STMT *stmt= mysql_stmt_init(mysql);
    char expect[64];

    snprintf(q, sizeof(q), "INSERT INTO t_conc882b VALUES ('%s')", vals[i]);
    snprintf(expect, sizeof(expect), "Duplicate entry '%s'", vals[i]);
    FAIL_IF(!stmt, "mysql_stmt_init failed");
    rc= mysql_stmt_prepare(stmt, q, (unsigned long)strlen(q));
    check_stmt_rc(rc, stmt);
    rc= mysql_stmt_execute(stmt);
    check_stmt_rc(rc, stmt);
    rc= mysql_stmt_execute(stmt);          /* duplicate */
    FAIL_IF(rc == 0, "duplicate key error expected");
    diag("stmt error: %s", mysql_stmt_error(stmt));
    FAIL_IF(mysql_stmt_errno(stmt) != 1062, "errno 1062 expected");
    FAIL_IF(!strstr(mysql_stmt_error(stmt), expect),
            "stmt: server text changed");
    mysql_stmt_close(stmt);

    /* connection level error with the same text */
    rc= mysql_query(mysql, q);
    FAIL_IF(rc == 0, "duplicate key error expected");
    FAIL_IF(!strstr(mysql_error(mysql), expect), "conn: server text changed");
  }
  rc= mysql_query(mysql, "DROP TABLE t_conc882b");
  check_mysql_rc(rc, mysql);
  return OK;
}

/* long server message: must be terminated and fit the error buffer */
static int test_conc882_long_message(MYSQL *mysql)
{
  char val[601], q[800];
  MYSQL_STMT *stmt;
  int rc;
  size_t len;

  memset(val, '%', sizeof(val) - 1);
  val[sizeof(val) - 1]= 0;
  rc= mysql_query(mysql, "DROP TABLE IF EXISTS t_conc882c");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "CREATE TABLE t_conc882c (a VARCHAR(700) "
                         "CHARACTER SET latin1 PRIMARY KEY)");
  check_mysql_rc(rc, mysql);
  snprintf(q, sizeof(q), "INSERT INTO t_conc882c VALUES ('%s')", val);
  rc= mysql_query(mysql, q);
  check_mysql_rc(rc, mysql);

  stmt= mysql_stmt_init(mysql);
  rc= mysql_stmt_prepare(stmt, q, (unsigned long)strlen(q));
  check_stmt_rc(rc, stmt);
  rc= mysql_stmt_execute(stmt);
  FAIL_IF(rc == 0, "duplicate key error expected");
  len= strlen(mysql_stmt_error(stmt));
  diag("stmt error length: %lu", (unsigned long)len);
  FAIL_IF(len == 0 || len >= MYSQL_ERRMSG_SIZE, "bad message length");
  FAIL_IF(strncmp(mysql_stmt_error(stmt), "Duplicate entry", 15),
          "message start changed");
  len= strlen(mysql_error(mysql));
  FAIL_IF(len == 0 || len >= MYSQL_ERRMSG_SIZE, "bad conn message length");
  mysql_stmt_close(stmt);
  rc= mysql_query(mysql, "DROP TABLE t_conc882c");
  check_mysql_rc(rc, mysql);
  return OK;
}

/* local infile with an ordinary name: template must be formatted exactly */
static int test_conc882_local_infile_plain(MYSQL *unused __attribute__((unused)))
{
  MYSQL *mysql= mysql_init(NULL);
  unsigned int opt= 1;
  int rc;

  mysql_options(mysql, MYSQL_OPT_LOCAL_INFILE, &opt);
  if (!my_test_connect(mysql, hostname, username, password, schema,
                       port, socketname, 0, 1))
  {
    mysql_close(mysql);
    return FAIL;
  }
  rc= mysql_query(mysql, "CREATE TEMPORARY TABLE t_conc882d (a INT)");
  check_mysql_rc(rc, mysql);
  rc= mysql_query(mysql, "LOAD DATA LOCAL INFILE '/nonexistent/plain.txt' "
                         "INTO TABLE t_conc882d");
  FAIL_IF(rc == 0, "error expected");
  if (mysql_errno(mysql) == 1148 || mysql_errno(mysql) == 3948)
  {
    mysql_close(mysql);
    return SKIP;
  }
  diag("error: %s", mysql_error(mysql));
  FAIL_IF(!strstr(mysql_error(mysql), "File '/nonexistent/plain.txt' not found"),
          "template not formatted");
  FAIL_IF(strchr(mysql_error(mysql), '%'), "unformatted conversion left over");
  mysql_close(mysql);
  return OK;
}

/* a successful reconnect must still work and leave no error behind */
static int test_conc882_reconnect_ok(MYSQL *mysql)
{
  MYSQL *conn= mysql_init(NULL);
  my_bool reconnect= 1;
  unsigned long tid;
  char kill_q[64];

  mysql_options(conn, MYSQL_OPT_RECONNECT, &reconnect);
  if (!my_test_connect(conn, hostname, username, password, schema,
                       port, socketname, 0, 1))
  {
    mysql_close(conn);
    return FAIL;
  }
  tid= mysql_thread_id(conn);
  snprintf(kill_q, sizeof(kill_q), "KILL %lu", tid);
  check_mysql_rc(mysql_query(mysql, kill_q), mysql);

  FAIL_IF(mysql_ping(conn) != 0, "ping with reconnect must succeed");
  FAIL_IF(mysql_errno(conn) != 0, "no error expected after reconnect");
  check_mysql_rc(mysql_query(conn, "SELECT 1"), conn);
  mysql_free_result(mysql_store_result(conn));
  mysql_close(conn);
  return OK;
}

struct my_tests_st my_tests[] = {
  {"test_conc882_stmt_server_error", test_conc882_stmt_server_error, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_execute_direct", test_conc882_execute_direct, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_local_infile", test_conc882_local_infile, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_reconnect", test_conc882_reconnect, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_client_error_format", test_conc882_client_error_format, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_stmt_default_message", test_conc882_stmt_default_message, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_percent_in_server_text", test_conc882_percent_in_server_text, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_long_message", test_conc882_long_message, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_local_infile_plain", test_conc882_local_infile_plain, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_conc882_reconnect_ok", test_conc882_reconnect_ok, TEST_CONNECTION_DEFAULT, 0, NULL, NULL},
  {"test_mdev35935", test_mdev35935, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_client_warnings", test_client_warnings, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_ps_client_warnings", test_ps_client_warnings, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_server_warnings", test_server_warnings, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_client_errors", test_client_errors, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_ps_client_errors", test_ps_client_errors, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_server_errors", test_server_errors, TEST_CONNECTION_DEFAULT, 0, NULL , "Open bug: #42364"},
  {"test_bug16143", test_bug16143, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_cuted_rows", test_cuted_rows, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {"test_parse_error_and_bad_length", test_parse_error_and_bad_length, TEST_CONNECTION_DEFAULT, 0, NULL , NULL},
  {NULL, NULL, 0, 0, NULL, NULL}
};

int main(int argc, char **argv)
{
  if (argc > 1)
    get_options(argc, argv);

  get_envvars();

  run_tests(my_tests);

  return(exit_status());
}
