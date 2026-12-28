/*
 * Minimal stand-in for the part of libbson that the test fixtures use.
 *
 * The test subscribers are written once as BCON documents (BCON_NEW). A build
 * without MongoDB has no libbson, so this header gives the same syntax with a
 * small document tree. test-db-sqlite.c turns that tree into rows of the SQLite
 * subscriber database. It is not a BSON implementation: nothing is encoded.
 */

#ifndef TEST_BSON_H
#define TEST_BSON_H

#include <stdint.h>

#include "ogs-dbi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TEST_BSON_DOCUMENT = 1,
    TEST_BSON_ARRAY,
    TEST_BSON_UTF8,
    TEST_BSON_INT32,
    TEST_BSON_INT64,
    TEST_BSON_BOOL,
    TEST_BSON_NULL
} test_bson_type_e;

struct _bson_t {
    test_bson_type_e type;
    char *key;              /* NULL for array members and the root */
    char *utf8;
    int64_t integer;        /* INT32, INT64 and BOOL */
    struct _bson_t *child;  /* first member of DOCUMENT / ARRAY */
    struct _bson_t *next;   /* next sibling */
};

extern const char test_bcon_tag_utf8[];
extern const char test_bcon_tag_int32[];
extern const char test_bcon_tag_int64[];
extern const char test_bcon_tag_bool[];
extern const char test_bcon_tag_null[];

/* BCON_NEW("key", BCON_UTF8("v"), "list", "[", BCON_INT32(1), "]", ...) */
bson_t *test_bcon_new(const char *first, ...);
void bson_destroy(bson_t *doc);

const bson_t *test_bson_find(const bson_t *doc, const char *key);
const char *test_bson_utf8(const bson_t *doc, const char *key);
int64_t test_bson_int(const bson_t *doc, const char *key, int64_t fallback);

/* SQLite test database (test-db-sqlite.c) */
int test_db_sqlite_insert(const char *imsi,
        const char *k, const char *opc, const bson_t *doc);
int test_db_sqlite_remove(const char *imsi);
int test_db_sqlite_eir_put(const char *pei, const char *supi);
int test_db_sqlite_eir_set(const char *pei, const char *supi,
        const char *status, bool replace);
int test_db_sqlite_eir_remove(const char *pei, const char *supi);
int test_db_sqlite_eir_clear_pei(const char *pei);

#define BCON_NEW(...) test_bcon_new(__VA_ARGS__, NULL)
#define BCON_UTF8(_v) test_bcon_tag_utf8, ((const char *)(_v))
#define BCON_INT32(_v) test_bcon_tag_int32, ((int)(_v))
#define BCON_INT64(_v) test_bcon_tag_int64, ((int64_t)(_v))
#define BCON_BOOL(_v) test_bcon_tag_bool, ((int)(_v))
#define BCON_NULL test_bcon_tag_null

#ifdef __cplusplus
}
#endif

#endif /* TEST_BSON_H */
