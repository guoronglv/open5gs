#include "ogs-core.h"

#include <stdarg.h>
#include <string.h>

#include "test-bson.h"

#ifndef OGS_HAVE_MONGODB

const char test_bcon_tag_utf8[] = "utf8";
const char test_bcon_tag_int32[] = "int32";
const char test_bcon_tag_int64[] = "int64";
const char test_bcon_tag_bool[] = "bool";
const char test_bcon_tag_null[] = "null";

static bson_t *node_new(test_bson_type_e type, const char *key)
{
    bson_t *node = ogs_calloc(1, sizeof(*node));

    ogs_assert(node);
    node->type = type;
    if (key)
        node->key = ogs_strdup(key);
    return node;
}

static void node_free(bson_t *node)
{
    bson_t *next;

    while (node) {
        next = node->next;
        node_free(node->child);
        if (node->key)
            ogs_free(node->key);
        if (node->utf8)
            ogs_free(node->utf8);
        ogs_free(node);
        node = next;
    }
}

void bson_destroy(bson_t *doc)
{
    if (!doc)
        return;
    doc->next = NULL;
    node_free(doc);
}

static void node_append(bson_t *parent, bson_t *node)
{
    bson_t *last = parent->child;

    if (!last) {
        parent->child = node;
        return;
    }
    while (last->next)
        last = last->next;
    last->next = node;
}

/* The next argument is a typed value (tag followed by the value) */
static bson_t *read_value(
        const char *tag, const char *key, va_list *ap)
{
    bson_t *node;

    if (tag == test_bcon_tag_utf8) {
        node = node_new(TEST_BSON_UTF8, key);
        node->utf8 = ogs_strdup(va_arg(*ap, const char *));
    } else if (tag == test_bcon_tag_int32) {
        node = node_new(TEST_BSON_INT32, key);
        node->integer = va_arg(*ap, int);
    } else if (tag == test_bcon_tag_int64) {
        node = node_new(TEST_BSON_INT64, key);
        node->integer = va_arg(*ap, int64_t);
    } else if (tag == test_bcon_tag_bool) {
        node = node_new(TEST_BSON_BOOL, key);
        node->integer = va_arg(*ap, int) ? 1 : 0;
    } else if (tag == test_bcon_tag_null) {
        node = node_new(TEST_BSON_NULL, key);
    } else {
        return NULL;
    }
    return node;
}

/*
 * Fill "parent" until its closing bracket. Documents read key/value pairs and
 * arrays read values only. A value is "{", "[" or a typed value.
 */
static void read_members(bson_t *parent, va_list *ap)
{
    const char *arg, *key;
    bson_t *node;
    bool is_array = parent->type == TEST_BSON_ARRAY;

    for (;;) {
        key = NULL;
        arg = va_arg(*ap, const char *);
        if (!arg)
            return;
        if (is_array) {
            if (!strcmp(arg, "]"))
                return;
        } else {
            if (!strcmp(arg, "}"))
                return;
            key = arg;
            arg = va_arg(*ap, const char *);
            ogs_assert(arg);
        }

        if (!strcmp(arg, "{")) {
            node = node_new(TEST_BSON_DOCUMENT, key);
            read_members(node, ap);
        } else if (!strcmp(arg, "[")) {
            node = node_new(TEST_BSON_ARRAY, key);
            read_members(node, ap);
        } else {
            node = read_value(arg, key, ap);
            ogs_assert(node);
        }
        node_append(parent, node);
    }
}

bson_t *test_bcon_new(const char *first, ...)
{
    bson_t *root = node_new(TEST_BSON_DOCUMENT, NULL);
    bson_t *node;
    const char *key = first, *arg;
    va_list ap;

    va_start(ap, first);
    while (key) {
        arg = va_arg(ap, const char *);
        ogs_assert(arg);
        if (!strcmp(arg, "{")) {
            node = node_new(TEST_BSON_DOCUMENT, key);
            read_members(node, &ap);
        } else if (!strcmp(arg, "[")) {
            node = node_new(TEST_BSON_ARRAY, key);
            read_members(node, &ap);
        } else {
            node = read_value(arg, key, &ap);
            ogs_assert(node);
        }
        node_append(root, node);
        key = va_arg(ap, const char *);
    }
    va_end(ap);
    return root;
}

const bson_t *test_bson_find(const bson_t *doc, const char *key)
{
    const bson_t *node;

    if (!doc)
        return NULL;
    for (node = doc->child; node; node = node->next)
        if (node->key && !strcmp(node->key, key))
            return node;
    return NULL;
}

const char *test_bson_utf8(const bson_t *doc, const char *key)
{
    const bson_t *node = test_bson_find(doc, key);

    return node && node->type == TEST_BSON_UTF8 ? node->utf8 : NULL;
}

int64_t test_bson_int(const bson_t *doc, const char *key, int64_t fallback)
{
    const bson_t *node = test_bson_find(doc, key);

    if (!node || (node->type != TEST_BSON_INT32 &&
                node->type != TEST_BSON_INT64 && node->type != TEST_BSON_BOOL))
        return fallback;
    return node->integer;
}

#endif /* !OGS_HAVE_MONGODB */
