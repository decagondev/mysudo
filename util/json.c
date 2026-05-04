/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2013-2020 Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * JSON encoding for mysudo.
 * Used by "sudo -l" JSON output and cvtsudoers.
 * Supports objects, arrays, strings, numbers, booleans, null, and id types.
 */

#include "../include/sudo.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <stdarg.h>

/*
 * ============================================================
 * JSON value types
 * ============================================================
 */
enum json_value_type {
    JSON_STRING,
    JSON_ID,
    JSON_NUMBER,
    JSON_NULL,
    JSON_BOOL,
    JSON_ARRAY,
    JSON_OBJECT
};

struct json_value {
    enum json_value_type type;
    union {
        char *string;
        long long number;
        unsigned int id;
        bool boolean;
    } u;
};

struct json_container {
    char *buf;
    unsigned int buflen;
    unsigned int bufsize;
    int indent_level;
    int indent_increment;
    bool need_comma;
    bool minimal;
    bool memfatal;
    bool quiet;
};

/*
 * ============================================================
 * Internal helpers
 * ============================================================
 */

/*
 * Double the size of the json buffer.
 * Returns true on success, false if out of memory.
 */
static bool
json_expand_buf(struct json_container *jsonc)
{
    char *newbuf;

    newbuf = reallocarray(jsonc->buf, 2, jsonc->bufsize);
    if (newbuf == NULL) {
        if (jsonc->memfatal) {
            fprintf(stderr, "%s: unable to allocate memory\n", __func__);
            exit(1);
        }
        return false;
    }
    jsonc->buf = newbuf;
    jsonc->bufsize *= 2;
    return true;
}

/*
 * Start a new line and indent unless formatting as minimal JSON.
 */
static bool
json_new_line(struct json_container *jsonc)
{
    int indent = jsonc->indent_level;

    /* No non-essential white space in minimal mode. */
    if (jsonc->minimal)
        return true;

    while (jsonc->buflen + 1 + indent >= jsonc->bufsize) {
        if (!json_expand_buf(jsonc))
            return false;
    }
    jsonc->buf[jsonc->buflen++] = '\n';
    while (indent--) {
        jsonc->buf[jsonc->buflen++] = ' ';
    }
    jsonc->buf[jsonc->buflen] = '\0';
    return true;
}

/*
 * Append a string to the JSON buffer, expanding as needed.
 * Does not perform any quoting.
 */
static bool
json_append_buf(struct json_container *jsonc, const char *str)
{
    size_t len;

    len = strlen(str);
    while (jsonc->buflen + len >= jsonc->bufsize) {
        if (!json_expand_buf(jsonc))
            return false;
    }

    memcpy(jsonc->buf + jsonc->buflen, str, len);
    jsonc->buflen += len;
    jsonc->buf[jsonc->buflen] = '\0';
    return true;
}

/*
 * Append a quoted JSON string, escaping special chars and expanding as needed.
 * Treats strings as 8-bit ASCII, escaping control characters.
 */
static bool
json_append_string(struct json_container *jsonc, const char *str)
{
    const char hex[] = "0123456789abcdef";
    unsigned char ch;

    if (!json_append_buf(jsonc, "\""))
        return false;
    while ((ch = *str++) != '\0') {
        char buf[sizeof("\\u0000")], *cp = buf;

        switch (ch) {
        case '"':
        case '\\':
            *cp++ = '\\';
            break;
        case '\b':
            *cp++ = '\\';
            ch = 'b';
            break;
        case '\f':
            *cp++ = '\\';
            ch = 'f';
            break;
        case '\n':
            *cp++ = '\\';
            ch = 'n';
            break;
        case '\r':
            *cp++ = '\\';
            ch = 'r';
            break;
        case '\t':
            *cp++ = '\\';
            ch = 't';
            break;
        default:
            if (iscntrl(ch)) {
                /* Escape control characters as \u00XX */
                *cp++ = '\\';
                *cp++ = 'u';
                *cp++ = '0';
                *cp++ = '0';
                *cp++ = hex[ch >> 4];
                ch = hex[ch & 0x0f];
            }
            break;
        }
        *cp++ = ch;
        *cp = '\0';
        if (!json_append_buf(jsonc, buf))
            return false;
    }
    if (!json_append_buf(jsonc, "\""))
        return false;
    return true;
}

/*
 * ============================================================
 * Public API
 * ============================================================
 */

/*
 * Initialize a JSON container with the given indent and options.
 * Allocates an initial 64K buffer.
 */
bool
sudo_json_init(struct json_container *jsonc, int indent, bool minimal,
    bool memfatal, bool quiet)
{
    memset(jsonc, 0, sizeof(*jsonc));
    jsonc->indent_level = indent;
    jsonc->indent_increment = indent;
    jsonc->minimal = minimal;
    jsonc->memfatal = memfatal;
    jsonc->quiet = quiet;
    jsonc->buf = malloc(64 * 1024);
    if (jsonc->buf == NULL) {
        if (jsonc->memfatal) {
            fprintf(stderr, "%s: unable to allocate memory\n", __func__);
            exit(1);
        }
        return false;
    }
    *jsonc->buf = '\0';
    jsonc->bufsize = 64 * 1024;
    return true;
}

/*
 * Free a JSON container and zero it out.
 */
void
sudo_json_free(struct json_container *jsonc)
{
    free(jsonc->buf);
    memset(jsonc, 0, sizeof(*jsonc));
}

/*
 * Open a JSON object.
 * If name is non-NULL, it is used as the key for the object.
 */
bool
sudo_json_open_object(struct json_container *jsonc, const char *name)
{
    if (jsonc->need_comma) {
        if (!json_append_buf(jsonc, ","))
            return false;
    }
    if (!json_new_line(jsonc))
        return false;

    if (name != NULL) {
        json_append_string(jsonc, name);
        if (!json_append_buf(jsonc, jsonc->minimal ? ":{" : ": {"))
            return false;
    } else {
        if (!json_append_buf(jsonc, "{"))
            return false;
    }

    jsonc->indent_level += jsonc->indent_increment;
    jsonc->need_comma = false;
    return true;
}

/*
 * Close a JSON object.
 */
bool
sudo_json_close_object(struct json_container *jsonc)
{
    if (!jsonc->minimal) {
        jsonc->indent_level -= jsonc->indent_increment;
        if (!json_new_line(jsonc))
            return false;
    }
    if (!json_append_buf(jsonc, "}"))
        return false;
    return true;
}

/*
 * Open a JSON array.
 * If name is non-NULL, it is used as the key for the array.
 */
bool
sudo_json_open_array(struct json_container *jsonc, const char *name)
{
    if (jsonc->need_comma) {
        if (!json_append_buf(jsonc, ","))
            return false;
    }
    if (!json_new_line(jsonc))
        return false;

    if (name != NULL) {
        json_append_string(jsonc, name);
        if (!json_append_buf(jsonc, jsonc->minimal ? ":[" : ": ["))
            return false;
    } else {
        if (!json_append_buf(jsonc, "["))
            return false;
    }

    jsonc->indent_level += jsonc->indent_increment;
    jsonc->need_comma = false;
    return true;
}

/*
 * Close a JSON array.
 */
bool
sudo_json_close_array(struct json_container *jsonc)
{
    if (!jsonc->minimal) {
        jsonc->indent_level -= jsonc->indent_increment;
        if (!json_new_line(jsonc))
            return false;
    }
    if (!json_append_buf(jsonc, "]"))
        return false;
    return true;
}

/*
 * Internal: add a value, optionally wrapped as a single-element object.
 * Supports JSON_STRING, JSON_ID, JSON_NUMBER, JSON_NULL, JSON_BOOL.
 */
static bool
sudo_json_add_value_int(struct json_container *jsonc, const char *name,
    struct json_value *value, bool as_object)
{
    struct json_container saved_container = *jsonc;
    char numbuf[(((sizeof(long long) * 8) + 2) / 3) + 2];

    /* Add comma if we are continuing an object/array. */
    if (jsonc->need_comma) {
        if (!json_append_buf(jsonc, ","))
            goto bad;
    }
    if (!json_new_line(jsonc))
        goto bad;
    jsonc->need_comma = true;

    if (as_object) {
        if (!json_append_buf(jsonc, jsonc->minimal ? "{" : "{ "))
            goto bad;
    }

    /* name */
    if (name != NULL) {
        if (!json_append_string(jsonc, name))
            goto bad;
        if (!json_append_buf(jsonc, jsonc->minimal ? ":" : ": "))
            goto bad;
    }

    /* value */
    switch (value->type) {
    case JSON_STRING:
        if (!json_append_string(jsonc, value->u.string))
            goto bad;
        break;
    case JSON_ID:
        snprintf(numbuf, sizeof(numbuf), "%u", (unsigned int)value->u.id);
        if (!json_append_buf(jsonc, numbuf))
            goto bad;
        break;
    case JSON_NUMBER:
        snprintf(numbuf, sizeof(numbuf), "%lld", value->u.number);
        if (!json_append_buf(jsonc, numbuf))
            goto bad;
        break;
    case JSON_NULL:
        if (!json_append_buf(jsonc, "null"))
            goto bad;
        break;
    case JSON_BOOL:
        if (!json_append_buf(jsonc, value->u.boolean ? "true" : "false"))
            goto bad;
        break;
    case JSON_ARRAY:
        if (!jsonc->quiet)
            fprintf(stderr, "internal error: add JSON_ARRAY as a value\n");
        goto bad;
    case JSON_OBJECT:
        if (!jsonc->quiet)
            fprintf(stderr, "internal error: add JSON_OBJECT as a value\n");
        goto bad;
    default:
        if (!jsonc->quiet)
            fprintf(stderr, "internal error: unknown JSON type %d\n", value->type);
        goto bad;
    }

    if (as_object) {
        if (!json_append_buf(jsonc, jsonc->minimal ? "}" : " }"))
            goto bad;
    }

    return true;
bad:
    /* Restore container but handle reallocation of buf. */
    saved_container.buf = jsonc->buf;
    saved_container.bufsize = jsonc->bufsize;
    *jsonc = saved_container;
    jsonc->buf[jsonc->buflen] = '\0';
    return false;
}

/*
 * Add a named value to the JSON container.
 */
bool
sudo_json_add_value(struct json_container *jsonc, const char *name,
    struct json_value *value)
{
    return sudo_json_add_value_int(jsonc, name, value, false);
}

/*
 * Add a named value wrapped in a single-element object: { "name": value }
 */
bool
sudo_json_add_value_as_object(struct json_container *jsonc, const char *name,
    struct json_value *value)
{
    return sudo_json_add_value_int(jsonc, name, value, true);
}

/*
 * Return a pointer to the JSON buffer.
 */
char *
sudo_json_get_buf(struct json_container *jsonc)
{
    return jsonc->buf;
}

/*
 * Return the current length of the JSON buffer.
 */
unsigned int
sudo_json_get_len(struct json_container *jsonc)
{
    return jsonc->buflen;
}
