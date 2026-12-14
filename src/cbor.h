/* The CBOR of CTAP2: definite lengths, shortest-form heads, map keys in
 * canonical order (hence unique), no tags or floats. */
#ifndef TPMPASSKEY_CBOR_H
#define TPMPASSKEY_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum cbor_type {
	CBOR_UINT = 0,
	CBOR_NINT = 1, /* the value is -1 - val */
	CBOR_BYTES = 2,
	CBOR_TEXT = 3,
	CBOR_ARRAY = 4,
	CBOR_MAP = 5,
	CBOR_SIMPLE = 7, /* val: 20 false, 21 true, 22 null */
};

/* A decoded item, pointing into the input. */
struct cbor {
	uint8_t type;
	uint64_t val; /* integer, string length, or number of entries */
	const uint8_t *start, *body, *end;
};

/* Decode one item that fills the whole buffer, checking all it contains. */
bool cbor_decode(const uint8_t *buf, size_t len, struct cbor *out);
/* The first child of an array or map, then the item after it. Keys and values
 * of a map are both children. Only for items from a successful cbor_decode. */
bool cbor_child(const struct cbor *parent, struct cbor *child);
bool cbor_next(const struct cbor *parent, struct cbor *item);
bool cbor_map_int(const struct cbor *map, int64_t key, struct cbor *value);
bool cbor_map_text(const struct cbor *map, const char *key, struct cbor *value);
bool cbor_text_is(const struct cbor *item, const char *s);

/* Encoder. The caller counts entries and writes map keys in order. */
struct cbor_writer {
	uint8_t *buf;
	size_t cap, len;
	bool overflow;
};

void cbor_put_raw(struct cbor_writer *w, const void *data, size_t len);
void cbor_put_int(struct cbor_writer *w, int64_t v);
void cbor_put_bytes(struct cbor_writer *w, const void *data, size_t len);
void cbor_put_text(struct cbor_writer *w, const char *s);
void cbor_put_array(struct cbor_writer *w, size_t n);
void cbor_put_map(struct cbor_writer *w, size_t n);
void cbor_put_bool(struct cbor_writer *w, bool v);

#endif
