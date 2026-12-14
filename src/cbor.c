#include "cbor.h"

#include <string.h>

#define MAX_DEPTH 8

static bool valid_utf8(const uint8_t *s, size_t n)
{
	size_t i = 0;

	while (i < n) {
		uint8_t c = s[i++];
		uint32_t cp, min;
		int more;

		if (c < 0x80)
			continue;
		if ((c & 0xe0) == 0xc0) {
			cp = c & 0x1f, more = 1, min = 0x80;
		} else if ((c & 0xf0) == 0xe0) {
			cp = c & 0x0f, more = 2, min = 0x800;
		} else if ((c & 0xf8) == 0xf0) {
			cp = c & 0x07, more = 3, min = 0x10000;
		} else {
			return false;
		}
		if ((size_t)more > n - i)
			return false;
		while (more--) {
			if ((s[i] & 0xc0) != 0x80)
				return false;
			cp = cp << 6 | (s[i++] & 0x3f);
		}
		if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
			return false;
	}
	return true;
}

/* CTAP2 canonical order: major type, then encoded length, then bytes. */
static bool key_before(const struct cbor *a, const struct cbor *b)
{
	size_t la = a->end - a->start, lb = b->end - b->start;

	if (a->type != b->type)
		return a->type < b->type;
	if (la != lb)
		return la < lb;
	return memcmp(a->start, b->start, la) < 0;
}

static bool parse(const uint8_t *p, const uint8_t *end, int depth,
		  struct cbor *out)
{
	static const uint64_t minimum[] = {24, 0x100, 0x10000, 0x100000000};
	struct cbor item, prev;
	uint8_t info;
	uint64_t val;

	if (p >= end || depth > MAX_DEPTH)
		return false;
	out->start = p;
	out->type = *p >> 5;
	info = *p++ & 0x1f;
	if (info < 24) {
		val = info;
	} else if (info < 28) {
		size_t n = (size_t)1 << (info - 24);

		if ((size_t)(end - p) < n)
			return false;
		for (val = 0; n; n--)
			val = val << 8 | *p++;
		if (val < minimum[info - 24])
			return false;
	} else {
		return false;
	}
	out->val = val;
	out->body = p;

	switch (out->type) {
	case CBOR_UINT:
	case CBOR_NINT:
		break;
	case CBOR_BYTES:
	case CBOR_TEXT:
		if (val > (uint64_t)(end - p))
			return false;
		if (out->type == CBOR_TEXT && !valid_utf8(p, val))
			return false;
		p += val;
		break;
	case CBOR_ARRAY:
		for (uint64_t i = 0; i < val; i++, p = item.end)
			if (!parse(p, end, depth + 1, &item))
				return false;
		break;
	case CBOR_MAP:
		for (uint64_t i = 0; i < val; i++, p = item.end) {
			if (!parse(p, end, depth + 1, &item))
				return false;
			if (item.type != CBOR_UINT && item.type != CBOR_NINT &&
			    item.type != CBOR_TEXT)
				return false;
			if (i && !key_before(&prev, &item))
				return false;
			prev = item;
			if (!parse(item.end, end, depth + 1, &item))
				return false;
		}
		break;
	case CBOR_SIMPLE:
		if (info < 20 || info > 22)
			return false;
		break;
	default: /* tags */
		return false;
	}
	out->end = p;
	return true;
}

bool cbor_decode(const uint8_t *buf, size_t len, struct cbor *out)
{
	return len && parse(buf, buf + len, 0, out) && out->end == buf + len;
}

bool cbor_child(const struct cbor *parent, struct cbor *child)
{
	if ((parent->type != CBOR_ARRAY && parent->type != CBOR_MAP) ||
	    parent->body == parent->end)
		return false;
	return parse(parent->body, parent->end, 0, child);
}

bool cbor_next(const struct cbor *parent, struct cbor *item)
{
	if (item->end == parent->end)
		return false;
	return parse(item->end, parent->end, 0, item);
}

bool cbor_text_is(const struct cbor *item, const char *s)
{
	return item->type == CBOR_TEXT && item->val == strlen(s) &&
	       !memcmp(item->body, s, item->val);
}

static bool map_find(const struct cbor *map, const char *text, int64_t num,
		     struct cbor *value)
{
	struct cbor key;
	bool more;

	if (map->type != CBOR_MAP)
		return false;
	for (more = cbor_child(map, &key); more; more = cbor_next(map, &key)) {
		bool match;

		if (text)
			match = cbor_text_is(&key, text);
		else if (num >= 0)
			match = key.type == CBOR_UINT && key.val == (uint64_t)num;
		else
			match = key.type == CBOR_NINT &&
				key.val == (uint64_t)(-1 - num);
		if (!cbor_next(map, &key))
			return false;
		if (match) {
			*value = key;
			return true;
		}
	}
	return false;
}

bool cbor_map_int(const struct cbor *map, int64_t key, struct cbor *value)
{
	return map_find(map, NULL, key, value);
}

bool cbor_map_text(const struct cbor *map, const char *key, struct cbor *value)
{
	return map_find(map, key, 0, value);
}

void cbor_put_raw(struct cbor_writer *w, const void *data, size_t len)
{
	if (w->overflow || len > w->cap - w->len) {
		w->overflow = true;
		return;
	}
	if (len)
		memcpy(w->buf + w->len, data, len);
	w->len += len;
}

static void put_head(struct cbor_writer *w, uint8_t type, uint64_t val)
{
	uint8_t head[9] = {type << 5};
	int n = 0;

	if (val < 24) {
		head[0] |= val;
	} else {
		n = val <= 0xff ? 1 : val <= 0xffff ? 2 : val <= 0xffffffff ? 4 : 8;
		head[0] |= n == 1 ? 24 : n == 2 ? 25 : n == 4 ? 26 : 27;
		for (int i = 0; i < n; i++)
			head[1 + i] = val >> (8 * (n - 1 - i));
	}
	cbor_put_raw(w, head, 1 + n);
}

void cbor_put_int(struct cbor_writer *w, int64_t v)
{
	if (v >= 0)
		put_head(w, CBOR_UINT, v);
	else
		put_head(w, CBOR_NINT, -1 - v);
}

void cbor_put_bytes(struct cbor_writer *w, const void *data, size_t len)
{
	put_head(w, CBOR_BYTES, len);
	cbor_put_raw(w, data, len);
}

void cbor_put_text(struct cbor_writer *w, const char *s)
{
	size_t len = strlen(s);

	put_head(w, CBOR_TEXT, len);
	cbor_put_raw(w, s, len);
}

void cbor_put_array(struct cbor_writer *w, size_t n)
{
	put_head(w, CBOR_ARRAY, n);
}

void cbor_put_map(struct cbor_writer *w, size_t n)
{
	put_head(w, CBOR_MAP, n);
}

void cbor_put_bool(struct cbor_writer *w, bool v)
{
	put_head(w, CBOR_SIMPLE, v ? 21 : 20);
}
