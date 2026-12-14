#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cbor.h"

/* passkeys: a CBOR array of maps {1: id, 2: rp hash, 3: user id, 4: name,
 * 5: display name}. counter: 4 bytes, big-endian. secret: 32 bytes. */
#define FILE_MAX (STORE_MAX * 600)

/* The whole file, or -ENOENT. */
static int read_file(int dir, const char *name, uint8_t *buf, size_t cap,
		     size_t *len)
{
	int fd = openat(dir, name, O_RDONLY | O_CLOEXEC), r = 0;
	ssize_t n;

	if (fd < 0)
		return -errno;
	for (*len = 0; *len < cap; *len += n) {
		n = read(fd, buf + *len, cap - *len);
		if (n <= 0) {
			r = n ? -errno : 0;
			break;
		}
	}
	if (*len == cap)
		r = -EFBIG;
	close(fd);
	return r;
}

/* Replace a file as a whole: after a crash it is the old one or the new one. */
static int write_file(int dir, const char *name, const void *data, size_t len)
{
	char tmp[64];
	int fd, r = 0;

	snprintf(tmp, sizeof(tmp), "%s.tmp", name);
	fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	if (write(fd, data, len) != (ssize_t)len || fsync(fd))
		r = errno ? -errno : -EIO;
	close(fd);
	if (!r && renameat(dir, tmp, dir, name))
		r = -errno;
	if (!r && fsync(dir))
		r = -errno;
	return r;
}

static bool field(const struct cbor *map, int key, uint8_t type, size_t max,
		  struct cbor *v)
{
	return cbor_map_int(map, key, v) && v->type == type && v->val <= max;
}

static int decode(struct store *s, const uint8_t *buf, size_t len)
{
	struct cbor list, item, v;
	bool more;

	if (!cbor_decode(buf, len, &list) || list.type != CBOR_ARRAY ||
	    list.val > STORE_MAX)
		return -EBADMSG;
	for (more = cbor_child(&list, &item); more;
	     more = cbor_next(&list, &item)) {
		struct ctap2_cred *c = &s->creds[s->n];

		memset(c, 0, sizeof(*c));
		if (!field(&item, 1, CBOR_BYTES, sizeof(c->id), &v))
			return -EBADMSG;
		memcpy(c->id, v.body, c->id_len = v.val);
		if (!field(&item, 2, CBOR_BYTES, 32, &v) || v.val != 32)
			return -EBADMSG;
		memcpy(c->rp_hash, v.body, 32);
		if (!field(&item, 3, CBOR_BYTES, sizeof(c->user_id), &v))
			return -EBADMSG;
		memcpy(c->user_id, v.body, c->user_id_len = v.val);
		if (!field(&item, 4, CBOR_TEXT, CTAP2_NAME_MAX, &v))
			return -EBADMSG;
		memcpy(c->name, v.body, v.val);
		if (!field(&item, 5, CBOR_TEXT, CTAP2_NAME_MAX, &v))
			return -EBADMSG;
		memcpy(c->display_name, v.body, v.val);
		s->n++;
	}
	return 0;
}

static int write_creds(struct store *s)
{
	static uint8_t buf[FILE_MAX];
	struct cbor_writer w = {buf, sizeof(buf), 0, false};

	if (s->dir < 0)
		return 0;
	cbor_put_array(&w, s->n);
	for (size_t i = 0; i < s->n; i++) {
		const struct ctap2_cred *c = &s->creds[i];

		cbor_put_map(&w, 5);
		cbor_put_int(&w, 1), cbor_put_bytes(&w, c->id, c->id_len);
		cbor_put_int(&w, 2), cbor_put_bytes(&w, c->rp_hash, 32);
		cbor_put_int(&w, 3);
		cbor_put_bytes(&w, c->user_id, c->user_id_len);
		cbor_put_int(&w, 4), cbor_put_text(&w, c->name);
		cbor_put_int(&w, 5), cbor_put_text(&w, c->display_name);
	}
	return w.overflow ? -EFBIG : write_file(s->dir, "passkeys", buf, w.len);
}

int store_open(struct store *s, const char *path)
{
	static uint8_t buf[FILE_MAX];
	uint8_t counter[5];
	size_t len;
	int r;

	memset(s, 0, sizeof(*s));
	s->dir = -1;
	if (!path)
		return 0;
	s->dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (s->dir < 0)
		return -errno;
	r = read_file(s->dir, "passkeys", buf, sizeof(buf), &len);
	if (!r)
		r = decode(s, buf, len);
	if (r && r != -ENOENT)
		goto fail;
	r = read_file(s->dir, "counter", counter, sizeof(counter), &len);
	if (!r && len != 4)
		r = -EBADMSG;
	if (!r)
		s->counter = (uint32_t)counter[0] << 24 |
			     (uint32_t)counter[1] << 16 |
			     (uint32_t)counter[2] << 8 | counter[3];
	else if (r != -ENOENT)
		goto fail;
	return 0;
fail:
	store_close(s);
	return r;
}

void store_close(struct store *s)
{
	if (s->dir >= 0)
		close(s->dir);
	s->dir = -1;
	s->n = 0;
}

int store_secret(struct store *s, uint8_t secret[32])
{
	uint8_t buf[33];
	size_t len;
	int r;

	if (s->dir >= 0) {
		r = read_file(s->dir, "secret", buf, sizeof(buf), &len);
		if (!r && len != 32)
			r = -EBADMSG;
		if (!r)
			memcpy(secret, buf, 32);
		if (r != -ENOENT)
			return r;
	}
	if (RAND_bytes(secret, 32) != 1)
		return -EIO;
	return s->dir < 0 ? 0 : write_file(s->dir, "secret", secret, 32);
}

int store_save(struct store *s, const struct ctap2_cred *cred)
{
	static struct ctap2_cred old;
	size_t i, at = s->n;
	int r;

	for (i = 0; i < s->n; i++)
		if (s->creds[i].user_id_len == cred->user_id_len &&
		    !memcmp(s->creds[i].user_id, cred->user_id,
			    cred->user_id_len) &&
		    !memcmp(s->creds[i].rp_hash, cred->rp_hash, 32))
			at = i;
	if (at < s->n) { /* replace, and count it as the newest */
		old = s->creds[at];
		memmove(&s->creds[at], &s->creds[at + 1],
			(--s->n - at) * sizeof(old));
	} else if (s->n == STORE_MAX) {
		return -1;
	}
	s->creds[s->n++] = *cred;
	r = write_creds(s);
	if (r) {
		fprintf(stderr, "passkeys not saved: %s\n", strerror(-r));
		/* Memory must not promise what the disk does not hold. */
		s->n--;
		if (at <= s->n) {
			memmove(&s->creds[at + 1], &s->creds[at],
				(s->n++ - at) * sizeof(old));
			s->creds[at] = old;
		}
		return -1;
	}
	return 0;
}

size_t store_find(struct store *s, const uint8_t rp_hash[32],
		  struct ctap2_cred *out, size_t max)
{
	size_t n = 0;

	for (size_t i = s->n; i-- && n < max;)
		if (!memcmp(s->creds[i].rp_hash, rp_hash, 32))
			out[n++] = s->creds[i];
	return n;
}

int store_counter(struct store *s, uint32_t *value)
{
	uint32_t next = s->counter + 1;
	uint8_t buf[4] = {next >> 24, next >> 16, next >> 8, next};
	int r = s->dir < 0 ? 0 : write_file(s->dir, "counter", buf, 4);

	if (r) {
		fprintf(stderr, "counter not saved: %s\n", strerror(-r));
		return -1;
	}
	*value = s->counter = next;
	return 0;
}
