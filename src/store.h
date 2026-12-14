/* What outlives a request: the passkeys, the signature counter and the secret
 * that ties keys to this installation. With no directory, all stays in memory. */
#ifndef TPMPASSKEY_STORE_H
#define TPMPASSKEY_STORE_H

#include "ctap2.h"

#define STORE_MAX 128

struct store {
	int dir; /* -1: memory only */
	uint32_t counter;
	size_t n;
	struct ctap2_cred creds[STORE_MAX]; /* oldest first */
};

/* Load from path, which must exist; NULL for memory only. 0 or -errno. A
 * damaged file is an error: it is never silently replaced. */
int store_open(struct store *s, const char *path);
void store_close(struct store *s);
/* The installation secret, made on first use. 0 or -errno. */
int store_secret(struct store *s, uint8_t secret[32]);
/* The three operations of struct ctap2_backend. */
int store_save(struct store *s, const struct ctap2_cred *cred);
size_t store_find(struct store *s, const uint8_t rp_hash[32],
		  struct ctap2_cred *out, size_t max);
int store_counter(struct store *s, uint32_t *value);

#endif
