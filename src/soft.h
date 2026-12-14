/* A throwaway backend for development: keys and passkeys live in memory and are
 * gone when the process exits. */
#ifndef FIDOD_SOFT_H
#define FIDOD_SOFT_H

#include <openssl/evp.h>

#include "ctap2.h"

#define SOFT_KEYS 64
#define SOFT_ID 32

struct soft {
	struct {
		uint8_t id[SOFT_ID], rp_hash[32];
		EVP_PKEY *key;
	} keys[SOFT_KEYS];
	size_t nkeys;
	struct ctap2_cred creds[SOFT_KEYS]; /* oldest first */
	size_t ncreds;
	uint32_t counter;
};

extern const struct ctap2_backend soft_backend; /* ctx: a zeroed struct soft */
void soft_free(struct soft *s);

#endif
