/* The backend of the tests: keys in memory, no TPM. */
#ifndef TPMPASSKEY_SOFT_H
#define TPMPASSKEY_SOFT_H

#include <openssl/evp.h>

#include "store.h"

#define SOFT_KEYS 64
#define SOFT_ID 32

struct soft {
	struct {
		uint8_t id[SOFT_ID], rp_hash[32];
		EVP_PKEY *key;
	} keys[SOFT_KEYS];
	size_t nkeys;
	struct store store;
};

/* ctx: a zeroed struct soft whose store is open. */
extern const struct ctap2_backend soft_backend;
void soft_free(struct soft *s);

#endif
