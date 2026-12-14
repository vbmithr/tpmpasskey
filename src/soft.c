#include "soft.h"

#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <string.h>

static EVP_PKEY *lookup(struct soft *s, const uint8_t rp_hash[32],
			const uint8_t *id, size_t id_len)
{
	if (id_len != SOFT_ID)
		return NULL;
	for (size_t i = 0; i < s->nkeys; i++)
		if (!memcmp(s->keys[i].id, id, SOFT_ID) &&
		    !memcmp(s->keys[i].rp_hash, rp_hash, 32))
			return s->keys[i].key;
	return NULL;
}

static int coordinate(EVP_PKEY *key, const char *name, uint8_t out[32])
{
	BIGNUM *n = NULL;
	int ok = EVP_PKEY_get_bn_param(key, name, &n) &&
		 BN_bn2binpad(n, out, 32) == 32;

	BN_free(n);
	return ok ? 0 : -1;
}

static int create(void *ctx, const uint8_t rp_hash[32],
		  uint8_t id[CTAP2_CRED_ID_MAX], size_t *id_len, uint8_t x[32],
		  uint8_t y[32])
{
	struct soft *s = ctx;
	EVP_PKEY *key;

	if (s->nkeys == SOFT_KEYS || RAND_bytes(id, SOFT_ID) != 1)
		return -1;
	key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
	if (!key || coordinate(key, OSSL_PKEY_PARAM_EC_PUB_X, x) ||
	    coordinate(key, OSSL_PKEY_PARAM_EC_PUB_Y, y)) {
		EVP_PKEY_free(key);
		return -1;
	}
	memcpy(s->keys[s->nkeys].id, id, SOFT_ID);
	memcpy(s->keys[s->nkeys].rp_hash, rp_hash, 32);
	s->keys[s->nkeys++].key = key;
	*id_len = SOFT_ID;
	return 0;
}

static bool owns(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		 size_t id_len)
{
	return lookup(ctx, rp_hash, id, id_len);
}

static int sign(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		size_t id_len, const uint8_t digest[32],
		uint8_t sig[CTAP2_SIG_MAX], size_t *sig_len)
{
	EVP_PKEY *key = lookup(ctx, rp_hash, id, id_len);
	EVP_PKEY_CTX *pctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
	int ok;

	*sig_len = CTAP2_SIG_MAX;
	ok = pctx && EVP_PKEY_sign_init(pctx) == 1 &&
	     EVP_PKEY_sign(pctx, sig, sig_len, digest, 32) == 1;
	EVP_PKEY_CTX_free(pctx);
	return ok ? 0 : -1;
}

static int save(void *ctx, const struct ctap2_cred *cred)
{
	struct soft *s = ctx;
	size_t i;

	for (i = 0; i < s->ncreds; i++) {
		struct ctap2_cred *old = &s->creds[i];

		if (old->user_id_len == cred->user_id_len &&
		    !memcmp(old->user_id, cred->user_id, cred->user_id_len) &&
		    !memcmp(old->rp_hash, cred->rp_hash, 32)) {
			memmove(old, old + 1,
				(--s->ncreds - i) * sizeof(*old));
			break;
		}
	}
	if (s->ncreds == SOFT_KEYS)
		return -1;
	s->creds[s->ncreds++] = *cred;
	return 0;
}

static size_t find(void *ctx, const uint8_t rp_hash[32],
		   struct ctap2_cred *out, size_t max)
{
	struct soft *s = ctx;
	size_t n = 0;

	for (size_t i = s->ncreds; i-- && n < max;)
		if (!memcmp(s->creds[i].rp_hash, rp_hash, 32))
			out[n++] = s->creds[i];
	return n;
}

static uint32_t counter(void *ctx)
{
	return ++((struct soft *)ctx)->counter;
}

const struct ctap2_backend soft_backend = {create, owns, sign,
					   save,   find, counter};

void soft_free(struct soft *s)
{
	for (size_t i = 0; i < s->nkeys; i++)
		EVP_PKEY_free(s->keys[i].key);
	s->nkeys = s->ncreds = 0;
}
