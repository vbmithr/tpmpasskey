/* libFuzzer: the input is one CTAP2 request. The backend claims every
 * credential, so that the signing paths are reached without valid ids. */
#include <string.h>

#include "ctap2.h"

static int create(void *ctx, const uint8_t rp[32],
		  uint8_t id[CTAP2_CRED_ID_MAX], size_t *id_len, uint8_t x[32],
		  uint8_t y[32])
{
	(void)ctx, (void)rp;
	memset(id, 1, CTAP2_CRED_ID_MAX);
	*id_len = CTAP2_CRED_ID_MAX;
	memset(x, 2, 32);
	memset(y, 3, 32);
	return 0;
}

static bool owns(void *ctx, const uint8_t rp[32], const uint8_t *id, size_t n)
{
	(void)ctx, (void)rp, (void)id;
	return n & 1;
}

static int sign(void *ctx, const uint8_t rp[32], const uint8_t *id, size_t n,
		const uint8_t digest[32], uint8_t sig[CTAP2_SIG_MAX],
		size_t *sig_len)
{
	(void)ctx, (void)rp, (void)id, (void)n, (void)digest;
	memset(sig, 4, CTAP2_SIG_MAX);
	*sig_len = CTAP2_SIG_MAX;
	return 0;
}

static int save(void *ctx, const struct ctap2_cred *cred)
{
	(void)ctx, (void)cred;
	return 0;
}

static size_t find(void *ctx, const uint8_t rp[32], struct ctap2_cred *out,
		   size_t max)
{
	(void)ctx;
	memset(out, 0, max * sizeof(*out));
	for (size_t i = 0; i < max; i++) {
		out[i].id_len = CTAP2_CRED_ID_MAX;
		out[i].user_id_len = CTAP2_USER_ID_MAX;
		memset(out[i].name, 'n', CTAP2_NAME_MAX);
		memset(out[i].display_name, 'd', CTAP2_NAME_MAX);
	}
	return rp[0] % (max + 1);
}

static int counter(void *ctx, uint32_t *value)
{
	(void)ctx;
	*value = 0xffffffff;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const struct ctap2_backend be = {create, owns, sign,
						save,	find, counter};
	static const uint8_t next[1] = {0x08};
	static struct ctap2 c;
	static uint8_t resp[CTAP2_MAX_MSG];

	ctap2_init(&c, &be, NULL);
	if (!ctap2_request(&c, data, size, 0, resp))
		ctap2_approved(&c, CTAP2_VERIFIED, 0, resp);
	ctap2_request(&c, next, 1, 0, resp);
	return 0;
}
