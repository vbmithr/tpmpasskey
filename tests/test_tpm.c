/* The TPM backend against a real or simulated TPM, through CTAP2's eyes: keys
 * sign verifiably, are bound to their rp and installation, and state survives a
 * restart. */
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tpm.h"

static void verify(const uint8_t x[32], const uint8_t y[32],
		   const uint8_t digest[32], const uint8_t *sig, size_t len)
{
	uint8_t point[65] = {4};
	OSSL_PARAM params[] = {
		OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0),
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 65),
		OSSL_PARAM_END};
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	EVP_PKEY *key = NULL;

	memcpy(point + 1, x, 32);
	memcpy(point + 33, y, 32);
	assert(EVP_PKEY_fromdata_init(ctx) == 1);
	assert(EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) == 1);
	EVP_PKEY_CTX_free(ctx);
	ctx = EVP_PKEY_CTX_new(key, NULL);
	assert(EVP_PKEY_verify_init(ctx) == 1);
	assert(EVP_PKEY_verify(ctx, sig, len, digest, 32) == 1);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(key);
}

int main(void)
{
	static struct store store;
	static struct tpm tpm;
	static struct ctap2_cred cred, found[2];
	const char *tcti = getenv("TPMPASSKEY_TEST_TCTI");
	const struct ctap2_backend *be = &tpm_backend;
	uint8_t rp[32] = {1}, other[32] = {2}, digest[32] = {3};
	uint8_t id[CTAP2_CRED_ID_MAX], x[32], y[32], sig[CTAP2_SIG_MAX];
	char dir[] = "/tmp/tpmpasskey-test-XXXXXX";
	size_t id_len, sig_len;
	uint32_t a, b;

	if (!tcti)
		return 77; /* skipped */
	assert(mkdtemp(dir));
	assert(!store_open(&store, dir));
	assert(!tpm_open(&tpm, tcti, &store));
	assert(!be->create(&tpm, rp, id, &id_len, x, y));
	printf("credential id: %zu bytes\n", id_len);

	/* Many signatures: leading zeros and high bits of r and s. */
	for (int i = 0; i < 40; i++) {
		digest[0] = i;
		assert(!be->sign(&tpm, rp, id, id_len, digest, sig, &sig_len));
		verify(x, y, digest, sig, sig_len);
	}

	assert(be->owns(&tpm, rp, id, id_len));
	assert(!be->owns(&tpm, other, id, id_len));
	assert(be->sign(&tpm, other, id, id_len, digest, sig, &sig_len));
	for (size_t i = 0; i < id_len; i++) {
		id[i] ^= 1;
		assert(!be->owns(&tpm, rp, id, id_len));
		id[i] ^= 1;
	}
	assert(!be->owns(&tpm, rp, id, id_len - 1));

	memcpy(cred.id, id, cred.id_len = id_len);
	memcpy(cred.rp_hash, rp, 32);
	cred.user_id[0] = 7, cred.user_id_len = 1;
	strcpy(cred.name, "alice");
	assert(!be->save(&tpm, &cred));
	assert(!be->counter(&tpm, &a));

	/* A restart. */
	tpm_close(&tpm);
	store_close(&store);
	assert(!store_open(&store, dir));
	assert(!tpm_open(&tpm, tcti, &store));
	assert(be->find(&tpm, rp, found, 2) == 1);
	assert(!memcmp(&found[0], &cred, sizeof(cred)));
	assert(!be->counter(&tpm, &b) && b == a + 1);
	assert(!be->sign(&tpm, rp, id, id_len, digest, sig, &sig_len));
	verify(x, y, digest, sig, sig_len);

	/* Another installation on the same TPM cannot use the id. */
	tpm_close(&tpm);
	tpm.tcti_conf = tcti;
	assert(!unlinkat(store.dir, "secret", 0));
	assert(!tpm_open(&tpm, tcti, &store));
	assert(!be->owns(&tpm, rp, id, id_len));

	tpm_close(&tpm);
	unlinkat(store.dir, "secret", 0);
	unlinkat(store.dir, "passkeys", 0);
	unlinkat(store.dir, "counter", 0);
	store_close(&store);
	rmdir(dir);
	puts("ok");
	return 0;
}
