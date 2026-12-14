#include "tpm.h"

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <string.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_rc.h>

#define ID_VERSION 1
#define ID_MAC 1
#define ID_X 33
#define ID_Y 65
#define ID_PRIVATE 97

#define COMMON_ATTRIBUTES                                                  \
	(TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT |                  \
	 TPMA_OBJECT_SENSITIVEDATAORIGIN | TPMA_OBJECT_USERWITHAUTH |      \
	 TPMA_OBJECT_NODA)

static const TPM2B_DATA no_data;
static const TPML_PCR_SELECTION no_pcr;

static bool ok(TSS2_RC rc, const char *what)
{
	if (rc != TSS2_RC_SUCCESS)
		fprintf(stderr, "tpm: %s: %s\n", what, Tss2_RC_Decode(rc));
	return rc == TSS2_RC_SUCCESS;
}

/* The storage key the others hang from. The same template and seed give the
 * same key every time. */
static const TPM2B_PUBLIC primary_template = {
	.publicArea = {
		.type = TPM2_ALG_ECC,
		.nameAlg = TPM2_ALG_SHA256,
		.objectAttributes = COMMON_ATTRIBUTES | TPMA_OBJECT_RESTRICTED |
				    TPMA_OBJECT_DECRYPT,
		.parameters.eccDetail = {
			.symmetric = {.algorithm = TPM2_ALG_AES,
				      .keyBits.aes = 128,
				      .mode.aes = TPM2_ALG_CFB},
			.scheme.scheme = TPM2_ALG_NULL,
			.curveID = TPM2_ECC_NIST_P256,
			.kdf.scheme = TPM2_ALG_NULL,
		},
	},
};

/* A signing key. Only the point differs between keys, so it is all we store. */
static const TPM2B_PUBLIC key_template = {
	.publicArea = {
		.type = TPM2_ALG_ECC,
		.nameAlg = TPM2_ALG_SHA256,
		.objectAttributes = COMMON_ATTRIBUTES |
				    TPMA_OBJECT_SIGN_ENCRYPT,
		.parameters.eccDetail = {
			.symmetric.algorithm = TPM2_ALG_NULL,
			.scheme = {.scheme = TPM2_ALG_ECDSA,
				   .details.ecdsa.hashAlg = TPM2_ALG_SHA256},
			.curveID = TPM2_ECC_NIST_P256,
			.kdf.scheme = TPM2_ALG_NULL,
		},
	},
};

static void disconnect(struct tpm *t)
{
	if (t->esys && t->primary != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, t->primary);
	t->primary = ESYS_TR_NONE;
	Esys_Finalize(&t->esys);
	Tss2_TctiLdr_Finalize(&t->tcti);
}

static int connect_tpm(struct tpm *t)
{
	TPM2B_SENSITIVE_CREATE sensitive = {0};

	t->primary = ESYS_TR_NONE;
	if (!ok(Tss2_TctiLdr_Initialize(t->tcti_conf, &t->tcti), "open") ||
	    !ok(Esys_Initialize(&t->esys, t->tcti, NULL), "initialise") ||
	    !ok(Esys_CreatePrimary(t->esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD,
				   ESYS_TR_NONE, ESYS_TR_NONE, &sensitive,
				   &primary_template, &no_data, &no_pcr,
				   &t->primary, NULL, NULL, NULL, NULL),
		"create the primary key")) {
		disconnect(t);
		return -1;
	}
	return 0;
}

int tpm_open(struct tpm *t, const char *tcti_conf, struct store *store)
{
	int r;

	memset(t, 0, sizeof(*t));
	t->tcti_conf = tcti_conf ? tcti_conf : "device:/dev/tpmrm0";
	t->store = store;
	r = store_secret(store, t->secret);
	if (r) {
		fprintf(stderr, "installation secret: %s\n", strerror(-r));
		return -1;
	}
	return connect_tpm(t);
}

void tpm_close(struct tpm *t)
{
	disconnect(t);
	OPENSSL_cleanse(t->secret, sizeof(t->secret));
}

/* HMAC(secret, label || rp_hash || data) */
static void derive(const struct tpm *t, char label, const uint8_t rp_hash[32],
		   const uint8_t *data, size_t len, uint8_t out[32])
{
	uint8_t msg[1 + 32 + CTAP2_CRED_ID_MAX];

	msg[0] = label;
	memcpy(msg + 1, rp_hash, 32);
	if (len)
		memcpy(msg + 33, data, len);
	HMAC(EVP_sha256(), t->secret, sizeof(t->secret), msg, 33 + len, out,
	     NULL);
}

static void key_auth(const struct tpm *t, const uint8_t rp_hash[32],
		     TPM2B_AUTH *auth)
{
	auth->size = 32;
	derive(t, 'a', rp_hash, NULL, 0, auth->buffer);
}

static bool owns(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		 size_t id_len)
{
	uint8_t mac[32];

	if (id_len <= ID_PRIVATE || id_len > CTAP2_CRED_ID_MAX ||
	    id[0] != ID_VERSION)
		return false;
	derive(ctx, 'i', rp_hash, id + ID_X, id_len - ID_X, mac);
	return !CRYPTO_memcmp(mac, id + ID_MAC, 32);
}

/* A coordinate as 32 bytes: the TPM may drop leading zeros. */
static bool fixed32(const TPM2B_ECC_PARAMETER *in, uint8_t out[32])
{
	if (in->size > 32)
		return false;
	memset(out, 0, 32);
	memcpy(out + 32 - in->size, in->buffer, in->size);
	return true;
}

static TSS2_RC try_create(struct tpm *t, const uint8_t rp_hash[32],
			  TPM2B_PRIVATE **private, TPM2B_PUBLIC **public)
{
	TPM2B_SENSITIVE_CREATE sensitive = {0};

	key_auth(t, rp_hash, &sensitive.sensitive.userAuth);
	return Esys_Create(t->esys, t->primary, ESYS_TR_PASSWORD, ESYS_TR_NONE,
			   ESYS_TR_NONE, &sensitive, &key_template, &no_data,
			   &no_pcr, private, public, NULL, NULL, NULL);
}

/* After a suspend or a TPM reset the context may be gone: start again once. */
static bool reconnect(struct tpm *t, TSS2_RC rc, const char *what)
{
	ok(rc, what);
	disconnect(t);
	return !connect_tpm(t);
}

static int create(void *ctx, const uint8_t rp_hash[32],
		  uint8_t id[CTAP2_CRED_ID_MAX], size_t *id_len, uint8_t x[32],
		  uint8_t y[32])
{
	struct tpm *t = ctx;
	TPM2B_PRIVATE *private = NULL;
	TPM2B_PUBLIC *public = NULL;
	size_t off = ID_PRIVATE;
	int ret = -1;
	TSS2_RC rc;

	rc = t->esys ? try_create(t, rp_hash, &private, &public)
		     : TSS2_ESYS_RC_BAD_REFERENCE;
	if (rc != TSS2_RC_SUCCESS && reconnect(t, rc, "create, retrying"))
		rc = try_create(t, rp_hash, &private, &public);
	if (ok(rc, "create a key") &&
	    fixed32(&public->publicArea.unique.ecc.x, x) &&
	    fixed32(&public->publicArea.unique.ecc.y, y) &&
	    ok(Tss2_MU_TPM2B_PRIVATE_Marshal(private, id, CTAP2_CRED_ID_MAX,
					     &off),
	       "marshal")) {
		id[0] = ID_VERSION;
		memcpy(id + ID_X, x, 32);
		memcpy(id + ID_Y, y, 32);
		derive(t, 'i', rp_hash, id + ID_X, off - ID_X, id + ID_MAC);
		*id_len = off;
		ret = 0;
	}
	Esys_Free(private);
	Esys_Free(public);
	return ret;
}

static TSS2_RC try_sign(struct tpm *t, const TPM2B_PRIVATE *private,
			const TPM2B_PUBLIC *public, const TPM2B_AUTH *auth,
			const TPM2B_DIGEST *digest, TPMT_SIGNATURE **sig)
{
	static const TPMT_SIG_SCHEME scheme = {
		.scheme = TPM2_ALG_ECDSA,
		.details.ecdsa.hashAlg = TPM2_ALG_SHA256};
	static const TPMT_TK_HASHCHECK no_ticket = {
		.tag = TPM2_ST_HASHCHECK, .hierarchy = TPM2_RH_NULL};
	ESYS_TR key = ESYS_TR_NONE;
	TSS2_RC rc;

	rc = Esys_Load(t->esys, t->primary, ESYS_TR_PASSWORD, ESYS_TR_NONE,
		       ESYS_TR_NONE, private, public, &key);
	if (rc == TSS2_RC_SUCCESS)
		rc = Esys_TR_SetAuth(t->esys, key, auth);
	if (rc == TSS2_RC_SUCCESS)
		rc = Esys_Sign(t->esys, key, ESYS_TR_PASSWORD, ESYS_TR_NONE,
			       ESYS_TR_NONE, digest, &scheme, &no_ticket, sig);
	if (key != ESYS_TR_NONE)
		Esys_FlushContext(t->esys, key);
	return rc;
}

/* One DER INTEGER: no leading zeros, but one before a set high bit. */
static size_t der_integer(const TPM2B_ECC_PARAMETER *v, uint8_t *out)
{
	const uint8_t *p = v->buffer;
	size_t n = v->size, pad;

	while (n > 1 && !*p)
		p++, n--;
	pad = *p >> 7;
	out[0] = 0x02;
	out[1] = n + pad;
	out[2] = 0;
	memcpy(out + 2 + pad, p, n);
	return 2 + pad + n;
}

static int sign(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		size_t id_len, const uint8_t digest[32],
		uint8_t sig[CTAP2_SIG_MAX], size_t *sig_len)
{
	struct tpm *t = ctx;
	TPM2B_PRIVATE private = {0};
	TPM2B_PUBLIC public = key_template;
	TPM2B_DIGEST hash = {.size = 32};
	TPMT_SIGNATURE *out = NULL;
	TPM2B_AUTH auth;
	size_t off = ID_PRIVATE, n;
	TSS2_RC rc;
	int ret = -1;

	/* Only our own ids reach the TPM. */
	if (!owns(t, rp_hash, id, id_len) ||
	    !ok(Tss2_MU_TPM2B_PRIVATE_Unmarshal(id, id_len, &off, &private),
		"unmarshal") ||
	    off != id_len)
		return -1;
	public.publicArea.unique.ecc.x.size = 32;
	public.publicArea.unique.ecc.y.size = 32;
	memcpy(public.publicArea.unique.ecc.x.buffer, id + ID_X, 32);
	memcpy(public.publicArea.unique.ecc.y.buffer, id + ID_Y, 32);
	memcpy(hash.buffer, digest, 32);
	key_auth(t, rp_hash, &auth);

	rc = t->esys ? try_sign(t, &private, &public, &auth, &hash, &out)
		     : TSS2_ESYS_RC_BAD_REFERENCE;
	if (rc != TSS2_RC_SUCCESS && reconnect(t, rc, "sign, retrying"))
		rc = try_sign(t, &private, &public, &auth, &hash, &out);
	if (ok(rc, "sign") && out->signature.ecdsa.signatureR.size <= 32 &&
	    out->signature.ecdsa.signatureS.size <= 32) {
		n = der_integer(&out->signature.ecdsa.signatureR, sig + 2);
		n += der_integer(&out->signature.ecdsa.signatureS, sig + 2 + n);
		sig[0] = 0x30;
		sig[1] = n;
		*sig_len = 2 + n;
		ret = 0;
	}
	OPENSSL_cleanse(&auth, sizeof(auth));
	Esys_Free(out);
	return ret;
}

static int save(void *ctx, const struct ctap2_cred *cred)
{
	return store_save(((struct tpm *)ctx)->store, cred);
}

static size_t find(void *ctx, const uint8_t rp_hash[32],
		   struct ctap2_cred *out, size_t max)
{
	return store_find(((struct tpm *)ctx)->store, rp_hash, out, max);
}

static int counter(void *ctx, uint32_t *value)
{
	return store_counter(((struct tpm *)ctx)->store, value);
}

const struct ctap2_backend tpm_backend = {create, owns, sign,
					  save,	  find, counter};
