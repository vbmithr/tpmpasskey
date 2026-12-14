#undef NDEBUG
#include <assert.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

#include "cbor.h"
#include "soft.h"

static struct soft soft;
static struct ctap2 ctap;
static uint8_t resp[CTAP2_MAX_MSG], req[1024], client_hash[32] = {42};

static void test_cbor(void)
{
	static const char *const bad[] = {
		"\x18\x17",	    /* not shortest */
		"\x19\x00\xff",	    /* not shortest */
		"\x5f\xff",	    /* indefinite */
		"\xc0\x00",	    /* tag */
		"\xf9\x3c\x00",	    /* float */
		"\xa2\x02\x00\x01\x00", /* keys out of order */
		"\xa2\x01\x00\x01\x00", /* duplicate key */
		"\x62\xc0\x80",	    /* overlong UTF-8 */
		"\x42\x00",	    /* truncated */
		"\x01\x01",	    /* trailing byte */
		"\x81\x81\x81\x81\x81\x81\x81\x81\x81\x00", /* too deep */
	};
	static const size_t bad_len[] = {2, 3, 2, 2, 3, 5, 5, 3, 2, 2, 10};
	struct cbor item, v;

	for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++)
		assert(!cbor_decode((const uint8_t *)bad[i], bad_len[i], &item));
	assert(cbor_decode((const uint8_t *)"\xa2\x01\x02\x20\x03", 5, &item));
	assert(cbor_map_int(&item, 1, &v) && v.val == 2);
	assert(cbor_map_int(&item, -1, &v) && v.val == 3);
	assert(!cbor_map_int(&item, 2, &v)); /* 2 is a value, not a key */
}

struct options {
	bool rk, up_false, uv;
};

static size_t make_req(const char *rp, uint8_t user, struct options o,
		       const uint8_t *exclude, int pin_len)
{
	struct cbor_writer w = {req + 1, sizeof(req) - 1, 0, false};

	req[0] = 0x01;
	cbor_put_map(&w, 5 + !!exclude + (pin_len >= 0));
	cbor_put_int(&w, 1), cbor_put_bytes(&w, client_hash, 32);
	cbor_put_int(&w, 2), cbor_put_map(&w, 1);
	cbor_put_text(&w, "id"), cbor_put_text(&w, rp);
	cbor_put_int(&w, 3), cbor_put_map(&w, 2);
	cbor_put_text(&w, "id"), cbor_put_bytes(&w, &user, 1);
	cbor_put_text(&w, "name"), cbor_put_text(&w, user == 1 ? "a" : "b");
	cbor_put_int(&w, 4), cbor_put_array(&w, 1), cbor_put_map(&w, 2);
	cbor_put_text(&w, "alg"), cbor_put_int(&w, -7);
	cbor_put_text(&w, "type"), cbor_put_text(&w, "public-key");
	if (exclude) {
		cbor_put_int(&w, 5), cbor_put_array(&w, 1), cbor_put_map(&w, 2);
		cbor_put_text(&w, "id"), cbor_put_bytes(&w, exclude, SOFT_ID);
		cbor_put_text(&w, "type"), cbor_put_text(&w, "public-key");
	}
	cbor_put_int(&w, 7), cbor_put_map(&w, 2);
	cbor_put_text(&w, "rk"), cbor_put_bool(&w, o.rk);
	cbor_put_text(&w, "uv"), cbor_put_bool(&w, o.uv);
	if (pin_len >= 0)
		cbor_put_int(&w, 8), cbor_put_bytes(&w, "xx", pin_len);
	assert(!w.overflow);
	return 1 + w.len;
}

static size_t get_req(const char *rp, const uint8_t *allow, struct options o)
{
	struct cbor_writer w = {req + 1, sizeof(req) - 1, 0, false};
	bool options = o.up_false || o.uv;

	req[0] = 0x02;
	cbor_put_map(&w, 2 + !!allow + options);
	cbor_put_int(&w, 1), cbor_put_text(&w, rp);
	cbor_put_int(&w, 2), cbor_put_bytes(&w, client_hash, 32);
	if (allow) {
		cbor_put_int(&w, 3), cbor_put_array(&w, 1), cbor_put_map(&w, 2);
		cbor_put_text(&w, "id"), cbor_put_bytes(&w, allow, SOFT_ID);
		cbor_put_text(&w, "type"), cbor_put_text(&w, "public-key");
	}
	if (options) {
		cbor_put_int(&w, 5), cbor_put_map(&w, 2);
		cbor_put_text(&w, "up"), cbor_put_bool(&w, !o.up_false);
		cbor_put_text(&w, "uv"), cbor_put_bool(&w, o.uv);
	}
	assert(!w.overflow);
	return 1 + w.len;
}

/* Run a request, approving it if it asks. Returns the status. */
static int run(size_t len, bool *asked, struct cbor *body)
{
	size_t n = ctap2_request(&ctap, req, len, 0, resp);

	if (asked)
		*asked = !n;
	if (!n)
		n = ctap2_approved(&ctap, CTAP2_VERIFIED, 0, resp);
	if (body && resp[0] == CTAP2_OK)
		assert(cbor_decode(resp + 1, n - 1, body));
	return resp[0];
}

static void verify(const uint8_t x[32], const uint8_t y[32],
		   const uint8_t *data, size_t len, const struct cbor *sig)
{
	uint8_t point[65] = {4}, buf[600], digest[32];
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
	memcpy(buf, data, len);
	memcpy(buf + len, client_hash, 32);
	SHA256(buf, len + 32, digest);
	ctx = EVP_PKEY_CTX_new(key, NULL);
	assert(EVP_PKEY_verify_init(ctx) == 1);
	assert(EVP_PKEY_verify(ctx, sig->body, sig->val, digest, 32) == 1);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(key);
}

struct registered {
	uint8_t id[SOFT_ID], x[32], y[32];
};

static struct registered enroll(const char *rp, uint8_t user, bool rk)
{
	struct registered r;
	struct cbor body, data, stmt, sig, cose, v;
	bool asked;

	assert(run(make_req(rp, user, (struct options){.rk = rk}, NULL, -1),
		   &asked, &body) == CTAP2_OK);
	assert(asked);
	assert(cbor_map_int(&body, 2, &data) && data.val > 55 + SOFT_ID);
	assert(data.body[32] == 0x45); /* UP, UV, AT */
	assert(data.body[54] == SOFT_ID);
	memcpy(r.id, data.body + 55, SOFT_ID);
	assert(cbor_decode(data.body + 55 + SOFT_ID, data.val - 55 - SOFT_ID,
			   &cose));
	assert(cbor_map_int(&cose, -2, &v) && v.val == 32);
	memcpy(r.x, v.body, 32);
	assert(cbor_map_int(&cose, -3, &v) && v.val == 32);
	memcpy(r.y, v.body, 32);
	assert(cbor_map_int(&body, 3, &stmt));
	assert(cbor_map_text(&stmt, "sig", &sig));
	verify(r.x, r.y, data.body, data.val, &sig);
	return r;
}

static void check_assertion(const struct cbor *body, struct registered r,
			    uint8_t flags)
{
	struct cbor data, sig;

	assert(cbor_map_int(body, 2, &data) && data.val == 37);
	assert(data.body[32] == flags);
	assert(cbor_map_int(body, 3, &sig));
	verify(r.x, r.y, data.body, data.val, &sig);
}

static void test_register_and_sign_in(void)
{
	struct registered r = enroll("example.com", 1, false);
	struct cbor body, v;
	bool asked;

	assert(run(get_req("example.com", r.id, (struct options){0}), &asked,
		   &body) == CTAP2_OK);
	assert(asked && !ctap.quiet && !strcmp(ctap.rp_id, "example.com"));
	check_assertion(&body, r, 0x05);
	assert(!cbor_map_int(&body, 4, &v)); /* not a passkey: no user */

	/* A silent check asks nobody and claims nothing. */
	assert(run(get_req("example.com", r.id,
			   (struct options){.up_false = true}),
		   &asked, &body) == CTAP2_OK);
	assert(!asked);
	check_assertion(&body, r, 0x00);

	/* The key is bound to its site. Without a silent check, not having a
	 * credential is only admitted once the user has answered. */
	assert(run(get_req("evil.example", r.id, (struct options){0}), &asked,
		   NULL) == CTAP2_ERR_NO_CREDENTIALS);
	assert(asked && ctap.quiet);
	assert(run(get_req("example.com", NULL, (struct options){0}), &asked,
		   NULL) == CTAP2_ERR_NO_CREDENTIALS);
	assert(asked && ctap.quiet);
	assert(run(get_req("evil.example", r.id,
			   (struct options){.up_false = true}),
		   &asked, NULL) == CTAP2_ERR_NO_CREDENTIALS);
	assert(!asked);

	/* Excluded: the user is asked before being told. */
	assert(run(make_req("example.com", 1, (struct options){0}, r.id, -1),
		   &asked, NULL) == CTAP2_ERR_CREDENTIAL_EXCLUDED);
	assert(asked);
}

static void test_passkeys(void)
{
	struct registered old = enroll("pk.example", 1, true);
	struct registered new = enroll("pk.example", 2, true);
	struct cbor body, v, name;
	static const uint8_t next[1] = {0x08};

	assert(run(get_req("pk.example", NULL, (struct options){0}), NULL,
		   &body) == CTAP2_OK);
	check_assertion(&body, new, 0x05);
	assert(cbor_map_int(&body, 5, &v) && v.val == 2);
	assert(cbor_map_int(&body, 4, &v));
	assert(cbor_map_text(&v, "name", &name) && cbor_text_is(&name, "b"));
	assert(ctap2_request(&ctap, next, 1, 10, resp) > 1);
	assert(cbor_decode(resp + 1,
			   ctap2_request(&ctap, next, 1, 10, resp) - 1,
			   &body) == false); /* only one left, now used */
	assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

	/* Again, to check the second one; and it expires. */
	assert(run(get_req("pk.example", NULL, (struct options){0}), NULL,
		   NULL) == CTAP2_OK);
	size_t n = ctap2_request(&ctap, next, 1, 10, resp);
	assert(resp[0] == CTAP2_OK && cbor_decode(resp + 1, n - 1, &body));
	check_assertion(&body, old, 0x05);
	assert(run(get_req("pk.example", NULL, (struct options){0}), NULL,
		   NULL) == CTAP2_OK);
	ctap2_request(&ctap, next, 1, CTAP2_NEXT_TIMEOUT_MS + 1, resp);
	assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

	/* Registering a user again replaces their passkey. */
	enroll("pk.example", 1, true);
	assert(run(get_req("pk.example", NULL, (struct options){0}), NULL,
		   &body) == CTAP2_OK);
	assert(cbor_map_int(&body, 5, &v) && v.val == 2);
}

static void test_user_answers(void)
{
	static const struct {
		enum ctap2_approval answer;
		int status;
	} cases[] = {
		{CTAP2_DENIED, CTAP2_ERR_OPERATION_DENIED},
		{CTAP2_CANCELLED, CTAP2_ERR_KEEPALIVE_CANCEL},
		{CTAP2_TIMED_OUT, CTAP2_ERR_USER_ACTION_TIMEOUT},
	};
	size_t len, keys = soft.nkeys;
	bool asked;

	for (int i = 0; i < 3; i++) {
		len = make_req("no.example", 1, (struct options){0}, NULL, -1);
		assert(ctap2_request(&ctap, req, len, 0, resp) == 0);
		assert(ctap2_approved(&ctap, cases[i].answer, 0, resp) == 1);
		assert(resp[0] == cases[i].status);
	}
	/* Nothing is pending any more. */
	ctap2_approved(&ctap, CTAP2_VERIFIED, 0, resp);
	assert(resp[0] == CTAP2_ERR_OTHER);
	/* uv=true needs more than presence. */
	len = make_req("no.example", 1, (struct options){.uv = true}, NULL, -1);
	assert(ctap2_request(&ctap, req, len, 0, resp) == 0);
	ctap2_approved(&ctap, CTAP2_PRESENT, 0, resp);
	assert(resp[0] == CTAP2_ERR_OPERATION_DENIED);
	/* The touch probe asks, then reports there is no PIN. */
	len = make_req("no.example", 1, (struct options){0}, NULL, 0);
	assert(run(len, &asked, NULL) == CTAP2_ERR_PIN_NOT_SET && asked);
	len = make_req("no.example", 1, (struct options){0}, NULL, 2);
	assert(run(len, &asked, NULL) == CTAP2_ERR_PIN_AUTH_INVALID && !asked);
	assert(soft.nkeys == keys);
}

static void test_info_and_junk(void)
{
	struct cbor body;

	struct cbor v;

	req[0] = 0x04;
	assert(run(1, NULL, &body) == CTAP2_OK);
	assert(cbor_map_int(&body, 7, &v) && v.val == CTAP2_LIST_MAX);
	assert(cbor_map_int(&body, 8, &v) && v.val == CTAP2_CRED_ID_MAX);
	req[0] = 0x0b;
	bool asked;
	assert(run(1, &asked, NULL) == CTAP2_OK && asked);
	req[0] = 0x07; /* reset: not offered */
	assert(run(1, NULL, NULL) == CTAP2_ERR_INVALID_COMMAND);
	req[0] = 0x01;
	assert(run(1, NULL, NULL) == CTAP2_ERR_INVALID_CBOR);
	req[1] = 0xa0;
	assert(run(2, NULL, NULL) == CTAP2_ERR_MISSING_PARAMETER);
}

int main(void)
{
	assert(!store_open(&soft.store, NULL));
	ctap2_init(&ctap, &soft_backend, &soft);
	test_cbor();
	test_register_and_sign_in();
	test_passkeys();
	test_user_answers();
	test_info_and_junk();
	soft_free(&soft);
	puts("ok");
	return 0;
}
