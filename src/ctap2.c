#include "ctap2.h"

#include <openssl/sha.h>
#include <string.h>

#include "cbor.h"

#define NEEDS_APPROVAL (-1)
#define FLAG_UP 0x01
#define FLAG_UV 0x04
#define FLAG_AT 0x40
#define ES256 (-7)

struct call {
	struct ctap2 *c;
	struct cbor params;
	enum ctap2_approval approval;
	uint64_t now;
	struct cbor_writer w;
};

#define TRY(expr)                        \
	do {                             \
		int status_ = (expr);    \
		if (status_ != CTAP2_OK) \
			return status_;  \
	} while (0)

/* A member of the request map. found == NULL makes it mandatory. */
static int member(const struct cbor *map, int key, const char *name,
		  uint8_t type, struct cbor *out, bool *found)
{
	bool got = name ? cbor_map_text(map, name, out)
			: cbor_map_int(map, key, out);

	if (found)
		*found = got;
	if (!got)
		return found ? CTAP2_OK : CTAP2_ERR_MISSING_PARAMETER;
	return out->type == type ? CTAP2_OK : CTAP2_ERR_UNEXPECTED_TYPE;
}

static int bool_option(const struct cbor *map, const char *name, bool *value,
		       bool *found)
{
	struct cbor v;

	TRY(member(map, 0, name, CBOR_SIMPLE, &v, found));
	if (!*found)
		return CTAP2_OK;
	if (v.val != 20 && v.val != 21)
		return CTAP2_ERR_UNEXPECTED_TYPE;
	*value = v.val == 21;
	return CTAP2_OK;
}

/* Copy a text member, cut at a character boundary if too long. */
static int name_member(const struct cbor *map, const char *key,
		       char out[CTAP2_NAME_MAX + 1])
{
	struct cbor v;
	bool found;
	size_t n;

	TRY(member(map, 0, key, CBOR_TEXT, &v, &found));
	if (!found)
		return CTAP2_OK;
	n = v.val;
	if (n > CTAP2_NAME_MAX)
		for (n = CTAP2_NAME_MAX; n && (v.body[n] & 0xc0) == 0x80; n--)
			;
	memcpy(out, v.body, n);
	out[n] = 0;
	return CTAP2_OK;
}

static int rp_id(struct call *call, const struct cbor *v,
		 uint8_t rp_hash[32])
{
	if (v->val == 0 || v->val > CTAP2_RP_ID_MAX ||
	    memchr(v->body, 0, v->val))
		return CTAP2_ERR_INVALID_LENGTH;
	memcpy(call->c->rp_id, v->body, v->val);
	call->c->rp_id[v->val] = 0;
	SHA256(v->body, v->val, rp_hash);
	return CTAP2_OK;
}

static int client_hash(const struct cbor *params, int key,
		       const uint8_t **hash)
{
	struct cbor v;

	TRY(member(params, key, NULL, CBOR_BYTES, &v, NULL));
	if (v.val != 32)
		return CTAP2_ERR_INVALID_LENGTH;
	*hash = v.body;
	return CTAP2_OK;
}

/* The outcome of asking the user. */
static int approval(const struct call *call)
{
	switch (call->approval) {
	case CTAP2_PRESENT:
	case CTAP2_VERIFIED:
		return CTAP2_OK;
	case CTAP2_DENIED:
		return CTAP2_ERR_OPERATION_DENIED;
	case CTAP2_CANCELLED:
		return CTAP2_ERR_KEEPALIVE_CANCEL;
	case CTAP2_TIMED_OUT:
		return CTAP2_ERR_USER_ACTION_TIMEOUT;
	default:
		return NEEDS_APPROVAL;
	}
}

/* There is no PIN. An empty pinUvAuthParam asks for a touch, to pick one
 * authenticator among several. */
static int pin_param(struct call *call, int key)
{
	struct cbor v;
	bool found;

	TRY(member(&call->params, key, NULL, CBOR_BYTES, &v, &found));
	if (!found)
		return CTAP2_OK;
	if (v.val)
		return CTAP2_ERR_PIN_AUTH_INVALID;
	TRY(approval(call));
	return CTAP2_ERR_PIN_NOT_SET;
}

/* Walk a list of credential descriptors. Sets *match to the first one of ours,
 * and checks the form of all of them. */
static int find_owned(struct call *call, const struct cbor *list,
		      const uint8_t rp_hash[32], struct cbor *match,
		      bool *found)
{
	struct cbor item;
	bool more;

	*found = false;
	for (more = cbor_child(list, &item); more;
	     more = cbor_next(list, &item)) {
		struct cbor id, type;

		if (item.type != CBOR_MAP)
			return CTAP2_ERR_UNEXPECTED_TYPE;
		TRY(member(&item, 0, "id", CBOR_BYTES, &id, NULL));
		TRY(member(&item, 0, "type", CBOR_TEXT, &type, NULL));
		if (!*found && cbor_text_is(&type, "public-key") &&
		    id.val <= CTAP2_CRED_ID_MAX &&
		    call->c->be->owns(call->c->ctx, rp_hash, id.body, id.val)) {
			*match = id;
			*found = true;
		}
	}
	return CTAP2_OK;
}

static int wants_es256(const struct cbor *list)
{
	struct cbor item;
	bool more, es256 = false;

	for (more = cbor_child(list, &item); more;
	     more = cbor_next(list, &item)) {
		struct cbor alg, type;

		if (item.type != CBOR_MAP)
			return CTAP2_ERR_UNEXPECTED_TYPE;
		if (!cbor_map_text(&item, "alg", &alg))
			return CTAP2_ERR_MISSING_PARAMETER;
		if (alg.type != CBOR_UINT && alg.type != CBOR_NINT)
			return CTAP2_ERR_UNEXPECTED_TYPE;
		TRY(member(&item, 0, "type", CBOR_TEXT, &type, NULL));
		if (alg.type == CBOR_NINT && alg.val == -1 - ES256 &&
		    cbor_text_is(&type, "public-key"))
			es256 = true;
	}
	return es256 ? CTAP2_OK : CTAP2_ERR_UNSUPPORTED_ALGORITHM;
}

static int auth_data(struct call *call, uint8_t *out,
		     const uint8_t rp_hash[32], uint8_t flags)
{
	uint32_t counter;

	if (call->c->be->counter(call->c->ctx, &counter))
		return CTAP2_ERR_OTHER;

	memcpy(out, rp_hash, 32);
	out[32] = flags;
	out[33] = counter >> 24;
	out[34] = counter >> 16;
	out[35] = counter >> 8;
	out[36] = counter;
	return CTAP2_OK;
}

/* Sign authData followed by the client data hash. */
static int sign(struct call *call, const uint8_t rp_hash[32],
		const uint8_t *id, size_t id_len, const uint8_t *data,
		size_t len, const uint8_t *hash, uint8_t sig[CTAP2_SIG_MAX],
		size_t *sig_len)
{
	uint8_t buf[512 + 32], digest[32];

	memcpy(buf, data, len);
	memcpy(buf + len, hash, 32);
	SHA256(buf, len + 32, digest);
	if (call->c->be->sign(call->c->ctx, rp_hash, id, id_len, digest, sig,
			      sig_len))
		return CTAP2_ERR_OTHER;
	return CTAP2_OK;
}

static int make_credential(struct call *call)
{
	struct cbor *p = &call->params;
	struct cbor rp, id, user, algs, exclude, options, match;
	bool has_exclude, has_options, has, excluded = false;
	bool rk = false, up = true, uv = false;
	struct ctap2_cred cred = {0};
	uint8_t data[512], x[32], y[32], sig[CTAP2_SIG_MAX];
	size_t len, sig_len;
	const uint8_t *hash;
	struct cbor_writer key;

	TRY(pin_param(call, 8));
	TRY(client_hash(p, 1, &hash));
	TRY(member(p, 2, NULL, CBOR_MAP, &rp, NULL));
	TRY(member(&rp, 0, "id", CBOR_TEXT, &id, NULL));
	TRY(rp_id(call, &id, cred.rp_hash));
	TRY(member(p, 3, NULL, CBOR_MAP, &user, NULL));
	TRY(member(&user, 0, "id", CBOR_BYTES, &id, NULL));
	if (id.val == 0 || id.val > CTAP2_USER_ID_MAX)
		return CTAP2_ERR_INVALID_LENGTH;
	memcpy(cred.user_id, id.body, id.val);
	cred.user_id_len = id.val;
	TRY(name_member(&user, "name", cred.name));
	TRY(name_member(&user, "displayName", cred.display_name));
	TRY(member(p, 4, NULL, CBOR_ARRAY, &algs, NULL));
	int alg_status = wants_es256(&algs);

	/* Chromium takes this answer as final, for every authenticator. */
	if (alg_status == CTAP2_ERR_UNSUPPORTED_ALGORITHM) {
		call->c->quiet = true;
		TRY(approval(call));
	}
	TRY(alg_status);
	TRY(member(p, 5, NULL, CBOR_ARRAY, &exclude, &has_exclude));
	TRY(member(p, 7, NULL, CBOR_MAP, &options, &has_options));
	if (has_options) {
		TRY(bool_option(&options, "rk", &rk, &has));
		TRY(bool_option(&options, "up", &up, &has));
		TRY(bool_option(&options, "uv", &uv, &has));
	}
	if (!up)
		return CTAP2_ERR_INVALID_OPTION;
	if (has_exclude)
		TRY(find_owned(call, &exclude, cred.rp_hash, &match,
			       &excluded));
	/* The user first: the answer tells whether they have a key here. */
	TRY(approval(call));
	if (excluded)
		return CTAP2_ERR_CREDENTIAL_EXCLUDED;
	if (uv && call->approval != CTAP2_VERIFIED)
		return CTAP2_ERR_OPERATION_DENIED;

	if (call->c->be->create(call->c->ctx, cred.rp_hash, cred.id,
				&cred.id_len, x, y))
		return CTAP2_ERR_KEY_STORE_FULL;
	if (rk && call->c->be->save(call->c->ctx, &cred))
		return CTAP2_ERR_KEY_STORE_FULL;

	TRY(auth_data(call, data, cred.rp_hash,
		      FLAG_UP | FLAG_AT |
			      (call->approval == CTAP2_VERIFIED ? FLAG_UV : 0)));
	len = 37;
	memset(data + len, 0, 16); /* AAGUID */
	len += 16;
	data[len++] = cred.id_len >> 8;
	data[len++] = cred.id_len;
	memcpy(data + len, cred.id, cred.id_len);
	len += cred.id_len;
	key = (struct cbor_writer){data + len, sizeof(data) - len, 0, false};
	cbor_put_map(&key, 5); /* COSE_Key */
	cbor_put_int(&key, 1), cbor_put_int(&key, 2);	  /* kty: EC2 */
	cbor_put_int(&key, 3), cbor_put_int(&key, ES256); /* alg */
	cbor_put_int(&key, -1), cbor_put_int(&key, 1);	  /* crv: P-256 */
	cbor_put_int(&key, -2), cbor_put_bytes(&key, x, 32);
	cbor_put_int(&key, -3), cbor_put_bytes(&key, y, 32);
	if (key.overflow)
		return CTAP2_ERR_OTHER;
	len += key.len;

	/* Self attestation: there is no vendor certificate. */
	TRY(sign(call, cred.rp_hash, cred.id, cred.id_len, data, len, hash,
		 sig, &sig_len));
	cbor_put_map(&call->w, 3);
	cbor_put_int(&call->w, 1), cbor_put_text(&call->w, "packed");
	cbor_put_int(&call->w, 2), cbor_put_bytes(&call->w, data, len);
	cbor_put_int(&call->w, 3), cbor_put_map(&call->w, 2);
	cbor_put_text(&call->w, "alg"), cbor_put_int(&call->w, ES256);
	cbor_put_text(&call->w, "sig");
	cbor_put_bytes(&call->w, sig, sig_len);
	return CTAP2_OK;
}

/* One assertion with cred; total > 1 announces more to come. */
static int assertion(struct call *call, const struct ctap2_cred *cred,
		     const uint8_t rp_hash[32], const uint8_t *hash,
		     uint8_t flags, size_t total)
{
	uint8_t data[37], sig[CTAP2_SIG_MAX];
	size_t len, sig_len;
	bool user = cred->user_id_len;
	/* Names are personal: only to a verified user choosing among several. */
	bool names = (flags & FLAG_UV) &&
		     (total > 1 || call->c->next.n > 1);

	TRY(auth_data(call, data, rp_hash, flags));
	len = 37;
	TRY(sign(call, rp_hash, cred->id, cred->id_len, data, len, hash, sig,
		 &sig_len));
	cbor_put_map(&call->w, 3 + user + (total > 1));
	cbor_put_int(&call->w, 1), cbor_put_map(&call->w, 2);
	cbor_put_text(&call->w, "id");
	cbor_put_bytes(&call->w, cred->id, cred->id_len);
	cbor_put_text(&call->w, "type"), cbor_put_text(&call->w, "public-key");
	cbor_put_int(&call->w, 2), cbor_put_bytes(&call->w, data, len);
	cbor_put_int(&call->w, 3), cbor_put_bytes(&call->w, sig, sig_len);
	if (user) {
		bool name = names && cred->name[0];
		bool display = names && cred->display_name[0];

		cbor_put_int(&call->w, 4);
		cbor_put_map(&call->w, 1 + name + display);
		cbor_put_text(&call->w, "id");
		cbor_put_bytes(&call->w, cred->user_id, cred->user_id_len);
		if (name) {
			cbor_put_text(&call->w, "name");
			cbor_put_text(&call->w, cred->name);
		}
		if (display) {
			cbor_put_text(&call->w, "displayName");
			cbor_put_text(&call->w, cred->display_name);
		}
	}
	if (total > 1)
		cbor_put_int(&call->w, 5), cbor_put_int(&call->w, total);
	return CTAP2_OK;
}

static int get_assertion(struct call *call)
{
	struct cbor *p = &call->params;
	struct cbor id, allow, options, match;
	bool has_allow, has_options, has, rk = false, up = true, uv = false;
	struct ctap2 *c = call->c;
	uint8_t rp_hash[32], flags = 0;
	struct ctap2_cred one = {0};
	const struct ctap2_cred *cred = &one;
	const uint8_t *hash;
	size_t n = 0;

	TRY(pin_param(call, 6));
	TRY(member(p, 1, NULL, CBOR_TEXT, &id, NULL));
	TRY(rp_id(call, &id, rp_hash));
	TRY(client_hash(p, 2, &hash));
	TRY(member(p, 3, NULL, CBOR_ARRAY, &allow, &has_allow));
	TRY(member(p, 5, NULL, CBOR_MAP, &options, &has_options));
	if (has_options) {
		TRY(bool_option(&options, "rk", &rk, &has));
		if (has)
			return CTAP2_ERR_UNSUPPORTED_OPTION;
		TRY(bool_option(&options, "up", &up, &has));
		TRY(bool_option(&options, "uv", &uv, &has));
	}
	if (uv && !up)
		return CTAP2_ERR_INVALID_OPTION;

	if (has_allow && allow.val) {
		bool found;

		TRY(find_owned(call, &allow, rp_hash, &match, &found));
		if (found) {
			memcpy(one.id, match.body, match.val);
			one.id_len = match.val;
			n = 1;
		}
	} else {
		n = c->be->find(c->ctx, rp_hash, c->next.creds,
				CTAP2_MAX_ASSERTIONS);
		cred = &c->next.creds[0];
	}
	/* Silent checks are answered at once. Otherwise say nothing for now:
	 * Chromium reads this as "they touched the wrong key" and ends the
	 * request on all of them. See doc/coexistence.md. */
	if (!n) {
		if (up) {
			c->quiet = true;
			TRY(approval(call));
		}
		return CTAP2_ERR_NO_CREDENTIALS;
	}

	if (up) {
		TRY(approval(call));
		if (uv && call->approval != CTAP2_VERIFIED)
			return CTAP2_ERR_OPERATION_DENIED;
		flags = FLAG_UP |
			(call->approval == CTAP2_VERIFIED ? FLAG_UV : 0);
	}
	c->next.n = 0;
	TRY(assertion(call, cred, rp_hash, hash, flags, n));
	if (n > 1) {
		c->next.n = n;
		c->next.i = 1;
		c->next.flags = flags;
		c->next.deadline = call->now + CTAP2_NEXT_TIMEOUT_MS;
		memcpy(c->next.rp_hash, rp_hash, 32);
		memcpy(c->next.client_hash, hash, 32);
	}
	return CTAP2_OK;
}

static int get_next_assertion(struct call *call)
{
	struct ctap2 *c = call->c;

	if (c->next.i >= c->next.n || call->now > c->next.deadline)
		return CTAP2_ERR_NOT_ALLOWED;
	TRY(assertion(call, &c->next.creds[c->next.i], c->next.rp_hash,
		      c->next.client_hash, c->next.flags, 1));
	c->next.i++;
	c->next.deadline = call->now + CTAP2_NEXT_TIMEOUT_MS;
	return CTAP2_OK;
}

static int get_info(struct call *call)
{
	static const uint8_t aaguid[16];
	struct cbor_writer *w = &call->w;

	cbor_put_map(w, 7);
	cbor_put_int(w, 1), cbor_put_array(w, 1), cbor_put_text(w, "FIDO_2_0");
	cbor_put_int(w, 3), cbor_put_bytes(w, aaguid, sizeof(aaguid));
	cbor_put_int(w, 4), cbor_put_map(w, 3);
	cbor_put_text(w, "rk"), cbor_put_bool(w, true);
	cbor_put_text(w, "up"), cbor_put_bool(w, true);
	cbor_put_text(w, "uv"), cbor_put_bool(w, true);
	cbor_put_int(w, 5), cbor_put_int(w, CTAP2_MAX_MSG);
	/* Without both, Chromium sends the ids one by one and, on finding none
	 * of ours, asks for a touch. */
	cbor_put_int(w, 7), cbor_put_int(w, CTAP2_LIST_MAX);
	cbor_put_int(w, 8), cbor_put_int(w, CTAP2_CRED_ID_MAX);
	cbor_put_int(w, 9), cbor_put_array(w, 1), cbor_put_text(w, "usb");
	return CTAP2_OK;
}

static int command(struct call *call, const uint8_t *req, size_t len)
{
	int (*handler)(struct call *);

	switch (req[0]) {
	case 0x01:
		handler = make_credential;
		break;
	case 0x02:
		handler = get_assertion;
		break;
	case 0x04:
		return get_info(call);
	case 0x08:
		return get_next_assertion(call);
	case 0x0b: /* authenticatorSelection */
		return approval(call);
	default:
		return CTAP2_ERR_INVALID_COMMAND;
	}
	if (!cbor_decode(req + 1, len - 1, &call->params) ||
	    call->params.type != CBOR_MAP)
		return CTAP2_ERR_INVALID_CBOR;
	return handler(call);
}

static size_t run(struct ctap2 *c, enum ctap2_approval answer, uint64_t now,
		  uint8_t resp[CTAP2_MAX_MSG])
{
	struct call call = {.c = c, .approval = answer, .now = now,
			    .w = {resp + 1, CTAP2_MAX_MSG - 1, 0, false}};
	int status = command(&call, c->req, c->req_len);

	if (status == NEEDS_APPROVAL)
		return 0;
	c->req_len = 0;
	if (status == CTAP2_OK && call.w.overflow)
		status = CTAP2_ERR_OTHER;
	resp[0] = status;
	return status == CTAP2_OK ? 1 + call.w.len : 1;
}

void ctap2_init(struct ctap2 *c, const struct ctap2_backend *be, void *ctx)
{
	memset(c, 0, sizeof(*c));
	c->be = be;
	c->ctx = ctx;
}

size_t ctap2_request(struct ctap2 *c, const uint8_t *req, size_t len,
		     uint64_t now_ms, uint8_t resp[CTAP2_MAX_MSG])
{
	if (len == 0 || len > sizeof(c->req)) {
		resp[0] = CTAP2_ERR_INVALID_LENGTH;
		return 1;
	}
	if (req[0] != 0x08)
		c->next.n = 0;
	c->rp_id[0] = 0;
	c->quiet = false;
	memcpy(c->req, req, len);
	c->req_len = len;
	return run(c, CTAP2_UNASKED, now_ms, resp);
}

size_t ctap2_approved(struct ctap2 *c, enum ctap2_approval answer,
		      uint64_t now_ms, uint8_t resp[CTAP2_MAX_MSG])
{
	if (!c->req_len || answer == CTAP2_UNASKED) {
		resp[0] = CTAP2_ERR_OTHER;
		return 1;
	}
	return run(c, answer, now_ms, resp);
}
