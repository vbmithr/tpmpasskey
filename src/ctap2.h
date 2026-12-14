/* The CTAP2 commands. No I/O: keys and passkeys are behind struct
 * ctap2_backend, and a request that needs the user is handed back to the caller
 * and run again with their answer. */
#ifndef TPMPASSKEY_CTAP2_H
#define TPMPASSKEY_CTAP2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CTAP2_MAX_MSG 7609
#define CTAP2_CRED_ID_MAX 256
#define CTAP2_USER_ID_MAX 64
#define CTAP2_NAME_MAX 64
#define CTAP2_RP_ID_MAX 253
#define CTAP2_MAX_ASSERTIONS 8
#define CTAP2_LIST_MAX 16 /* credential ids a host may send at once */
#define CTAP2_NEXT_TIMEOUT_MS 30000
#define CTAP2_SIG_MAX 72 /* DER ECDSA P-256 */

enum ctap2_status {
	CTAP2_OK = 0x00,
	CTAP2_ERR_INVALID_COMMAND = 0x01,
	CTAP2_ERR_INVALID_LENGTH = 0x03,
	CTAP2_ERR_UNEXPECTED_TYPE = 0x11,
	CTAP2_ERR_INVALID_CBOR = 0x12,
	CTAP2_ERR_MISSING_PARAMETER = 0x14,
	CTAP2_ERR_LIMIT_EXCEEDED = 0x15,
	CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19,
	CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26,
	CTAP2_ERR_OPERATION_DENIED = 0x27,
	CTAP2_ERR_KEY_STORE_FULL = 0x28,
	CTAP2_ERR_UNSUPPORTED_OPTION = 0x2b,
	CTAP2_ERR_INVALID_OPTION = 0x2c,
	CTAP2_ERR_KEEPALIVE_CANCEL = 0x2d,
	CTAP2_ERR_NO_CREDENTIALS = 0x2e,
	CTAP2_ERR_USER_ACTION_TIMEOUT = 0x2f,
	CTAP2_ERR_NOT_ALLOWED = 0x30,
	CTAP2_ERR_PIN_AUTH_INVALID = 0x33,
	CTAP2_ERR_PIN_NOT_SET = 0x35,
	CTAP2_ERR_OTHER = 0x7f,
};

struct ctap2_cred {
	uint8_t id[CTAP2_CRED_ID_MAX];
	size_t id_len;
	uint8_t rp_hash[32];
	uint8_t user_id[CTAP2_USER_ID_MAX];
	size_t user_id_len;
	char name[CTAP2_NAME_MAX + 1];
	char display_name[CTAP2_NAME_MAX + 1];
};

/* ES256 keys. Functions returning int give 0 or -1. */
struct ctap2_backend {
	/* A new key bound to rp_hash. */
	int (*create)(void *ctx, const uint8_t rp_hash[32],
		      uint8_t id[CTAP2_CRED_ID_MAX], size_t *id_len,
		      uint8_t x[32], uint8_t y[32]);
	/* Whether id names a key made here for rp_hash. */
	bool (*owns)(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		     size_t id_len);
	int (*sign)(void *ctx, const uint8_t rp_hash[32], const uint8_t *id,
		    size_t id_len, const uint8_t digest[32],
		    uint8_t sig[CTAP2_SIG_MAX], size_t *sig_len);
	/* Keep a passkey, replacing the one of the same rp and user. */
	int (*save)(void *ctx, const struct ctap2_cred *cred);
	/* The passkeys of rp_hash, newest first. */
	size_t (*find)(void *ctx, const uint8_t rp_hash[32],
		       struct ctap2_cred *out, size_t max);
	int (*counter)(void *ctx, uint32_t *value); /* increases each time */
};

enum ctap2_approval {
	CTAP2_UNASKED,
	CTAP2_PRESENT,	/* the user is there */
	CTAP2_VERIFIED, /* and is who they should be */
	CTAP2_DENIED,
	CTAP2_CANCELLED,
	CTAP2_TIMED_OUT,
};

struct ctap2 {
	const struct ctap2_backend *be;
	void *ctx;
	/* The request waiting for the user. */
	uint8_t req[CTAP2_MAX_MSG];
	size_t req_len;
	char rp_id[CTAP2_RP_ID_MAX + 1]; /* for the prompt; may be empty */
	/* We cannot serve it whatever the user does: do not ask them, only wait
	 * for the host to give up. */
	bool quiet;
	/* What authenticatorGetNextAssertion continues. */
	struct {
		struct ctap2_cred creds[CTAP2_MAX_ASSERTIONS];
		size_t n, i;
		uint8_t rp_hash[32], client_hash[32], flags;
		uint64_t deadline;
	} next;
};

void ctap2_init(struct ctap2 *c, const struct ctap2_backend *be, void *ctx);
/* Handle a request. Returns the length of the response written to resp
 * (status byte, then CBOR), or 0 if it has to wait for the user first, or with
 * c->quiet set, for nothing but the host. */
size_t ctap2_request(struct ctap2 *c, const uint8_t *req, size_t len,
		     uint64_t now_ms, uint8_t resp[CTAP2_MAX_MSG]);
/* Finish the request waiting for the user. */
size_t ctap2_approved(struct ctap2 *c, enum ctap2_approval approval,
		      uint64_t now_ms, uint8_t resp[CTAP2_MAX_MSG]);

#endif
