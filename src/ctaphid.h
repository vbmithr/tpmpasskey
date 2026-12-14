/* CTAPHID framing (CTAP 2.1 section 11.2). No I/O and no clock: reports and the
 * current time come in, reports and requests go out through struct ctaphid_ops.
 * One transaction at a time.
 */
#ifndef TPMPASSKEY_CTAPHID_H
#define TPMPASSKEY_CTAPHID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CTAPHID_REPORT 64
#define CTAPHID_MAX_MSG 7609 /* 57 + 128 * 59 */
#define CTAPHID_BROADCAST 0xffffffffu

#define CTAPHID_RECV_TIMEOUT_MS 500
#define CTAPHID_KEEPALIVE_MS 100
#define CTAPHID_NO_DEADLINE UINT64_MAX

enum ctaphid_cmd {
	CTAPHID_PING = 0x01,
	CTAPHID_MSG = 0x03,
	CTAPHID_INIT = 0x06,
	CTAPHID_CBOR = 0x10,
	CTAPHID_CANCEL = 0x11,
	CTAPHID_KEEPALIVE = 0x3b,
	CTAPHID_ERROR = 0x3f,
};

enum ctaphid_error {
	CTAPHID_ERR_INVALID_CMD = 0x01,
	CTAPHID_ERR_INVALID_LEN = 0x03,
	CTAPHID_ERR_INVALID_SEQ = 0x04,
	CTAPHID_ERR_MSG_TIMEOUT = 0x05,
	CTAPHID_ERR_CHANNEL_BUSY = 0x06,
	CTAPHID_ERR_INVALID_CHANNEL = 0x0b,
	CTAPHID_ERR_OTHER = 0x7f,
};

enum ctaphid_status {
	CTAPHID_PROCESSING = 1,
	CTAPHID_UPNEEDED = 2,
};

struct ctaphid_ops {
	/* Send one input report to the host. */
	void (*send)(void *ctx, const uint8_t report[CTAPHID_REPORT]);
	/* A complete CBOR request. Answer with ctaphid_reply(), now or later.
	 * data is valid only during the call. */
	void (*request)(void *ctx, uint32_t txn, const uint8_t *data,
			size_t len);
	/* The host gave up on txn. Stop working on it. After CTAPHID_CANCEL the
	 * host still wants a reply; after a resync the reply is dropped. */
	void (*cancel)(void *ctx, uint32_t txn);
};

enum ctaphid_state { CTAPHID_IDLE, CTAPHID_RECEIVING, CTAPHID_BUSY };

struct ctaphid {
	const struct ctaphid_ops *ops;
	void *ctx;
	enum ctaphid_state state;
	uint32_t next_cid; /* channels below this one are allocated */
	uint32_t cid;	   /* owner of the current transaction */
	uint32_t txn;
	uint64_t deadline;
	uint8_t cmd, seq, status;
	size_t len, got;
	uint8_t buf[CTAPHID_MAX_MSG];
};

void ctaphid_init(struct ctaphid *h, const struct ctaphid_ops *ops, void *ctx);
/* One output report from the host, without the report number. */
void ctaphid_input(struct ctaphid *h, const uint8_t report[CTAPHID_REPORT],
		   uint64_t now_ms);
/* Returns false if txn is no longer wanted. */
bool ctaphid_reply(struct ctaphid *h, uint32_t txn, const uint8_t *data,
		   size_t len);
/* What the keepalives of txn report. */
void ctaphid_set_status(struct ctaphid *h, uint32_t txn,
			enum ctaphid_status status);
/* Call once ctaphid_deadline() has passed. */
void ctaphid_tick(struct ctaphid *h, uint64_t now_ms);
uint64_t ctaphid_deadline(const struct ctaphid *h);

#endif
