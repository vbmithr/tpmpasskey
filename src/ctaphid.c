#include "ctaphid.h"

#include <string.h>

#define INIT_DATA (CTAPHID_REPORT - 7)
#define CONT_DATA (CTAPHID_REPORT - 5)
#define PROTOCOL_VERSION 2
#define CAP_CBOR 0x04
#define CAP_NMSG 0x08 /* no U2F */

static uint32_t get_be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	       (uint32_t)p[2] << 8 | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24;
	p[1] = v >> 16;
	p[2] = v >> 8;
	p[3] = v;
}

static void send_message(struct ctaphid *h, uint32_t cid, uint8_t cmd,
			 const uint8_t *data, size_t len)
{
	uint8_t r[CTAPHID_REPORT] = {0};
	size_t n = len < INIT_DATA ? len : INIT_DATA;
	uint8_t seq = 0;

	put_be32(r, cid);
	r[4] = 0x80 | cmd;
	r[5] = len >> 8;
	r[6] = len;
	if (n)
		memcpy(r + 7, data, n);
	h->ops->send(h->ctx, r);
	while (n < len) {
		size_t chunk = len - n < CONT_DATA ? len - n : CONT_DATA;

		memset(r + 4, 0, sizeof(r) - 4);
		r[4] = seq++;
		memcpy(r + 5, data + n, chunk);
		h->ops->send(h->ctx, r);
		n += chunk;
	}
}

static void send_error(struct ctaphid *h, uint32_t cid, uint8_t code)
{
	send_message(h, cid, CTAPHID_ERROR, &code, 1);
}

void ctaphid_init(struct ctaphid *h, const struct ctaphid_ops *ops, void *ctx)
{
	memset(h, 0, sizeof(*h));
	h->ops = ops;
	h->ctx = ctx;
	h->next_cid = 1;
}

/* Drop the current transaction. The state is idle before cancel() runs, so a
 * reply made from inside it is discarded. */
static void abort_transaction(struct ctaphid *h)
{
	bool busy = h->state == CTAPHID_BUSY;

	h->state = CTAPHID_IDLE;
	if (busy)
		h->ops->cancel(h->ctx, h->txn);
}

static void handle_init(struct ctaphid *h, uint32_t cid,
			const uint8_t *nonce, size_t len)
{
	uint8_t resp[17] = {0};
	uint32_t assigned = cid;

	if (len != 8) {
		send_error(h, cid, CTAPHID_ERR_INVALID_LEN);
		return;
	}
	if (cid == CTAPHID_BROADCAST) {
		/* Allowed at any time: a new client must be able to connect. */
		if (h->next_cid == CTAPHID_BROADCAST)
			h->next_cid = 1;
		assigned = h->next_cid++;
	} else if (h->state != CTAPHID_IDLE && cid == h->cid) {
		abort_transaction(h); /* resync */
	}
	memcpy(resp, nonce, 8);
	put_be32(resp + 8, assigned);
	resp[12] = PROTOCOL_VERSION;
	resp[13] = 0; /* device version 0.1.0 */
	resp[14] = 1;
	resp[15] = 0;
	resp[16] = CAP_CBOR | CAP_NMSG;
	send_message(h, cid, CTAPHID_INIT, resp, sizeof(resp));
}

static void dispatch(struct ctaphid *h, uint64_t now_ms)
{
	if (h->cmd == CTAPHID_PING) {
		h->state = CTAPHID_IDLE;
		send_message(h, h->cid, CTAPHID_PING, h->buf, h->len);
		return;
	}
	h->state = CTAPHID_BUSY;
	h->txn++;
	h->status = CTAPHID_PROCESSING;
	h->deadline = now_ms + CTAPHID_KEEPALIVE_MS;
	h->ops->request(h->ctx, h->txn, h->buf, h->len);
}

static void append(struct ctaphid *h, const uint8_t *data, size_t max,
		   uint64_t now_ms)
{
	size_t n = h->len - h->got < max ? h->len - h->got : max;

	memcpy(h->buf + h->got, data, n);
	h->got += n;
	h->deadline = now_ms + CTAPHID_RECV_TIMEOUT_MS;
	if (h->got == h->len)
		dispatch(h, now_ms);
}

static void handle_init_packet(struct ctaphid *h, uint32_t cid,
			       const uint8_t *report, uint64_t now_ms)
{
	uint8_t cmd = report[4] & 0x7f;
	size_t len = (size_t)report[5] << 8 | report[6];

	if (cmd == CTAPHID_INIT) {
		handle_init(h, cid, report + 7, len);
		return;
	}
	if (cid == CTAPHID_BROADCAST) {
		send_error(h, cid, CTAPHID_ERR_INVALID_CHANNEL);
		return;
	}
	if (cmd == CTAPHID_CANCEL) {
		/* Never answered. */
		if (h->state != CTAPHID_IDLE && cid == h->cid) {
			if (h->state == CTAPHID_BUSY)
				h->ops->cancel(h->ctx, h->txn);
			else
				h->state = CTAPHID_IDLE;
		}
		return;
	}
	if (h->state != CTAPHID_IDLE) {
		if (cid == h->cid && h->state == CTAPHID_RECEIVING) {
			h->state = CTAPHID_IDLE;
			send_error(h, cid, CTAPHID_ERR_INVALID_SEQ);
		} else {
			send_error(h, cid, CTAPHID_ERR_CHANNEL_BUSY);
		}
		return;
	}
	if (len > CTAPHID_MAX_MSG) {
		send_error(h, cid, CTAPHID_ERR_INVALID_LEN);
		return;
	}
	if (cmd != CTAPHID_PING && cmd != CTAPHID_CBOR) {
		send_error(h, cid, CTAPHID_ERR_INVALID_CMD);
		return;
	}
	h->state = CTAPHID_RECEIVING;
	h->cid = cid;
	h->cmd = cmd;
	h->seq = 0;
	h->len = len;
	h->got = 0;
	append(h, report + 7, INIT_DATA, now_ms);
}

void ctaphid_input(struct ctaphid *h, const uint8_t report[CTAPHID_REPORT],
		   uint64_t now_ms)
{
	uint32_t cid = get_be32(report);
	bool init = report[4] & 0x80;

	if (cid == 0 || (cid != CTAPHID_BROADCAST && cid >= h->next_cid)) {
		if (init)
			send_error(h, cid, CTAPHID_ERR_INVALID_CHANNEL);
		return;
	}
	if (init) {
		handle_init_packet(h, cid, report, now_ms);
		return;
	}
	/* Stray continuation packets are ignored. */
	if (h->state != CTAPHID_RECEIVING || cid != h->cid)
		return;
	if (report[4] != h->seq) {
		h->state = CTAPHID_IDLE;
		send_error(h, cid, CTAPHID_ERR_INVALID_SEQ);
		return;
	}
	h->seq++;
	append(h, report + 5, CONT_DATA, now_ms);
}

bool ctaphid_reply(struct ctaphid *h, uint32_t txn, const uint8_t *data,
		   size_t len)
{
	if (h->state != CTAPHID_BUSY || txn != h->txn)
		return false;
	h->state = CTAPHID_IDLE;
	if (len > CTAPHID_MAX_MSG)
		send_error(h, h->cid, CTAPHID_ERR_OTHER);
	else
		send_message(h, h->cid, CTAPHID_CBOR, data, len);
	return true;
}

void ctaphid_set_status(struct ctaphid *h, uint32_t txn,
			enum ctaphid_status status)
{
	if (h->state == CTAPHID_BUSY && txn == h->txn)
		h->status = status;
}

void ctaphid_tick(struct ctaphid *h, uint64_t now_ms)
{
	if (h->state == CTAPHID_IDLE || now_ms < h->deadline)
		return;
	if (h->state == CTAPHID_RECEIVING) {
		h->state = CTAPHID_IDLE;
		send_error(h, h->cid, CTAPHID_ERR_MSG_TIMEOUT);
		return;
	}
	h->deadline = now_ms + CTAPHID_KEEPALIVE_MS;
	send_message(h, h->cid, CTAPHID_KEEPALIVE, &h->status, 1);
}

uint64_t ctaphid_deadline(const struct ctaphid *h)
{
	return h->state == CTAPHID_IDLE ? CTAPHID_NO_DEADLINE : h->deadline;
}
