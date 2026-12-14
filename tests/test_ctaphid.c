#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "ctaphid.h"

struct host {
	struct ctaphid h;
	uint8_t sent[200][CTAPHID_REPORT];
	int nsent, requests, cancels;
	uint32_t txn;
	uint8_t req[CTAPHID_MAX_MSG];
	size_t req_len;
};

static void on_send(void *ctx, const uint8_t r[CTAPHID_REPORT])
{
	struct host *t = ctx;

	assert(t->nsent < 200);
	memcpy(t->sent[t->nsent++], r, CTAPHID_REPORT);
}

static void on_request(void *ctx, uint32_t txn, const uint8_t *d, size_t n)
{
	struct host *t = ctx;

	t->requests++;
	t->txn = txn;
	t->req_len = n;
	memcpy(t->req, d, n);
}

static void on_cancel(void *ctx, uint32_t txn)
{
	struct host *t = ctx;

	assert(txn == t->txn);
	t->cancels++;
}

static const struct ctaphid_ops ops = {on_send, on_request, on_cancel};

static void reset(struct host *t)
{
	memset(t, 0, sizeof(*t));
	ctaphid_init(&t->h, &ops, t);
}

static void init_packet(struct host *t, uint32_t cid, uint8_t cmd, size_t len,
			const uint8_t *data, uint64_t now)
{
	uint8_t r[CTAPHID_REPORT] = {cid >> 24, cid >> 16, cid >> 8, cid,
				     0x80 | cmd, len >> 8, len};

	if (data)
		memcpy(r + 7, data, len < 57 ? len : 57);
	ctaphid_input(&t->h, r, now);
}

static void cont_packet(struct host *t, uint32_t cid, uint8_t seq,
			const uint8_t *data, size_t n, uint64_t now)
{
	uint8_t r[CTAPHID_REPORT] = {cid >> 24, cid >> 16, cid >> 8, cid, seq};

	memcpy(r + 5, data, n < 59 ? n : 59);
	ctaphid_input(&t->h, r, now);
}

static uint32_t open_channel(struct host *t)
{
	static const uint8_t nonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t *r;

	t->nsent = 0;
	init_packet(t, CTAPHID_BROADCAST, CTAPHID_INIT, 8, nonce, 0);
	assert(t->nsent == 1);
	r = t->sent[0];
	assert(r[4] == (0x80 | CTAPHID_INIT) && r[6] == 17);
	assert(!memcmp(r + 7, nonce, 8));
	assert(r[7 + 16] == 0x0c); /* CBOR and NMSG */
	t->nsent = 0;
	return (uint32_t)r[15] << 24 | r[16] << 16 | r[17] << 8 | r[18];
}

/* The one report sent since the last check is a one-byte message. */
static void expect(struct host *t, uint32_t cid, uint8_t cmd, uint8_t byte)
{
	uint8_t *r = t->sent[0];

	assert(t->nsent == 1);
	assert(r[0] == (uint8_t)(cid >> 24) && r[3] == (uint8_t)cid);
	assert(r[4] == (0x80 | cmd) && r[5] == 0 && r[6] == 1 && r[7] == byte);
	t->nsent = 0;
}

static void test_ping_fragmented(void)
{
	static struct host t;
	static uint8_t msg[CTAPHID_MAX_MSG];
	uint32_t cid;
	size_t off;
	int i;

	for (size_t k = 0; k < sizeof(msg); k++)
		msg[k] = k * 7;
	reset(&t);
	cid = open_channel(&t);
	init_packet(&t, cid, CTAPHID_PING, sizeof(msg), msg, 0);
	for (off = 57, i = 0; off < sizeof(msg); off += 59, i++)
		cont_packet(&t, cid, i, msg + off, sizeof(msg) - off, 0);
	assert(t.nsent == 129);
	assert(!memcmp(t.sent[0] + 7, msg, 57));
	assert(t.sent[128][4] == 127);
	assert(!memcmp(t.sent[128] + 5, msg + sizeof(msg) - 59, 59));
}

static void test_request_keepalive_reply(void)
{
	static struct host t;
	static const uint8_t cmd[1] = {0x04}, ok[1] = {0};
	uint32_t cid;

	reset(&t);
	cid = open_channel(&t);
	init_packet(&t, cid, CTAPHID_CBOR, 1, cmd, 1000);
	assert(t.requests == 1 && t.req_len == 1 && t.req[0] == 0x04);
	assert(ctaphid_deadline(&t.h) == 1100);
	ctaphid_tick(&t.h, 1099);
	assert(t.nsent == 0);
	ctaphid_tick(&t.h, 1100);
	expect(&t, cid, CTAPHID_KEEPALIVE, CTAPHID_PROCESSING);
	ctaphid_set_status(&t.h, t.txn, CTAPHID_UPNEEDED);
	ctaphid_tick(&t.h, 1200);
	expect(&t, cid, CTAPHID_KEEPALIVE, CTAPHID_UPNEEDED);
	assert(ctaphid_reply(&t.h, t.txn, ok, 1));
	expect(&t, cid, CTAPHID_CBOR, 0);
	assert(ctaphid_deadline(&t.h) == CTAPHID_NO_DEADLINE);
	assert(!ctaphid_reply(&t.h, t.txn, ok, 1));
	assert(t.nsent == 0);
}

static void test_cancel(void)
{
	static struct host t;
	static const uint8_t cmd[1] = {0x02}, cancelled[1] = {0x2d};
	uint32_t a, b;

	reset(&t);
	a = open_channel(&t);
	b = open_channel(&t);
	init_packet(&t, a, CTAPHID_CANCEL, 0, NULL, 0); /* nothing pending */
	init_packet(&t, a, CTAPHID_CBOR, 1, cmd, 0);
	init_packet(&t, b, CTAPHID_CANCEL, 0, NULL, 0); /* wrong channel */
	assert(t.cancels == 0 && t.nsent == 0);
	init_packet(&t, a, CTAPHID_CANCEL, 0, NULL, 0);
	assert(t.cancels == 1 && t.nsent == 0);
	assert(ctaphid_reply(&t.h, t.txn, cancelled, 1));
	expect(&t, a, CTAPHID_CBOR, 0x2d);
}

static void test_busy_and_resync(void)
{
	static struct host t;
	static const uint8_t cmd[1] = {0x02}, nonce[8] = {9};
	uint32_t a, b;

	reset(&t);
	a = open_channel(&t);
	init_packet(&t, a, CTAPHID_CBOR, 1, cmd, 0);
	b = open_channel(&t); /* a new client can connect while busy */
	assert(b != a && t.cancels == 0);
	init_packet(&t, b, CTAPHID_CBOR, 1, cmd, 0);
	expect(&t, b, CTAPHID_ERROR, CTAPHID_ERR_CHANNEL_BUSY);
	init_packet(&t, a, CTAPHID_PING, 0, NULL, 0);
	expect(&t, a, CTAPHID_ERROR, CTAPHID_ERR_CHANNEL_BUSY);
	init_packet(&t, a, CTAPHID_INIT, 8, nonce, 0);
	assert(t.cancels == 1 && t.nsent == 1);
	t.nsent = 0;
	assert(!ctaphid_reply(&t.h, t.txn, cmd, 1));
	assert(t.nsent == 0 && t.requests == 1);
}

static void test_bad_input(void)
{
	static struct host t;
	static uint8_t data[CTAPHID_REPORT];
	uint32_t a;

	reset(&t);
	init_packet(&t, 5, CTAPHID_PING, 0, NULL, 0);
	expect(&t, 5, CTAPHID_ERROR, CTAPHID_ERR_INVALID_CHANNEL);
	init_packet(&t, 0, CTAPHID_PING, 0, NULL, 0);
	expect(&t, 0, CTAPHID_ERROR, CTAPHID_ERR_INVALID_CHANNEL);
	init_packet(&t, CTAPHID_BROADCAST, CTAPHID_PING, 0, NULL, 0);
	expect(&t, CTAPHID_BROADCAST, CTAPHID_ERROR,
	       CTAPHID_ERR_INVALID_CHANNEL);
	init_packet(&t, CTAPHID_BROADCAST, CTAPHID_INIT, 7, NULL, 0);
	expect(&t, CTAPHID_BROADCAST, CTAPHID_ERROR, CTAPHID_ERR_INVALID_LEN);
	a = open_channel(&t);
	init_packet(&t, a, CTAPHID_MSG, 0, NULL, 0);
	expect(&t, a, CTAPHID_ERROR, CTAPHID_ERR_INVALID_CMD);
	init_packet(&t, a, CTAPHID_CBOR, CTAPHID_MAX_MSG + 1, NULL, 0);
	expect(&t, a, CTAPHID_ERROR, CTAPHID_ERR_INVALID_LEN);
	cont_packet(&t, a, 0, data, 59, 0); /* stray */
	assert(t.nsent == 0);
	init_packet(&t, a, CTAPHID_CBOR, 200, NULL, 0);
	cont_packet(&t, a, 1, data, 59, 0);
	expect(&t, a, CTAPHID_ERROR, CTAPHID_ERR_INVALID_SEQ);
	init_packet(&t, a, CTAPHID_CBOR, 200, NULL, 0);
	ctaphid_tick(&t.h, 499);
	assert(t.nsent == 0);
	ctaphid_tick(&t.h, 500);
	expect(&t, a, CTAPHID_ERROR, CTAPHID_ERR_MSG_TIMEOUT);
	assert(t.requests == 0);
}

int main(void)
{
	test_ping_fragmented();
	test_request_keepalive_reply();
	test_cancel();
	test_busy_and_resync();
	test_bad_input();
	puts("ok");
	return 0;
}
