/* libFuzzer: each 66-byte record is a time step, a flag byte and a report. */
#include <string.h>

#include "ctaphid.h"

static struct ctaphid h;
static uint32_t txn;

static void on_send(void *ctx, const uint8_t r[CTAPHID_REPORT])
{
	(void)ctx;
	(void)r;
}

static void on_request(void *ctx, uint32_t t, const uint8_t *d, size_t n)
{
	(void)ctx;
	txn = t;
	if (n && d[0] & 1)
		ctaphid_reply(&h, t, d, n);
}

static void on_cancel(void *ctx, uint32_t t)
{
	static const uint8_t cancelled = 0x2d;

	(void)ctx;
	ctaphid_reply(&h, t, &cancelled, 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const struct ctaphid_ops ops = {on_send, on_request, on_cancel};
	uint64_t now = 0;

	ctaphid_init(&h, &ops, NULL);
	h.next_cid = 4; /* reach allocated channels without an INIT */
	for (; size >= 66; data += 66, size -= 66) {
		now += data[0] * 4;
		ctaphid_tick(&h, now);
		if (data[1] & 1) { /* a later reply, of any length */
			static const uint8_t reply[CTAPHID_MAX_MSG + 1];

			ctaphid_reply(&h, txn, reply, data[1] * 31);
		}
		ctaphid_input(&h, data + 2, now);
	}
	return 0;
}
