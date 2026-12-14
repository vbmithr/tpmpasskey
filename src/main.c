/* tpmpasskey: a FIDO2 authenticator as a virtual HID device.
 * Keys are held by the TPM; passkeys and a counter in $STATE_DIRECTORY, which
 * systemd sets. The user approves a request with their finger. --approve-after MS approves without asking, for tests only: it then
 * beats any real security key to the answer.
 * usage: tpmpasskey [--approve-after MS] */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>

#include "ctap2.h"
#include "ctaphid.h"
#include "events.h"
#include "fprint.h"
#include "store.h"
#include "tpm.h"
#include "uhid.h"

#define APPROVAL_TIMEOUT_MS 30000

struct daemon {
	int uhid;
	sd_event *event;
	sd_event_source *timer, *approval;
	struct ctaphid hid;
	struct ctap2 ctap;
	struct store store;
	struct tpm tpm;
	struct fprint *fprint;
	struct events events;
	bool approve; /* without asking */
	uint64_t approve_after_ms;
	uint32_t waiting_txn; /* 0: nothing waits for the user */
	uint8_t resp[CTAP2_MAX_MSG];
};

static uint64_t now_ms(void);
static void on_fingerprint(void *ctx, enum fprint_event what);
static int arm_timer(struct daemon *d);

static void on_send(void *ctx, const uint8_t report[CTAPHID_REPORT])
{
	struct daemon *d = ctx;
	int r = uhid_send(d->uhid, report);

	if (r < 0)
		fprintf(stderr, "uhid send: %s\n", strerror(-r));
}

/* Tell the helper what the finger is for. */
static void announce(struct daemon *d)
{
	const char *rp = d->ctap.rp_id;
	/* Browsers ask for a touch with a made-up site. */
	bool select = !rp[0] || !strcmp(rp, ".dummy") ||
		      !strcmp(rp, "make.me.blink");

	if (select)
		events_ask(&d->events, "select", NULL);
	else
		events_ask(&d->events,
			   d->ctap.req[0] == 0x01 ? "register" : "signin", rp);
}

static void on_request(void *ctx, uint32_t txn, const uint8_t *data,
		       size_t len)
{
	struct daemon *d = ctx;
	uint64_t now = now_ms();
	size_t n = ctap2_request(&d->ctap, data, len, now, d->resp);
	int r;

	if (n) {
		ctaphid_reply(&d->hid, txn, d->resp, n);
		return;
	}
	fprintf(stderr, "%s: %s\n",
		d->ctap.quiet ? "cannot serve, staying quiet"
			      : "waiting for the user",
		d->ctap.rp_id[0] ? d->ctap.rp_id : "(selection)");
	d->waiting_txn = txn;
	if (!d->ctap.quiet)
		announce(d);
	if (!d->approve && !d->ctap.quiet) {
		d->fprint = fprint_start(d->event, on_fingerprint, d);
		if (!d->fprint)
			fprintf(stderr, "fingerprint: cannot start\n");
	}
	ctaphid_set_status(&d->hid, txn, CTAPHID_UPNEEDED);
	if ((r = sd_event_source_set_time(
		     d->approval,
		     (now + (d->approve ? d->approve_after_ms
					: APPROVAL_TIMEOUT_MS)) *
			     1000)) < 0 ||
	    (r = sd_event_source_set_enabled(d->approval,
					     SD_EVENT_ONESHOT)) < 0) {
		fprintf(stderr, "approval timer: %s\n", strerror(-r));
		sd_event_exit(d->event, 1);
	}
}

static void finish_approval(struct daemon *d, enum ctap2_approval answer)
{
	uint32_t txn = d->waiting_txn;
	size_t n;

	d->waiting_txn = 0;
	fprint_stop(d->fprint);
	d->fprint = NULL;
	events_end(&d->events);
	sd_event_source_set_enabled(d->approval, SD_EVENT_OFF);
	n = ctap2_approved(&d->ctap, answer, now_ms(), d->resp);
	ctaphid_reply(&d->hid, txn, d->resp, n);
}

/* Too many wrong fingers is reported as a timeout: a denial would end the
 * request on a security key too (doc/coexistence.md). */
static void on_fingerprint(void *ctx, enum fprint_event what)
{
	struct daemon *d = ctx;

	if (what == FPRINT_SCANNING) {
		events_remind(&d->events);
		return;
	}
	if (what == FPRINT_WRONG) {
		events_wrong(&d->events);
		return;
	}
	finish_approval(d, what == FPRINT_MATCH ? CTAP2_VERIFIED
						: CTAP2_TIMED_OUT);
	if (arm_timer(d) < 0)
		sd_event_exit(d->event, 1);
}

static void on_cancel(void *ctx, uint32_t txn)
{
	struct daemon *d = ctx;

	if (txn == d->waiting_txn) {
		fprintf(stderr, "cancelled by the host\n");
		finish_approval(d, CTAP2_CANCELLED);
	}
}

static const struct ctaphid_ops ops = {on_send, on_request, on_cancel};

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int arm_timer(struct daemon *d)
{
	uint64_t deadline = ctaphid_deadline(&d->hid);
	int r;

	if (deadline == CTAPHID_NO_DEADLINE)
		return sd_event_source_set_enabled(d->timer, SD_EVENT_OFF);
	r = sd_event_source_set_time(d->timer, deadline * 1000);
	if (r < 0)
		return r;
	return sd_event_source_set_enabled(d->timer, SD_EVENT_ONESHOT);
}

static int on_timer(sd_event_source *s, uint64_t usec, void *userdata)
{
	struct daemon *d = userdata;

	(void)s;
	(void)usec;
	ctaphid_tick(&d->hid, now_ms());
	return arm_timer(d);
}

static int on_approval(sd_event_source *s, uint64_t usec, void *userdata)
{
	struct daemon *d = userdata;

	(void)s;
	(void)usec;
	finish_approval(d, d->approve ? CTAP2_VERIFIED : CTAP2_TIMED_OUT);
	return arm_timer(d);
}

static int on_uhid(sd_event_source *s, int fd, uint32_t revents, void *userdata)
{
	struct daemon *d = userdata;
	uint8_t report[CTAPHID_REPORT];
	int r;

	(void)s;
	(void)revents;
	r = uhid_receive(fd, report);
	if (r < 0) {
		fprintf(stderr, "uhid: %s\n", strerror(-r));
		return sd_event_exit(d->event, 1);
	}
	if (r > 0) {
		ctaphid_input(&d->hid, report, now_ms());
		return arm_timer(d);
	}
	return 0;
}

/* systemd passes the open device (OpenFile=/dev/uhid:uhid), so that the daemon
 * needs no rights on it, and the socket for the helper (tpmpasskey.socket). Without
 * a device passed, for runs by hand as root, it is opened here. */
static int inherit(int *uhid, int *events)
{
	char **names = NULL;
	int n = sd_listen_fds_with_names(1, &names);

	*uhid = *events = -1;
	for (int i = 0; i < n; i++) {
		if (!strcmp(names[i], "uhid"))
			*uhid = SD_LISTEN_FDS_START + i;
		else if (!strcmp(names[i], "events"))
			*events = SD_LISTEN_FDS_START + i;
		free(names[i]);
	}
	free(names);
	if (n < 0) {
		fprintf(stderr, "descriptors from systemd: %s\n", strerror(-n));
		return -1;
	}
	if (*uhid < 0 && (*uhid = open("/dev/uhid", O_RDWR | O_CLOEXEC)) < 0) {
		fprintf(stderr, "open /dev/uhid: %m\n");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	static struct daemon d;
	const char *state;
	int events_fd;
	sigset_t mask;
	int r;

	if (argc == 3 && !strcmp(argv[1], "--approve-after")) {
		d.approve = true;
		d.approve_after_ms = strtoull(argv[2], NULL, 10);
	} else if (argc != 1) {
		fprintf(stderr, "usage: %s [--approve-after MS]\n", argv[0]);
		return 2;
	}
	if (d.approve)
		fprintf(stderr, "approving every request: tests only\n");

	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigprocmask(SIG_BLOCK, &mask, NULL);

	if (inherit(&d.uhid, &events_fd))
		return 1;
	ctaphid_init(&d.hid, &ops, &d);
	state = getenv("STATE_DIRECTORY");
	if (!state) {
		fprintf(stderr, "STATE_DIRECTORY is not set\n");
		return 1;
	}
	if ((r = store_open(&d.store, state))) {
		fprintf(stderr, "%s: %s\n", state, strerror(-r));
		return 1;
	}
	if (tpm_open(&d.tpm, NULL, &d.store))
		return 1;
	ctap2_init(&d.ctap, &tpm_backend, &d.tpm);
	if ((r = sd_event_default(&d.event)) < 0 ||
	    (r = sd_event_add_signal(d.event, NULL, SIGINT, NULL, NULL)) < 0 ||
	    (r = sd_event_add_signal(d.event, NULL, SIGTERM, NULL, NULL)) < 0 ||
	    (r = sd_event_add_io(d.event, NULL, d.uhid, EPOLLIN, on_uhid,
				 &d)) < 0 ||
	    (r = sd_event_add_time(d.event, &d.timer, CLOCK_MONOTONIC, 0, 1000,
				   on_timer, &d)) < 0 ||
	    (r = sd_event_source_set_enabled(d.timer, SD_EVENT_OFF)) < 0 ||
	    (r = sd_event_add_time(d.event, &d.approval, CLOCK_MONOTONIC, 0,
				   1000, on_approval, &d)) < 0 ||
	    (r = sd_event_source_set_enabled(d.approval, SD_EVENT_OFF)) < 0 ||
	    (r = events_init(&d.events, d.event, events_fd)) < 0 ||
	    (r = uhid_create(d.uhid)) < 0) {
		fprintf(stderr, "setup: %s\n", strerror(-r));
		return 1;
	}
	r = sd_event_loop(d.event);
	fprint_stop(d.fprint);
	events_close(&d.events);
	sd_event_source_unref(d.timer);
	sd_event_source_unref(d.approval);
	tpm_close(&d.tpm);
	store_close(&d.store);
	sd_event_unref(d.event);
	close(d.uhid); /* destroys the device */
	return r != 0;
}
