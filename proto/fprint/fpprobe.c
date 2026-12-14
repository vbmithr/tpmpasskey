/* fpprobe: ask fprintd to verify a user's finger, with a timeout and abort.
 * usage: fpprobe USER [TIMEOUT_SECONDS]
 * exit:  0 match, 1 no match, 2 timeout or signal, 3 error
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>

#define FPRINT "net.reactivated.Fprint"
#define DEVICE_IFACE FPRINT ".Device"
#define ATTEMPTS 3

enum { EXIT_MATCH, EXIT_NOMATCH, EXIT_ABORT, EXIT_ERR };

struct probe {
	sd_bus *bus;
	sd_event *event;
	const char *device;
	int attempt;
	bool claimed, verifying;
};

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static double start;
#define LOG(...) (fprintf(stderr, "%7.3f ", now() - start), \
		  fprintf(stderr, __VA_ARGS__), fputc('\n', stderr))

/* Synchronous call on the device; logs the D-Bus error on failure. */
static int device_call(struct probe *p, const char *member, const char *arg)
{
	sd_bus_error err = SD_BUS_ERROR_NULL;
	int r = arg ? sd_bus_call_method(p->bus, FPRINT, p->device, DEVICE_IFACE,
					 member, &err, NULL, "s", arg)
		    : sd_bus_call_method(p->bus, FPRINT, p->device, DEVICE_IFACE,
					 member, &err, NULL, "");
	if (r < 0)
		LOG("%s: %s: %s", member, err.name ? err.name : strerror(-r),
		    err.message ? err.message : "");
	else
		LOG("%s: ok", member);
	sd_bus_error_free(&err);
	return r;
}

/* End the check. Release the reader before sd_event_exit(): leaving the loop
 * closes the attached bus, after which no call can be made. */
static int finish(struct probe *p, int code)
{
	if (p->verifying)
		device_call(p, "VerifyStop", NULL);
	if (p->claimed)
		device_call(p, "Release", NULL);
	p->verifying = p->claimed = false;
	return sd_event_exit(p->event, code);
}

static int on_status(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct probe *p = userdata;
	const char *result;
	int done, r;

	(void)ret;
	r = sd_bus_message_read(m, "sb", &result, &done);
	if (r < 0)
		return finish(p, EXIT_ERR);
	LOG("VerifyStatus: %s done=%d", result, done);
	if (!done)
		return 0;
	if (!strcmp(result, "verify-match"))
		return finish(p, EXIT_MATCH);
	if (strcmp(result, "verify-no-match"))
		return finish(p, EXIT_ERR);
	if (++p->attempt >= ATTEMPTS)
		return finish(p, EXIT_NOMATCH);
	if (device_call(p, "VerifyStop", NULL) < 0 ||
	    device_call(p, "VerifyStart", "any") < 0)
		return finish(p, EXIT_ERR);
	return 0;
}

static int on_signal(sd_event_source *s, const struct signalfd_siginfo *si,
		     void *userdata)
{
	(void)s;
	(void)si;
	LOG("signal: aborting");
	return finish(userdata, EXIT_ABORT);
}

static int on_timeout(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)s;
	(void)usec;
	LOG("timeout: aborting");
	return finish(userdata, EXIT_ABORT);
}

int main(int argc, char **argv)
{
	struct probe p = {0};
	sd_bus_error err = SD_BUS_ERROR_NULL;
	sd_bus_message *reply = NULL;
	sd_bus_creds *creds = NULL;
	const char *owner;
	int timeout, code = EXIT_ERR, r;
	sigset_t mask;

	start = now();
	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: %s USER [TIMEOUT_SECONDS]\n", argv[0]);
		return EXIT_ERR;
	}
	timeout = argc == 3 ? atoi(argv[2]) : 30;
	LOG("uid=%u verifying user=%s timeout=%ds", getuid(), argv[1], timeout);

	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigprocmask(SIG_BLOCK, &mask, NULL);

	if ((r = sd_event_default(&p.event)) < 0 ||
	    (r = sd_bus_open_system(&p.bus)) < 0 ||
	    (r = sd_bus_attach_event(p.bus, p.event, 0)) < 0 ||
	    (r = sd_event_add_signal(p.event, NULL, SIGINT, on_signal, &p)) < 0 ||
	    (r = sd_event_add_signal(p.event, NULL, SIGTERM, on_signal, &p)) < 0) {
		LOG("setup: %s", strerror(-r));
		goto out;
	}

	/* This call also starts fprintd on demand. */
	r = sd_bus_call_method(p.bus, FPRINT, "/net/reactivated/Fprint/Manager",
			       FPRINT ".Manager", "GetDefaultDevice", &err,
			       &reply, "");
	if (r < 0 || sd_bus_message_read(reply, "o", &p.device) < 0) {
		LOG("GetDefaultDevice: %s", err.message ? err.message : "failed");
		goto out;
	}

	/* Accept the status signal only from fprintd's own connection. */
	if ((r = sd_bus_get_name_creds(p.bus, FPRINT, SD_BUS_CREDS_UNIQUE_NAME,
				       &creds)) < 0 ||
	    (r = sd_bus_creds_get_unique_name(creds, &owner)) < 0 ||
	    (r = sd_bus_match_signal(p.bus, NULL, owner, p.device, DEVICE_IFACE,
				     "VerifyStatus", on_status, &p)) < 0) {
		LOG("subscribe: %s", strerror(-r));
		goto out;
	}

	if (device_call(&p, "Claim", argv[1]) < 0)
		goto out;
	p.claimed = true;
	if (device_call(&p, "VerifyStart", "any") < 0)
		goto out;
	p.verifying = true;
	if ((r = sd_event_add_time_relative(p.event, NULL, CLOCK_MONOTONIC,
					    timeout * 1000000ULL, 0,
					    on_timeout, &p)) < 0) {
		LOG("timer: %s", strerror(-r));
		goto out;
	}
	LOG("touch the reader");
	r = sd_event_loop(p.event);
	code = r < 0 ? EXIT_ERR : r;
out:
	/* Only reached with the reader still held if setup failed midway. */
	if (p.verifying)
		device_call(&p, "VerifyStop", NULL);
	if (p.claimed)
		device_call(&p, "Release", NULL);
	LOG("exit %d", code);
	sd_bus_error_free(&err);
	sd_bus_message_unref(reply);
	sd_bus_creds_unref(creds);
	sd_bus_flush_close_unref(p.bus);
	sd_event_unref(p.event);
	return code;
}
