/* One bus connection per attempt. fprintd releases the reader when its client
 * leaves the bus, so aborting at any stage is closing the connection. */
#include "fprint.h"

#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#include <time.h>

#define SERVICE "net.reactivated.Fprint"
#define DEVICE SERVICE ".Device"
#define WRONG_FINGERS 3
#define RETRY_USEC 500000

struct fprint {
	sd_event *event;
	sd_bus *bus;
	sd_event_source *retry;
	fprint_done done;
	void *ctx;
	uid_t uid;
	char user[64], device[128], owner[64];
	char problem[160]; /* the last one logged */
	int wrong;
};

static void attempt(struct fprint *f);

/* The user of the active local session on seat0, the only one who may be asked.
 * The greeter does not count. */
static bool active_user(uid_t *uid)
{
	char *session = NULL, *class = NULL;
	bool ok = false;

	if (sd_seat_get_active("seat0", &session, uid) >= 0 &&
	    sd_session_get_class(session, &class) >= 0)
		ok = !strcmp(class, "user") &&
		     sd_session_is_remote(session) == 0 &&
		     sd_session_is_active(session) > 0;
	free(session);
	free(class);
	return ok;
}

static void disconnect(struct fprint *f)
{
	if (!f->bus)
		return;
	sd_bus_detach_event(f->bus);
	f->bus = sd_bus_close_unref(f->bus);
}

static int on_retry(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)s;
	(void)usec;
	attempt(userdata);
	return 0;
}

/* Start over shortly. */
static int again(struct fprint *f, const char *what, const char *why)
{
	char problem[sizeof(f->problem)];

	snprintf(problem, sizeof(problem), "%s: %s", what, why);
	if (strcmp(problem, f->problem)) {
		fprintf(stderr, "fingerprint: %s (retrying)\n", problem);
		strcpy(f->problem, problem);
	}
	disconnect(f);
	sd_event_source_set_time_relative(f->retry, RETRY_USEC);
	sd_event_source_set_enabled(f->retry, SD_EVENT_ONESHOT);
	return 0;
}

static bool failed(struct fprint *f, sd_bus_message *m, const char *what)
{
	const sd_bus_error *e = sd_bus_message_get_error(m);

	if (e)
		again(f, what, e->message ? e->message : e->name);
	return e;
}

static int call(struct fprint *f, const char *member,
		sd_bus_message_handler_t reply, const char *arg)
{
	int r = sd_bus_call_method_async(f->bus, NULL, SERVICE, f->device,
					 DEVICE, member, reply, f, "s", arg);

	return r < 0 ? again(f, member, strerror(-r)) : 0;
}

static int on_started(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;

	(void)ret;
	if (!failed(f, m, "VerifyStart"))
		fprintf(stderr, "fingerprint: touch the reader\n");
	return 0;
}

static int on_claimed(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;

	(void)ret;
	if (failed(f, m, "Claim"))
		return 0;
	return call(f, "VerifyStart", on_started, "any");
}

static int on_stopped(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;

	(void)ret;
	if (failed(f, m, "VerifyStop"))
		return 0;
	return call(f, "VerifyStart", on_started, "any");
}

static int on_status(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;
	const char *result;
	uid_t uid;
	int done, r;

	(void)ret;
	if (sd_bus_message_read(m, "sb", &result, &done) < 0)
		return again(f, "VerifyStatus", "malformed");
	if (!done) /* swipe again, finger not centred... */
		return 0;
	if (!strcmp(result, "verify-match")) {
		if (!active_user(&uid) || uid != f->uid)
			return again(f, "match", "the session changed");
		f->done(f->ctx, true); /* frees f */
		return 0;
	}
	if (strcmp(result, "verify-no-match"))
		return again(f, "VerifyStatus", result);
	fprintf(stderr, "fingerprint: no match\n");
	if (++f->wrong >= WRONG_FINGERS) {
		f->done(f->ctx, false); /* frees f */
		return 0;
	}
	r = sd_bus_call_method_async(f->bus, NULL, SERVICE, f->device, DEVICE,
				     "VerifyStop", on_stopped, f, "");
	return r < 0 ? again(f, "VerifyStop", strerror(-r)) : 0;
}

static int on_owner_lost(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	(void)m;
	(void)ret;
	return again(userdata, "fprintd", "left the bus");
}

static int on_match_added(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	(void)ret;
	failed(userdata, m, "AddMatch");
	return 0;
}

static int on_owner(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;
	const char *owner;
	char rule[256];
	int r;

	(void)ret;
	if (failed(f, m, "GetNameOwner"))
		return 0;
	if (sd_bus_message_read(m, "s", &owner) < 0 ||
	    strlen(owner) >= sizeof(f->owner))
		return again(f, "GetNameOwner", "malformed");
	strcpy(f->owner, owner);
	/* Results only from fprintd's own connection. */
	r = sd_bus_match_signal_async(f->bus, NULL, f->owner, f->device, DEVICE,
				      "VerifyStatus", on_status, on_match_added,
				      f);
	snprintf(rule, sizeof(rule),
		 "type='signal',sender='org.freedesktop.DBus',"
		 "member='NameOwnerChanged',arg0='" SERVICE "',arg1='%s'",
		 f->owner);
	if (r >= 0)
		r = sd_bus_add_match_async(f->bus, NULL, rule, on_owner_lost,
					   on_match_added, f);
	if (r < 0)
		return again(f, "AddMatch", strerror(-r));
	return call(f, "Claim", on_claimed, f->user);
}

static int on_device(sd_bus_message *m, void *userdata, sd_bus_error *ret)
{
	struct fprint *f = userdata;
	const char *path;
	int r;

	(void)ret;
	if (failed(f, m, "GetDefaultDevice"))
		return 0;
	if (sd_bus_message_read(m, "o", &path) < 0 ||
	    strlen(path) >= sizeof(f->device))
		return again(f, "GetDefaultDevice", "malformed");
	strcpy(f->device, path);
	r = sd_bus_call_method_async(f->bus, NULL, "org.freedesktop.DBus",
				     "/org/freedesktop/DBus",
				     "org.freedesktop.DBus", "GetNameOwner",
				     on_owner, f, "s", SERVICE);
	return r < 0 ? again(f, "GetNameOwner", strerror(-r)) : 0;
}

static void attempt(struct fprint *f)
{
	struct passwd *pw;
	uid_t uid;
	int r;

	if (!active_user(&uid) || !(pw = getpwuid(uid)) ||
	    strlen(pw->pw_name) >= sizeof(f->user)) {
		again(f, "session", "no active user at this machine");
		return;
	}
	f->uid = uid;
	strcpy(f->user, pw->pw_name);
	if ((r = sd_bus_open_system(&f->bus)) < 0 ||
	    (r = sd_bus_attach_event(f->bus, f->event, 0)) < 0 ||
	    /* This also starts fprintd. */
	    (r = sd_bus_call_method_async(
		     f->bus, NULL, SERVICE, "/net/reactivated/Fprint/Manager",
		     SERVICE ".Manager", "GetDefaultDevice", on_device, f,
		     "")) < 0)
		again(f, "system bus", strerror(-r));
}

struct fprint *fprint_start(sd_event *event, fprint_done done, void *ctx)
{
	struct fprint *f = calloc(1, sizeof(*f));

	if (!f)
		return NULL;
	f->event = event;
	f->done = done;
	f->ctx = ctx;
	if (sd_event_add_time_relative(event, &f->retry, CLOCK_MONOTONIC, 0,
				       1000, on_retry, f) < 0 ||
	    sd_event_source_set_enabled(f->retry, SD_EVENT_OFF) < 0) {
		fprint_stop(f);
		return NULL;
	}
	attempt(f);
	return f;
}

void fprint_stop(struct fprint *f)
{
	if (!f)
		return;
	disconnect(f);
	sd_event_source_disable_unref(f->retry);
	free(f);
}
