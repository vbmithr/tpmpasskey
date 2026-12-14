/* tpmpasskey-helper: shows what tpmpasskey is asking for, as a desktop notification. It
 * cannot approve anything. Runs in the user's session.
 * usage: tpmpasskey-helper [SOCKET] */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-event.h>
#include <unistd.h>

#include "events.h"

#define SERVICE "org.freedesktop.Notifications"
#define OBJECT "/org/freedesktop/Notifications"
#define SHOW_MS 30000
#define RETRY_USEC (2 * 1000000)

struct helper {
	const char *path;
	sd_event *event;
	sd_event_source *io, *retry;
	sd_bus *bus;
	uint32_t shown; /* notification id, 0: none */
	char body[2 * EVENTS_MAX];
};

/* Notification bodies are markup, and the site name is the requester's. */
static void escape(const char *in, char *out, size_t cap)
{
	size_t n = 0;

	for (; *in && n + 6 < cap; in++) {
		const char *entity = *in == '&'	  ? "&amp;"
				     : *in == '<' ? "&lt;"
				     : *in == '>' ? "&gt;"
						  : NULL;

		if (entity)
			n += sprintf(out + n, "%s", entity);
		else
			out[n++] = *in;
	}
	out[n] = 0;
}

static void show(struct helper *h, const char *summary)
{
	sd_bus_error err = SD_BUS_ERROR_NULL;
	sd_bus_message *reply = NULL;
	int r;

	r = sd_bus_call_method(h->bus, SERVICE, OBJECT, SERVICE, "Notify", &err,
			       &reply, "susssasa{sv}i", "tpmpasskey", h->shown,
			       "auth-fingerprint", summary, h->body, 0, 1,
			       "urgency", "y", 2, SHOW_MS);
	if (r < 0 || sd_bus_message_read(reply, "u", &h->shown) < 0)
		fprintf(stderr, "notify: %s\n",
			err.message ? err.message : strerror(-r));
	sd_bus_error_free(&err);
	sd_bus_message_unref(reply);
}

static void hide(struct helper *h)
{
	if (h->shown)
		sd_bus_call_method(h->bus, SERVICE, OBJECT, SERVICE,
				   "CloseNotification", NULL, NULL, "u",
				   h->shown);
	h->shown = 0;
}

static void handle(struct helper *h, char *msg)
{
	char *arg = strchr(msg, '\n'), site[EVENTS_MAX + 64];

	if (!arg)
		return;
	*arg++ = 0;
	escape(arg, site, sizeof(site));
	if (!strcmp(msg, "register"))
		snprintf(h->body, sizeof(h->body),
			 "<b>%s</b> wants to register a key", site);
	else if (!strcmp(msg, "signin"))
		snprintf(h->body, sizeof(h->body), "<b>%s</b> wants to sign in",
			 site);
	else if (!strcmp(msg, "select"))
		snprintf(h->body, sizeof(h->body),
			 "A program asks which security key to use");
	else if (!strcmp(msg, "wrong")) {
		show(h, "Not recognised: try again");
		return;
	} else {
		hide(h);
		return;
	}
	show(h, "Touch the fingerprint reader");
}

static void disconnected(struct helper *h)
{
	h->io = sd_event_source_disable_unref(h->io);
	hide(h);
	sd_event_source_set_time_relative(h->retry, RETRY_USEC);
	sd_event_source_set_enabled(h->retry, SD_EVENT_ONESHOT);
}

static int on_message(sd_event_source *s, int fd, uint32_t revents,
		      void *userdata)
{
	struct helper *h = userdata;
	char msg[EVENTS_MAX + 1];
	ssize_t n = recv(fd, msg, EVENTS_MAX, MSG_DONTWAIT);

	(void)s;
	(void)revents;
	if (n > 0) {
		msg[n] = 0;
		handle(h, msg);
	} else if (n == 0 || errno != EAGAIN) {
		disconnected(h);
	}
	return 0;
}

/* The daemon may not be there yet, or be restarting. */
static void try_connect(struct helper *h)
{
	struct sockaddr_un addr = {.sun_family = AF_UNIX};
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);

	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", h->path);
	if (fd >= 0 &&
	    !connect(fd, (struct sockaddr *)&addr, sizeof(addr)) &&
	    sd_event_add_io(h->event, &h->io, fd, EPOLLIN, on_message, h) >=
		    0) {
		sd_event_source_set_io_fd_own(h->io, 1);
		return;
	}
	if (fd >= 0)
		close(fd);
	disconnected(h);
}

/* Leave nothing on screen. This runs before sd_event_exit(), which closes the
 * attached bus. */
static int on_signal(sd_event_source *s, const struct signalfd_siginfo *si,
		     void *userdata)
{
	(void)si;
	hide(userdata);
	return sd_event_exit(sd_event_source_get_event(s), 0);
}

static int on_retry(sd_event_source *s, uint64_t usec, void *userdata)
{
	(void)s;
	(void)usec;
	try_connect(userdata);
	return 0;
}

int main(int argc, char **argv)
{
	static struct helper h;
	sigset_t mask;
	int r;

	h.path = argc > 1 ? argv[1] : "/run/tpmpasskey.sock";
	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	if ((r = sd_event_default(&h.event)) < 0 ||
	    (r = sd_bus_open_user(&h.bus)) < 0 ||
	    (r = sd_bus_set_method_call_timeout(h.bus, 5 * 1000000)) < 0 ||
	    (r = sd_bus_attach_event(h.bus, h.event, 0)) < 0 ||
	    (r = sd_event_add_signal(h.event, NULL, SIGINT, on_signal, &h)) < 0 ||
	    (r = sd_event_add_signal(h.event, NULL, SIGTERM, on_signal, &h)) < 0 ||
	    (r = sd_event_add_time_relative(h.event, &h.retry, CLOCK_MONOTONIC,
					    0, 100000, on_retry, &h)) < 0 ||
	    (r = sd_event_source_set_enabled(h.retry, SD_EVENT_OFF)) < 0) {
		fprintf(stderr, "setup: %s\n", strerror(-r));
		return 1;
	}
	try_connect(&h);
	r = sd_event_loop(h.event);
	return r < 0;
}
