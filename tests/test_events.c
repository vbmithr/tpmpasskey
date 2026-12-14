/* Who gets told what, with the test deciding who is at the machine. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "events.h"
#include "session.h"

static uid_t active;

bool session_active_user(uid_t *uid)
{
	*uid = active;
	return true;
}

static sd_event *event;
static struct events events;
static struct sockaddr_un addr = {.sun_family = AF_UNIX};
static socklen_t addr_len;

static void run_loop(void)
{
	while (sd_event_run(event, 20000) > 0)
		;
}

static int client(void)
{
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);

	assert(fd >= 0 && !connect(fd, (struct sockaddr *)&addr, addr_len));
	run_loop();
	return fd;
}

static void expect(int fd, const char *msg)
{
	char buf[EVENTS_MAX + 1];
	ssize_t n = recv(fd, buf, EVENTS_MAX, MSG_DONTWAIT);

	if (!msg) {
		assert(n < 0 && errno == EAGAIN);
		return;
	}
	assert(n == (ssize_t)strlen(msg) && !memcmp(buf, msg, n));
}

int main(void)
{
	uid_t me = getuid(), other = me + 1;
	int fd, a, b, late;
	ssize_t n;
	char c;

	/* An abstract address: nothing to clean up. */
	addr_len = offsetof(struct sockaddr_un, sun_path) + 1 +
		   snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1,
			    "tpmpasskey-test-%d", (int)getpid());
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0);
	assert(fd >= 0 && !bind(fd, (struct sockaddr *)&addr, addr_len));
	assert(!listen(fd, 16));
	assert(sd_event_default(&event) >= 0);
	assert(events_init(&events, event, fd) >= 0);
	active = me;

	/* Two helpers of one user stay, and both hear everything. */
	a = client();
	b = client();
	events_ask(&events, "signin", "a.example\n\x1b<");
	expect(a, "signin\na.example?" "?<");
	expect(b, "signin\na.example?" "?<");
	events_wrong(&events);
	expect(a, "wrong\n");
	expect(b, "wrong\n");
	events_remind(&events); /* they know already */
	expect(a, NULL);

	/* The end reaches them after someone else took the seat. */
	active = other;
	events_wrong(&events);
	expect(a, NULL);
	events_end(&events);
	expect(a, "end\n");
	expect(b, "end\n");
	events_end(&events);
	expect(a, NULL);

	/* Not at the machine: told nothing, until they are. */
	events_ask(&events, "register", "b.example");
	late = client();
	expect(a, NULL);
	expect(late, NULL);
	active = me;
	events_remind(&events);
	expect(a, "register\nb.example");
	expect(late, "register\nb.example");
	close(late);
	late = client();
	expect(late, "register\nb.example"); /* connecting mid-request */
	events_end(&events);
	expect(a, "end\n");

	/* Talking gets a client dropped. */
	assert(send(a, "x", 1, 0) == 1);
	run_loop();
	n = recv(a, &c, 1, 0);
	assert(n == 0 || (n < 0 && errno != EAGAIN));

	events_close(&events);
	sd_event_unref(event);
	puts("ok");
	return 0;
}
