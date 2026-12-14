#define _GNU_SOURCE /* struct ucred, accept4 */
#include "events.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "session.h"

static void drop(struct events_client *c)
{
	c->source = sd_event_source_disable_unref(c->source); /* closes fd */
}

static void send_to(struct events_client *c, const char *msg)
{
	if (send(c->fd, msg, strlen(msg), MSG_DONTWAIT | MSG_NOSIGNAL) < 0)
		drop(c);
}

/* Which sites someone visits is for them alone. */
static bool at_the_machine(const struct events_client *c)
{
	uid_t active;

	return c->source && session_active_user(&active) && c->uid == active;
}

static void tell(struct events_client *c)
{
	c->told = true;
	send_to(c, c->events->pending);
}

/* The protocol goes one way: whoever talks, or hangs up, is dropped. */
static int on_client(sd_event_source *s, int fd, uint32_t revents,
		     void *userdata)
{
	char c;

	(void)s;
	(void)revents;
	if (recv(fd, &c, 1, MSG_DONTWAIT) >= 0 || errno != EAGAIN)
		drop(userdata);
	return 0;
}

/* A free slot. When full, someone who is not at the machine makes room. */
static struct events_client *slot(struct events *e)
{
	struct events_client *idle = NULL;

	for (size_t i = 0; i < EVENTS_CLIENTS; i++) {
		struct events_client *c = &e->clients[i];

		if (!c->source)
			return c;
		if (!at_the_machine(c))
			idle = c;
	}
	if (idle)
		drop(idle);
	return idle;
}

static int on_connect(sd_event_source *s, int fd, uint32_t revents,
		      void *userdata)
{
	struct events *e = userdata;
	struct events_client *c;
	struct ucred peer;
	socklen_t len = sizeof(peer);
	int conn;

	(void)s;
	(void)revents;
	conn = accept4(fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (conn < 0)
		return 0;
	if (getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
	    !(c = slot(e))) {
		close(conn);
		return 0;
	}
	c->events = e;
	c->fd = conn;
	c->uid = peer.uid;
	c->told = false;
	if (sd_event_add_io(e->event, &c->source, conn, EPOLLIN, on_client,
			    c) < 0 ||
	    sd_event_source_set_io_fd_own(c->source, 1) < 0) {
		c->source = sd_event_source_disable_unref(c->source);
		close(conn);
		return 0;
	}
	if (e->pending[0] && at_the_machine(c))
		tell(c);
	return 0;
}

int events_init(struct events *e, sd_event *event, int fd)
{
	memset(e, 0, sizeof(*e));
	e->event = event;
	e->fd = fd;
	if (fd < 0)
		return 0;
	return sd_event_add_io(event, &e->source, fd, EPOLLIN, on_connect, e);
}

void events_close(struct events *e)
{
	for (size_t i = 0; i < EVENTS_CLIENTS; i++)
		drop(&e->clients[i]);
	e->source = sd_event_source_disable_unref(e->source);
}

void events_ask(struct events *e, const char *what, const char *rp)
{
	size_t n = snprintf(e->pending, sizeof(e->pending), "%s\n", what);

	for (; rp && *rp && n < sizeof(e->pending) - 1; rp++, n++)
		e->pending[n] = *rp >= 0x20 && *rp < 0x7f ? *rp : '?';
	e->pending[n] = 0;
	for (size_t i = 0; i < EVENTS_CLIENTS; i++)
		e->clients[i].told = false;
	events_remind(e);
}

void events_remind(struct events *e)
{
	if (!e->pending[0])
		return;
	for (size_t i = 0; i < EVENTS_CLIENTS; i++)
		if (at_the_machine(&e->clients[i]) && !e->clients[i].told)
			tell(&e->clients[i]);
}

void events_wrong(struct events *e)
{
	for (size_t i = 0; i < EVENTS_CLIENTS; i++)
		if (e->pending[0] && e->clients[i].told &&
		    at_the_machine(&e->clients[i]))
			send_to(&e->clients[i], "wrong\n");
}

void events_end(struct events *e)
{
	e->pending[0] = 0;
	for (size_t i = 0; i < EVENTS_CLIENTS; i++) {
		struct events_client *c = &e->clients[i];

		if (c->source && c->told) {
			c->told = false;
			send_to(c, "end\n");
		}
	}
}
