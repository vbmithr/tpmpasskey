/* Tells the active user's helper what is being asked, over a SOCK_SEQPACKET
 * socket. One way: nothing a client sends is read for meaning, and the daemon
 * never waits for one.
 *
 * Messages, one per packet:
 *   "register\n<rp>"  "signin\n<rp>"  "select\n"   a finger is wanted
 *   "wrong\n"                                      that one did not match
 *   "end\n"                                        no longer wanted
 */
#ifndef FIDOD_EVENTS_H
#define FIDOD_EVENTS_H

#include <systemd/sd-event.h>

#define EVENTS_CLIENTS 8
#define EVENTS_MAX 300

struct events {
	int fd; /* listening; -1: no socket, nothing is sent */
	sd_event *event;
	sd_event_source *source;
	struct events_client {
		struct events *events;
		sd_event_source *source; /* NULL: free slot */
		int fd;
		uid_t uid;
	} clients[EVENTS_CLIENTS];
	char pending[EVENTS_MAX]; /* repeated to a helper that connects late */
};

/* Takes a listening socket, or -1. 0 or -errno. */
int events_init(struct events *e, sd_event *event, int fd);
void events_close(struct events *e);

/* rp may be NULL; bytes outside printable ASCII are replaced. */
void events_ask(struct events *e, const char *what, const char *rp);
void events_wrong(struct events *e);
void events_end(struct events *e);

#endif
