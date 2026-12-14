/* Ask fprintd whether the user at the machine touches the reader. Never blocks:
 * it runs on the sd-event loop. */
#ifndef TPMPASSKEY_FPRINT_H
#define TPMPASSKEY_FPRINT_H

#include <systemd/sd-event.h>

struct fprint;

enum fprint_event {
	FPRINT_SCANNING, /* waiting for a finger, maybe another user's now */
	FPRINT_MATCH,  /* an enrolled finger of the active user */
	FPRINT_WRONG,  /* not one; the scan goes on */
	FPRINT_FAILED, /* too many wrong ones */
};

/* Anything else (reader busy, nobody logged in, fprintd gone) is retried until
 * fprint_stop(). */
typedef void (*fprint_cb)(void *ctx, enum fprint_event what);

/* NULL on lack of memory. */
struct fprint *fprint_start(sd_event *event, fprint_cb done, void *ctx);
/* Abort and free the reader. May be called from done; NULL is fine. */
void fprint_stop(struct fprint *f);

#endif
