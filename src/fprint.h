/* Ask fprintd whether the user at the machine touches the reader. Never blocks:
 * it runs on the sd-event loop. */
#ifndef FIDOD_FPRINT_H
#define FIDOD_FPRINT_H

#include <stdbool.h>
#include <systemd/sd-event.h>

struct fprint;

/* match: an enrolled finger of the active user. !match: too many wrong ones.
 * Anything else (reader busy, nobody logged in, fprintd gone) is retried until
 * fprint_stop(). */
typedef void (*fprint_done)(void *ctx, bool match);

/* NULL on lack of memory. */
struct fprint *fprint_start(sd_event *event, fprint_done done, void *ctx);
/* Abort and free the reader. May be called from done; NULL is fine. */
void fprint_stop(struct fprint *f);

#endif
