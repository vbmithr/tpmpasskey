/* Who is at the machine. */
#ifndef TPMPASSKEY_SESSION_H
#define TPMPASSKEY_SESSION_H

#include <stdbool.h>
#include <sys/types.h>

/* The user of the active local session on seat0; the greeter does not count.
 * False if there is none. */
bool session_active_user(uid_t *uid);

#endif
