#include "session.h"

#include <stdlib.h>
#include <string.h>
#include <systemd/sd-login.h>

bool session_active_user(uid_t *uid)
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
