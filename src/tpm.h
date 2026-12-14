/* The backend of the daemon: ES256 keys held by the TPM.
 *
 * Nothing is written to the TPM. Keys are children of a primary key that the
 * TPM derives again from its seed, and leave it encrypted, inside the
 * credential id:
 *
 *   version(1) || mac(32) || x(32) || y(32) || TPM2B_PRIVATE
 *
 * The mac, over the rest and the rp hash, tells our ids from others without
 * asking the TPM. Using a key needs an authorisation value derived from the
 * installation secret and the rp hash: the id alone is useless to anything
 * else that can open the TPM. */
#ifndef TPMPASSKEY_TPM_H
#define TPMPASSKEY_TPM_H

#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#include "store.h"

struct tpm {
	const char *tcti_conf;
	TSS2_TCTI_CONTEXT *tcti;
	ESYS_CONTEXT *esys;
	ESYS_TR primary;
	uint8_t secret[32];
	struct store *store;
};

/* tcti_conf NULL: /dev/tpmrm0. 0 or -1, with the reason on stderr. */
int tpm_open(struct tpm *t, const char *tcti_conf, struct store *store);
void tpm_close(struct tpm *t);

extern const struct ctap2_backend tpm_backend; /* ctx: an open struct tpm */

#endif
