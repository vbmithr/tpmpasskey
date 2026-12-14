/* A virtual FIDO HID device on an open /dev/uhid descriptor. */
#ifndef TPMPASSKEY_UHID_H
#define TPMPASSKEY_UHID_H

#include <stdint.h>

#include "ctaphid.h"

int uhid_create(int fd);
int uhid_send(int fd, const uint8_t report[CTAPHID_REPORT]);
/* Handle one kernel event. Returns 1 and fills report for an output report,
 * 0 for any other event, -errno on failure. */
int uhid_receive(int fd, uint8_t report[CTAPHID_REPORT]);

#endif
