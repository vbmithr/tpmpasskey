#include "uhid.h"

#include <errno.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <string.h>
#include <unistd.h>

/* FIDO usage page, one 64-byte input and one 64-byte output report. */
static const uint8_t descriptor[] = {
	0x06, 0xd0, 0xf1, /* usage page: FIDO alliance */
	0x09, 0x01,	  /* usage: authenticator */
	0xa1, 0x01,	  /* application collection */
	0x09, 0x20,	  /*   usage: input data */
	0x15, 0x00,	  /*   logical minimum 0 */
	0x26, 0xff, 0x00, /*   logical maximum 255 */
	0x75, 0x08,	  /*   report size 8 */
	0x95, 0x40,	  /*   report count 64 */
	0x81, 0x02,	  /*   input */
	0x09, 0x21,	  /*   usage: output data */
	0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
	0x91, 0x02, /*   output */
	0xc0,
};

/* pid.codes test identifier. */
#define VENDOR 0x1209
#define PRODUCT 0x0001

static int write_event(int fd, const struct uhid_event *ev)
{
	ssize_t n = write(fd, ev, sizeof(*ev));

	if (n < 0)
		return -errno;
	return n == sizeof(*ev) ? 0 : -EIO;
}

int uhid_create(int fd)
{
	struct uhid_event ev = {.type = UHID_CREATE2};

	strcpy((char *)ev.u.create2.name, "tpmpasskey");
	ev.u.create2.bus = BUS_USB;
	ev.u.create2.vendor = VENDOR;
	ev.u.create2.product = PRODUCT;
	ev.u.create2.rd_size = sizeof(descriptor);
	memcpy(ev.u.create2.rd_data, descriptor, sizeof(descriptor));
	return write_event(fd, &ev);
}

int uhid_send(int fd, const uint8_t report[CTAPHID_REPORT])
{
	struct uhid_event ev = {.type = UHID_INPUT2};

	ev.u.input2.size = CTAPHID_REPORT;
	memcpy(ev.u.input2.data, report, CTAPHID_REPORT);
	return write_event(fd, &ev);
}

/* The host asks for reports we do not have: say so, or it waits for seconds. */
static int refuse(int fd, const struct uhid_event *ev)
{
	struct uhid_event out = {0};

	if (ev->type == UHID_GET_REPORT) {
		out.type = UHID_GET_REPORT_REPLY;
		out.u.get_report_reply.id = ev->u.get_report.id;
		out.u.get_report_reply.err = EIO;
	} else {
		out.type = UHID_SET_REPORT_REPLY;
		out.u.set_report_reply.id = ev->u.set_report.id;
		out.u.set_report_reply.err = EIO;
	}
	return write_event(fd, &out);
}

int uhid_receive(int fd, uint8_t report[CTAPHID_REPORT])
{
	struct uhid_event ev = {0};
	const uint8_t *data;
	size_t size;
	ssize_t n;

	n = read(fd, &ev, sizeof(ev));
	if (n < 0)
		return errno == EAGAIN || errno == EINTR ? 0 : -errno;
	if (n == 0)
		return -EIO;
	switch (ev.type) {
	case UHID_GET_REPORT:
	case UHID_SET_REPORT:
		return refuse(fd, &ev);
	case UHID_OUTPUT:
		break;
	default:
		return 0;
	}
	data = ev.u.output.data;
	size = ev.u.output.size;
	/* Writes through hidraw start with the report number, which is 0. */
	if (size == CTAPHID_REPORT + 1) {
		data++;
		size--;
	}
	if (size != CTAPHID_REPORT)
		return 0;
	memcpy(report, data, CTAPHID_REPORT);
	return 1;
}
