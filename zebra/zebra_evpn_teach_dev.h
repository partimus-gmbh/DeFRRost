// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The pair of devices that the frames for the switches below segments go through:
 * the kernel's half
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_TEACH_DEV_H
#define _ZEBRA_EVPN_TEACH_DEV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The shortest frame of Ethernet, without its checksum */
#define ZEVPN_TEACH_FRAME 60

struct zevpn_teach_frame {
	uint8_t data[ZEVPN_TEACH_FRAME];
};

/*
 * A pass of the loop of the segments' filters has ended, or the pause behind a failure is
 * over. wanted: there is a segment whose VLANs have a forwarder each. settled: zebra knows
 * its configuration, so that a pair that is not wanted can go.
 */
extern void zevpn_teach_dev_pass(bool wanted, bool settled);
/* zebra ends in order */
extern void zevpn_teach_dev_end(void);

/*
 * The pair can be used: a number that is another one whenever its filters were made anew,
 * so that each port needs its own again. 0: it can not.
 */
extern uint32_t zevpn_teach_dev_ready(void);
/* When it is worth to look again, monotonic ms. 0: nothing has failed */
extern int64_t zevpn_teach_dev_again(void);
/* Why it can not be used */
extern const char *zevpn_teach_dev_reason(char *buf, size_t size);

/* The MAC of the end that is sent into. It never moves */
extern const struct ethaddr *zevpn_teach_dev_mac(void);

enum zevpn_teach_port {
	/* what is sent for the port leaves by it */
	ZEVPN_TEACH_PORT_READY,
	/* it has no filter: the pair was looked at again, see ready() */
	ZEVPN_TEACH_PORT_PAIR,
	/* the kernel has no such device */
	ZEVPN_TEACH_PORT_GONE,
};
extern enum zevpn_teach_port zevpn_teach_dev_port(ifindex_t port);
extern void zevpn_teach_dev_port_gone(ifindex_t port);

/*
 * How many of the frames went out by the port, through its own filters. Fewer than count:
 * the socket is full, or the pair is gone and was looked at again.
 */
extern unsigned int zevpn_teach_dev_send(ifindex_t port, const struct zevpn_teach_frame *frames,
					 unsigned int count);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_TEACH_DEV_H */
