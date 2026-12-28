// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a VLAN of a single-active Ethernet segment may be open at its port, and
 * what closes the port when zebra does not live any more, decided without I/O.
 *
 * bgpd says for how long a neighbor is certain to hold this node
 * (lib/evpn_lease_file.h). zebra looks at that sign, and no VLAN of a
 * single-active segment is open beside it.
 *
 * zebra closes the ports before it ends. For a zebra that is killed or stands
 * there is a file with the commands for tc that close them. The stop script runs
 * it. So a port opens only when the file with it is in place, and the file is
 * there as long as one of its ports is not known to be closed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_LEASE_FSM_H
#define _ZEBRA_EVPN_LEASE_FSM_H

#include <zebra.h>

#include "lib/evpn_lease.h"
#include "lib/if.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the sign ---- */

struct zevpn_lease {
	/* this node has a single-active segment. Else nothing is looked at */
	bool wanted;
	/* zebra ends: nothing opens any more */
	bool ends;
	/* what the last look said */
	enum evpn_lease_answer answer;
};

enum zevpn_lease_event_kind {
	/* the first single-active segment is here, or the last one is gone */
	ZEVPN_LEASE_WANTED,
	ZEVPN_LEASE_UNWANTED,
	/* evpn_lease_reader_ask() has answered */
	ZEVPN_LEASE_LOOKED,
	ZEVPN_LEASE_ENDS,
};

struct zevpn_lease_event {
	enum zevpn_lease_event_kind kind;
	/* LOOKED: HOLDS until then, and the time of the look, in ms */
	enum evpn_lease_answer answer;
	uint64_t until;
	uint64_t now;
};

struct zevpn_lease_todo {
	/* what may be open is another answer now: the filters are decided anew */
	bool moved;
	/*
	 * The words of all single-active segments count no more, and each segment
	 * gets a new number, before a word is taken
	 */
	bool forget;
	/* the next look is in so many ms, 0: at once. Without look there is none */
	bool look;
	unsigned int wait;
};

extern void zevpn_lease_step(struct zevpn_lease *lease, const struct zevpn_lease_event *event,
			     struct zevpn_lease_todo *todo);

/* A word "open" of a single-active segment counts. */
extern bool zevpn_lease_holds(const struct zevpn_lease *lease);

/* ---- the file that closes the ports of a dead zebra ---- */

/* In the run directory. tools/frrcommon.sh reads it under this name. */
#define ZEVPN_CLOSING_FILE "evpn-closed.tc"

struct zevpn_closing_dev {
	/* IFINDEX_INTERNAL: there is no such device, and nothing is open there */
	ifindex_t ifindex;
	const char *name;
};

struct zevpn_closing_port {
	/* which device it is. Behind the end of zebra the name can be that of another one */
	ifindex_t ifindex;
	char name[IFNAMSIZ];
	/* it has a single-active segment. Else its rows are left from before */
	bool wanted;
	/* the last pass saw it closed, or without any row of a closed port */
	bool closed;
	/* the file that is in place names it */
	bool in_file;
};

struct zevpn_closing {
	/* a darr by index */
	struct zevpn_closing_port *ports;
	/*
	 * An earlier zebra can have left a file, and it was not read yet. Its ports can be open
	 * and nobody else names them, so it stays as it is, and no VLAN opens
	 */
	bool unread;
	/* there is a file */
	bool file;
	/*
	 * It names a port that is not one of ports any more or has another name now, or it
	 * is of the zebra before. For each port that it names it closes the right one still
	 */
	bool outdated;
	/* zebra ends */
	bool ends;
	/* and goes on with that behind what waits in front of it in the loop */
	bool due;
	/* the last read, write or delete failed with it, 0: it did not */
	int error;
};

enum zevpn_closing_todo {
	ZEVPN_CLOSING_NOTHING,
	/* the file that is there, for zevpn_closing_found() */
	ZEVPN_CLOSING_READ,
	/* zevpn_closing_text() to the place of the file, in one move */
	ZEVPN_CLOSING_WRITE,
	ZEVPN_CLOSING_DELETE,
};

/* zebra starts. The file is read first. */
extern void zevpn_closing_init(struct zevpn_closing *closing);

/*
 * The file that zebra finds, NULL: there is none. Its ports stay in the file until they
 * are seen closed: an earlier zebra may have left them open. False: that is no whole
 * file of zebra, it can have ports that nobody knows. It counts as unread then.
 */
extern bool zevpn_closing_found(struct zevpn_closing *closing, const char *text);

/* The ports of single-active segments as they are now, all of them. */
extern void zevpn_closing_want(struct zevpn_closing *closing, const struct zevpn_closing_dev *devs,
			       unsigned int count);

/*
 * What a pass that has ended saw of a port of closing->ports. closed: no VLAN is
 * open there and none is asked for. Of one without a single-active segment: it has
 * no row of a closed port, or there is no such device.
 */
extern void zevpn_closing_saw(struct zevpn_closing *closing, ifindex_t ifindex, bool closed);

extern void zevpn_closing_end(struct zevpn_closing *closing);

/* Behind each of the ones above. */
extern enum zevpn_closing_todo zevpn_closing_next(const struct zevpn_closing *closing);
/* What zevpn_closing_next() said was tried. error: 0, or the errno */
extern void zevpn_closing_done(struct zevpn_closing *closing, enum zevpn_closing_todo what,
			       int error);

/* A VLAN may open at the port, for the sake of the file. */
extern bool zevpn_closing_covers(const struct zevpn_closing *closing, ifindex_t ifindex);
/*
 * zebra ends, and nobody but the file knows of the port yet: it has no segment. zebra shuts
 * it as the one of a segment, for as long as the configuration is not here to say more.
 */
extern bool zevpn_closing_shuts(const struct zevpn_closing *closing, ifindex_t ifindex);
/* zebra ends and has closed all of them, but for those of a file that it cannot read. */
extern bool zevpn_closing_over(const struct zevpn_closing *closing);
/* Behind a pass. True: zebra asks zevpn_closing_goes() as the next thing in the loop. */
extern bool zevpn_closing_due(struct zevpn_closing *closing);
/*
 * Whether zebra goes on with its end. A segment can have come to a port since the pass:
 * then it waits for another one.
 */
extern bool zevpn_closing_goes(struct zevpn_closing *closing);

/*
 * tc reads the name as one word. A port with another name cannot be in the file and
 * opens never.
 */
extern bool zevpn_closing_name_fits(const char *name);

/*
 * The file: for tc -batch -force, a darr the caller frees. For each port the drops
 * of a closed one first, then the accepts go. Some commands fail where nothing is
 * wrong: the qdisc is there already, or there is no accept.
 *
 * The stop script reads the remarks. It finds each port by its index and gives tc the
 * name of now. Of zebra there is the number and when it began, in ticks since the boot:
 * a process with the number and another time is not zebra. began 0: nobody knows the time,
 * and the file says nothing of the process.
 */
extern char *zevpn_closing_text(const struct zevpn_closing *closing, pid_t pid, uint64_t began);

extern void zevpn_closing_fini(struct zevpn_closing *closing);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_LEASE_FSM_H */
