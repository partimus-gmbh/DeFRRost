// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a VLAN of a single-active Ethernet segment may be open at its port, and
 * what closes the port when zebra does not live any more, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/evpn_lease_file.h"

#include "zebra/zebra_evpn_lease_fsm.h"
#include "zebra/zebra_tc_ident.h"

/* ---- the sign ---- */

bool zevpn_lease_holds(const struct zevpn_lease *lease)
{
	return lease->wanted && !lease->ends && lease->answer == EVPN_LEASE_HOLDS;
}

static void lease_looked(struct zevpn_lease *lease, const struct zevpn_lease_event *event,
			 struct zevpn_lease_todo *todo)
{
	if (!lease->wanted || lease->ends)
		return;
	lease->answer = event->answer;
	todo->forget = event->answer == EVPN_LEASE_BROKEN;
	todo->look = true;
	todo->wait = EVPN_LEASE_LOOK_MS;
	if (event->answer == EVPN_LEASE_HOLDS && event->until - event->now < todo->wait)
		todo->wait = event->until - event->now;
}

void zevpn_lease_step(struct zevpn_lease *lease, const struct zevpn_lease_event *event,
		      struct zevpn_lease_todo *todo)
{
	const bool held = zevpn_lease_holds(lease);

	memset(todo, 0, sizeof(*todo));
	switch (event->kind) {
	case ZEVPN_LEASE_WANTED:
		/* the look is at once, and no VLAN opens before it */
		if (!lease->wanted) {
			lease->answer = EVPN_LEASE_WAITS;
			todo->look = !lease->ends;
		}
		lease->wanted = true;
		break;
	case ZEVPN_LEASE_UNWANTED:
		lease->wanted = false;
		break;
	case ZEVPN_LEASE_LOOKED:
		lease_looked(lease, event, todo);
		break;
	case ZEVPN_LEASE_ENDS:
		lease->ends = true;
		break;
	}
	todo->moved = zevpn_lease_holds(lease) != held;
}

/* ---- the file that closes the ports of a dead zebra ---- */

#define CLOSING_HEAD	"# zebra: closes the ports of single-active Ethernet segments\n"
#define CLOSING_PROCESS "# process "
#define CLOSING_PORT	"# port "
/* without it the file is not whole */
#define CLOSING_TAIL "# end\n"

/* Its place in the darr, or where it belongs: *has says which */
static unsigned int closing_at(const struct zevpn_closing *closing, ifindex_t ifindex, bool *has)
{
	unsigned int at;

	*has = false;
	darr_foreach_i (closing->ports, at) {
		*has = closing->ports[at].ifindex == ifindex;
		if (closing->ports[at].ifindex >= ifindex)
			break;
	}
	return at;
}

static struct zevpn_closing_port *closing_find(const struct zevpn_closing *closing,
					       ifindex_t ifindex)
{
	bool has;
	unsigned int at = closing_at(closing, ifindex, &has);

	return has ? &closing->ports[at] : NULL;
}

static struct zevpn_closing_port *closing_get(struct zevpn_closing *closing, ifindex_t ifindex,
					      const char *name)
{
	bool has;
	unsigned int at = closing_at(closing, ifindex, &has);
	const struct zevpn_closing_port fresh = { .ifindex = ifindex };

	if (!has) {
		*darr_insert(closing->ports, at) = fresh;
		strlcpy(closing->ports[at].name, name, sizeof(closing->ports[at].name));
	}
	return &closing->ports[at];
}

/* What is left from before goes once it is closed. */
static void closing_tidy(struct zevpn_closing *closing)
{
	unsigned int i = 0;

	while (i < darr_len(closing->ports)) {
		const struct zevpn_closing_port *port = &closing->ports[i];

		/* nothing opened there without the file */
		if (port->wanted || (port->in_file && !port->closed)) {
			i++;
			continue;
		}
		closing->outdated |= port->in_file;
		darr_remove(closing->ports, i);
	}
}

bool zevpn_closing_name_fits(const char *name)
{
	if (!*name || strlen(name) >= IFNAMSIZ)
		return false;
	for (; *name; name++)
		if (!isgraph((unsigned char)*name) || strchr("#\"'\\", *name))
			return false;
	return true;
}

void zevpn_closing_init(struct zevpn_closing *closing)
{
	closing->unread = true;
}

/*
 * The index and the name in the next line of *text that names a port, *text is behind it then.
 * False: none is. IFINDEX_INTERNAL: the line has no index
 */
static bool closing_next_port(const char **text, ifindex_t *ifindex, char name[IFNAMSIZ])
{
	const size_t mark = strlen(CLOSING_PORT);

	while (**text) {
		const char *line = *text;
		const char *end = line + strcspn(line, "\n");
		unsigned long number = 0;
		char *behind;

		*text = end + !!*end;
		if (strncmp(line, CLOSING_PORT, mark))
			continue;
		line += mark;
		if (isdigit((unsigned char)*line)) {
			number = strtoul(line, &behind, 10);
			line = *behind == ' ' ? behind + 1 : end;
		}
		*ifindex = number <= INT_MAX ? (ifindex_t)number : IFINDEX_INTERNAL;
		/* one that is too long is no name either */
		snprintfrr(name, IFNAMSIZ, "%.*s", end - line < IFNAMSIZ ? (int)(end - line) : 0,
			   line);
		return true;
	}
	return false;
}

static bool closing_whole(const char *text)
{
	const size_t len = strlen(text), tail = strlen(CLOSING_TAIL);
	char name[IFNAMSIZ];
	ifindex_t ifindex;

	if (strncmp(text, CLOSING_HEAD, strlen(CLOSING_HEAD)) || len < tail ||
	    strcmp(text + len - tail, CLOSING_TAIL))
		return false;
	while (closing_next_port(&text, &ifindex, name))
		if (ifindex == IFINDEX_INTERNAL || !zevpn_closing_name_fits(name))
			return false;
	return true;
}

bool zevpn_closing_found(struct zevpn_closing *closing, const char *text)
{
	char name[IFNAMSIZ];
	ifindex_t ifindex;

	if (text && !closing_whole(text))
		return false;
	closing->unread = false;
	closing->error = 0;
	closing->file = text != NULL;
	while (text && closing_next_port(&text, &ifindex, name))
		closing_get(closing, ifindex, name)->in_file = true;
	/* it names the process of the zebra before */
	closing->outdated = closing->file;
	return true;
}

static bool closing_dev_fits(const struct zevpn_closing_dev *dev)
{
	return dev->ifindex != IFINDEX_INTERNAL && zevpn_closing_name_fits(dev->name);
}

void zevpn_closing_want(struct zevpn_closing *closing, const struct zevpn_closing_dev *devs,
			unsigned int count)
{
	struct zevpn_closing_port *port;

	darr_foreach_p (closing->ports, port) {
		bool wanted = false;

		for (unsigned int i = 0; i < count && !wanted; i++)
			wanted = devs[i].ifindex == port->ifindex && closing_dev_fits(&devs[i]);
		/* what was seen of it was seen of a port with another segment */
		if (port->wanted != wanted)
			port->closed = false;
		port->wanted = wanted;
	}
	for (unsigned int i = 0; i < count; i++) {
		if (!closing_dev_fits(&devs[i]))
			continue;
		port = closing_get(closing, devs[i].ifindex, devs[i].name);
		port->wanted = true;
		if (strcmp(port->name, devs[i].name)) {
			strlcpy(port->name, devs[i].name, sizeof(port->name));
			closing->outdated |= port->in_file;
		}
	}
	closing_tidy(closing);
}

void zevpn_closing_saw(struct zevpn_closing *closing, ifindex_t ifindex, bool closed)
{
	struct zevpn_closing_port *port = closing_find(closing, ifindex);

	if (!port)
		return;
	port->closed = closed;
	closing_tidy(closing);
}

void zevpn_closing_end(struct zevpn_closing *closing)
{
	struct zevpn_closing_port *port;

	closing->ends = true;
	/* only a pass from now on counts */
	darr_foreach_p (closing->ports, port)
		port->closed = false;
}

bool zevpn_closing_shuts(const struct zevpn_closing *closing, ifindex_t ifindex)
{
	const struct zevpn_closing_port *port = closing_find(closing, ifindex);

	return port && closing->ends && !port->wanted;
}

bool zevpn_closing_over(const struct zevpn_closing *closing)
{
	const struct zevpn_closing_port *port;

	if (!closing->ends)
		return false;
	darr_foreach_p (closing->ports, port)
		if (!port->closed)
			return false;
	return true;
}

bool zevpn_closing_due(struct zevpn_closing *closing)
{
	if (closing->due || !zevpn_closing_over(closing))
		return false;
	closing->due = true;
	return true;
}

bool zevpn_closing_goes(struct zevpn_closing *closing)
{
	closing->due = false;
	return zevpn_closing_over(closing);
}

enum zevpn_closing_todo zevpn_closing_next(const struct zevpn_closing *closing)
{
	const struct zevpn_closing_port *port;

	if (closing->unread)
		return ZEVPN_CLOSING_READ;
	if (!darr_len(closing->ports) || zevpn_closing_over(closing))
		return closing->file ? ZEVPN_CLOSING_DELETE : ZEVPN_CLOSING_NOTHING;
	if (closing->outdated)
		return ZEVPN_CLOSING_WRITE;
	darr_foreach_p (closing->ports, port)
		if (!port->in_file)
			return ZEVPN_CLOSING_WRITE;
	return ZEVPN_CLOSING_NOTHING;
}

void zevpn_closing_done(struct zevpn_closing *closing, enum zevpn_closing_todo what, int error)
{
	struct zevpn_closing_port *port;

	closing->error = error;
	if (error || what == ZEVPN_CLOSING_NOTHING || what == ZEVPN_CLOSING_READ)
		return;
	closing->file = what == ZEVPN_CLOSING_WRITE;
	closing->outdated = false;
	darr_foreach_p (closing->ports, port)
		port->in_file = closing->file;
}

bool zevpn_closing_covers(const struct zevpn_closing *closing, ifindex_t ifindex)
{
	const struct zevpn_closing_port *port = closing_find(closing, ifindex);

	return port && port->wanted && port->in_file && !closing->ends;
}

/* ---- its text ---- */

static const char *closing_hook(enum tc_filter_parent hook)
{
	return hook == TC_FILTER_PARENT_CLSACT_INGRESS ? "ingress" : "egress";
}

static const char *closing_protocol(uint16_t protocol)
{
	return protocol == ETH_P_8021Q ? "802.1Q" : "all";
}

static void closing_put(char **text, const char *name, enum zebra_tc_row row,
			enum tc_filter_parent hook)
{
	struct zebra_tc_own own;

	if (!zebra_tc_own_make(&own, row, hook, 0, NULL))
		return;
	darr_in_strcatf(*text,
			"filter replace dev %s %s chain %u protocol %s pref %u handle 0x%x flower action drop\n",
			name, closing_hook(hook), own.key.chain,
			closing_protocol(own.key.protocol), own.key.pref, own.key.handle);
}

/* All accepts of the hook have one preference and protocol of their own. */
static void closing_del(char **text, const char *name, enum tc_filter_parent hook)
{
	struct zebra_tc_own own;

	if (!zebra_tc_own_make_vlan(&own, ZEBRA_TC_ROW_ACCEPT, hook, 1))
		return;
	darr_in_strcatf(*text, "filter del dev %s %s chain %u protocol %s pref %u\n", name,
			closing_hook(hook), own.key.chain, closing_protocol(own.key.protocol),
			own.key.pref);
}

char *zevpn_closing_text(const struct zevpn_closing *closing, pid_t pid, uint64_t began)
{
	static const enum tc_filter_parent hooks[] = {
		TC_FILTER_PARENT_CLSACT_INGRESS,
		TC_FILTER_PARENT_CLSACT_EGRESS,
	};
	const struct zevpn_closing_port *port;
	char *text = NULL;

	darr_in_strcat(text, CLOSING_HEAD);
	if (began)
		darr_in_strcatf(text, CLOSING_PROCESS "%d %" PRIu64 "\n", (int)pid, began);
	darr_foreach_p (closing->ports, port) {
		darr_in_strcatf(text, CLOSING_PORT "%d %s\n", port->ifindex, port->name);
		darr_in_strcatf(text, "qdisc add dev %s clsact\n", port->name);
		for (unsigned int i = 0; i < array_size(hooks); i++) {
			closing_put(&text, port->name, ZEBRA_TC_ROW_TAGGED_DROP, hooks[i]);
			closing_put(&text, port->name, ZEBRA_TC_ROW_ALL_DROP, hooks[i]);
		}
		for (unsigned int i = 0; i < array_size(hooks); i++)
			closing_del(&text, port->name, hooks[i]);
	}
	darr_in_strcat(text, CLOSING_TAIL);
	return text;
}

void zevpn_closing_fini(struct zevpn_closing *closing)
{
	darr_free(closing->ports);
}
