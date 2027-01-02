// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a host's address in bgpd's queue to zebra
 * (bgpd/bgp_zebra_slot.h), where zebra and bgpd hear of each other late.
 *
 * An address is run through every sequence of STEPS events: two peers' routes
 * that come, move on and go, the host heard and gone at a port of this node,
 * and each of these alone: bgpd reads a message of zebra, bgpd serves its
 * queue, zebra reads what bgpd sent. The variants say whose route is one of
 * the segment of this node's port (a sync route), a proxy one or a static one,
 * and which MAC the address has with whom.
 *
 * bgpd's selection is a model of bgp_path_info_cmp() for a host and of
 * evpn_route_select_install() and what follows it, zebra a model of
 * zebra_evpn_rcv.c and of its neighbors. After each sequence everything is
 * read and served and the hold timer of the segment's hosts has run out: both
 * have to say the same of the address then, and zebra keeps no route that
 * bgpd has not selected.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_zebra_slot.h"

#define STEPS 6

enum event_kind {
	E_ONE_COMES,
	E_ONE_MOVES_ON,
	E_ONE_GOES,
	E_TWO_COMES,
	E_TWO_GOES,
	E_HOST_HEARD,
	E_HOST_GONE,
	E_BGPD_READS,
	E_BGPD_SERVES,
	E_ZEBRA_READS,
	E_COUNT
};

static const char *const event_names[E_COUNT] = {
	[E_ONE_COMES] = "peer 1 comes",	 [E_ONE_MOVES_ON] = "peer 1 with a higher sequence",
	[E_ONE_GOES] = "peer 1 goes",	 [E_TWO_COMES] = "peer 2 comes",
	[E_TWO_GOES] = "peer 2 goes",	 [E_HOST_HEARD] = "host heard",
	[E_HOST_GONE] = "host gone",	 [E_BGPD_READS] = "bgpd reads",
	[E_BGPD_SERVES] = "bgpd serves", [E_ZEBRA_READS] = "zebra reads",
};

enum who { PEER_1, PEER_2, OWN };

static const char *const who_names[] = { "peer 1", "peer 2", "this node" };

/* What the route of a peer, or the host of this node, is. */
struct kind {
	char mac;
	/* on the segment that this node has too */
	bool es;
	bool proxy;
	bool sticky;
};

struct variant {
	const char *name;
	struct kind kind[3];
	bool own_wins_tie;
	/*
	 * zebra does not sync a peer's static route of the segment: a host of
	 * this node keeps its row there, without a route
	 */
	bool own_row_stays;
};

static const struct variant variants[] = {
	{ "routes of other segments", { { 'a' }, { 'a' }, { 'a' } } },
	{ "routes of other segments, this node wins a tie", { { 'a' }, { 'a' }, { 'a' } }, true },
	{ "routes of other segments, three MACs", { { 'a' }, { 'b' }, { 'c' } } },
	{ "a sync route", { { 'a', true }, { 'a' }, { 'a', true } } },
	{ "a sync route, the other peer has another MAC",
	  { { 'a', true }, { 'b' }, { 'a', true } } },
	{ "a sync route of another MAC", { { 'b', true }, { 'a' }, { 'a', true } } },
	{ "a proxy route", { { 'a', true, true }, { 'a' }, { 'a', true } } },
	{ "a proxy route and an active one",
	  { { 'a', true, true }, { 'a', true }, { 'a', true } } },
	{ "two sync routes with two MACs", { { 'a', true }, { 'b', true }, { 'a', true } } },
	{ "a sync route, the host at a port of no segment", { { 'a', true }, { 'b' }, { 'a' } } },
	{ "a static route", { { 'a', false, false, true }, { 'b' }, { 'a' } } },
	{ "a static route and a sync one",
	  { { 'b', false, false, true }, { 'a', true }, { 'a', true } } },
	{ "a static route and a static host",
	  { { 'a', false, false, true }, { 'b' }, { 'a', false, false, true } } },
	{ "a static route of the segment",
	  { { 'a', true, false, true }, { 'b' }, { 'a', true } },
	  false,
	  true },
};

static const struct variant *v;

struct path {
	enum who who;
	struct kind kind;
	uint32_t seq;
	/* this node's: a peer of the segment has the host too, with this */
	bool sync;
	bool sync_proxy;
	bool sync_sticky;
	uint32_t sync_seq;
};

/* A message of bgpd: a route, or the withdraw of a MAC. Of zebra: its row. */
struct message {
	bool add;
	struct path path;
	bool is_sync;
};

/* What zebra makes of a route. */
enum made { NONE, REMOTE, SYNC };

#define NO_PATH -1
#define MANY	64

static struct {
	/* bgpd: every path there was, those there are, the best one, the slot */
	struct path paths[MANY];
	int count;
	int has[3];
	int best;
	struct bgp_zebra_slot slot;
	int slot_path;
	int first_path;
	char told_mac;
	/* zebra: the route it keeps for bgpd, what is installed of it, its row */
	bool kept;
	struct message route;
	enum made applied;
	bool row;
	bool local;
	bool on_segment;
	bool heard;
	bool peer_active;
	bool peer_proxy;
	char mac;
	uint32_t seq;
	/* what the two have not read yet */
	struct message to_bgpd[MANY];
	int to_bgpd_read, to_bgpd_count;
	struct message to_zebra[MANY];
	int to_zebra_read, to_zebra_count;
} now;

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += !ok;
}

/* zebra */

static bool row_ready(void)
{
	return now.row && now.local && (now.heard || now.peer_active);
}

static void row_send(bool add)
{
	struct message *m = &now.to_bgpd[now.to_bgpd_count++];

	assert(now.to_bgpd_count < MANY);
	*m = (struct message){ .add = add };
	m->path.who = OWN;
	m->path.kind = v->kind[OWN];
	m->path.kind.es = now.on_segment;
	m->path.kind.mac = now.mac;
	m->path.kind.proxy = !now.heard;
	m->path.kind.sticky = now.heard && v->kind[OWN].sticky;
	m->path.seq = now.seq;
}

static void row_uninstall(char mac)
{
	if (!now.row || now.mac != mac)
		return;
	if (!now.local)
		now.row = false;
	/* a peer-active flag stays for the hold time */
	now.peer_proxy = false;
}

static bool row_refuses(const struct message *m)
{
	return row_ready() && m->path.seq < now.seq;
}

static void row_install_remote(const struct message *m)
{
	if (now.row && now.local) {
		/* a peer's static address goes before a host, a static one too */
		if (!m->path.kind.sticky && row_refuses(m))
			return;
		if (row_ready())
			row_send(false);
	}
	now.row = true;
	now.local = now.heard = now.peer_active = now.peer_proxy = false;
	now.mac = m->path.kind.mac;
	now.seq = m->path.seq;
}

static void row_install_sync(const struct message *m)
{
	bool was_ready = row_ready(), inform = !now.row;
	uint32_t seq = now.row && now.local ? now.seq : 0;

	if (row_refuses(m))
		return;
	if (now.row && now.mac != m->path.kind.mac) {
		if (was_ready)
			row_send(false);
		was_ready = false;
		now.heard = false;
		seq = 0;
	}
	if (!now.row || !now.local)
		now.heard = now.peer_active = now.on_segment = false;
	now.row = now.local = true;
	now.mac = m->path.kind.mac;
	now.peer_proxy = m->path.kind.proxy;
	if (!m->path.kind.proxy)
		now.peer_active = true;
	/* the MAC goes to the port of the segment */
	inform |= m->path.seq > seq || !now.on_segment;
	now.on_segment = true;
	now.seq = MAX(seq, m->path.seq);
	if (row_ready() != was_ready || (row_ready() && inform))
		row_send(row_ready());
}

static void route_apply(char old_mac)
{
	enum made makes = REMOTE;

	/* a peer's static entry is not synced */
	if (now.route.is_sync)
		makes = now.route.path.kind.sticky ? NONE : SYNC;

	if (now.applied != NONE &&
	    (now.applied != makes || (makes == SYNC && old_mac != now.route.path.kind.mac)))
		row_uninstall(old_mac);
	now.applied = makes;
	if (makes == REMOTE)
		row_install_remote(&now.route);
	else if (makes == SYNC)
		row_install_sync(&now.route);
}

static void zebra_reads(void)
{
	const struct message *m;
	char old_mac = now.route.path.kind.mac;

	if (now.to_zebra_read == now.to_zebra_count)
		return;
	m = &now.to_zebra[now.to_zebra_read++];
	if (m->add) {
		if (!now.kept)
			now.applied = NONE;
		now.kept = true;
		now.route = *m;
		route_apply(old_mac);
	} else if (!now.kept) {
		row_uninstall(m->path.kind.mac);
	} else if (old_mac == m->path.kind.mac) {
		if (now.applied != NONE)
			row_uninstall(old_mac);
		now.kept = false;
	} else {
		row_uninstall(m->path.kind.mac);
		if (now.applied == REMOTE)
			row_install_remote(&now.route);
		else if (now.applied == SYNC)
			row_install_sync(&now.route);
	}
}

static void host_heard(void)
{
	/* a static host is configured, the kernel has nothing new of one it has */
	if (now.row && now.local && now.heard && now.mac == v->kind[OWN].mac &&
	    now.on_segment == v->kind[OWN].es)
		return;
	/* the kernel does not take a peer's static address for a host */
	if (now.row && !now.local && now.applied == REMOTE && now.route.path.kind.sticky)
		return;
	if (now.row && now.mac != v->kind[OWN].mac) {
		if (row_ready())
			row_send(false);
		now.peer_active = now.peer_proxy = false;
		now.seq++;
	} else if (now.row && !now.local) {
		now.seq++;
	} else if (!now.row) {
		now.seq = 0;
	}
	now.row = now.local = now.heard = true;
	now.mac = v->kind[OWN].mac;
	now.on_segment = v->kind[OWN].es;
	row_send(true);
}

static void host_gone(void)
{
	if (!now.row || !now.local || !now.heard)
		return;
	now.heard = false;
	row_send(now.peer_active);
	if (!now.peer_active && !now.peer_proxy)
		now.row = false;
}

static void hold_expires(void)
{
	if (!now.row || !now.local || (now.applied == SYNC && now.kept && !now.peer_proxy))
		return;
	if (now.peer_active) {
		now.peer_active = false;
		if (!now.heard)
			row_send(false);
	}
	if (!now.heard && !now.peer_proxy)
		now.row = false;
}

/* bgpd */

static const struct path *path_of(int i)
{
	return i == NO_PATH ? NULL : &now.paths[i];
}

static bool to_zebra(int i)
{
	const struct path *p = path_of(i);

	return p && (p->who != OWN || p->sync);
}

static bool same_segment(const struct path *a, const struct path *b)
{
	return a->kind.es && b->kind.es;
}

static bool wins(int one, int other)
{
	const struct path *a = path_of(one), *b = path_of(other);

	if (!b)
		return true;
	if (a->kind.sticky != b->kind.sticky)
		return a->kind.sticky;
	if (same_segment(a, b) && (a->who == OWN || b->who == OWN))
		return a->who == OWN;
	if (a->seq != b->seq)
		return a->seq > b->seq;
	if (same_segment(a, b) && a->kind.proxy != b->kind.proxy)
		return !a->kind.proxy;
	if (a->who == OWN || b->who == OWN)
		return (a->who == OWN) == v->own_wins_tie;
	return a->who < b->who;
}

static bool both_static(int one, int other)
{
	return path_of(one)->kind.sticky && path_of(other)->kind.sticky;
}

static void queue(int path, bool install)
{
	bool takes_row = install && path_of(path)->who != OWN && now.has[OWN] != NO_PATH;

	if (bgp_zebra_slot_change(&now.slot, true, install, takes_row))
		now.first_path = now.slot_path;
	now.slot_path = path;
}

static void sends(int path, bool add, char mac)
{
	const struct path *p = path_of(path);
	struct message *m = &now.to_zebra[now.to_zebra_count++];

	assert(now.to_zebra_count < MANY);
	*m = (struct message){ .add = add, .path = *p, .is_sync = p->kind.es };
	m->path.kind.mac = mac;
	if (p->who == OWN) {
		m->path.seq = p->sync_seq;
		m->path.kind.proxy = p->sync_proxy;
		m->path.kind.sticky = p->sync_sticky;
	}
	now.told_mac = add ? mac : 0;
}

static void sends_install(int path)
{
	/* evpn_zebra_install(): a local path that is no sync route any more */
	if (to_zebra(path))
		sends(path, true, path_of(path)->kind.mac);
}

static void sends_withdraw(int path)
{
	/* evpn_zebra_uninstall(): the MAC of the route zebra was told last */
	sends(path, false, now.told_mac ? now.told_mac : path_of(path)->kind.mac);
}

static void bgpd_serves(void)
{
	bool own_now = now.best != NO_PATH && path_of(now.best)->who == OWN;
	bool install = now.slot.word == BGP_ZEBRA_WORD_INSTALL;

	if (now.slot.word == BGP_ZEBRA_WORD_NONE)
		return;
	if (bgp_zebra_slot_tells_first(&now.slot, own_now) &&
	    !(install && now.first_path == now.slot_path))
		sends_install(now.first_path);
	if (install)
		sends_install(now.slot_path);
	else
		sends_withdraw(now.slot_path);
	memset(&now.slot, 0, sizeof(now.slot));
}

/* What the peers of the segment say of the host of this node. */
static bool set_sync(void)
{
	int own = now.has[OWN], best = NO_PATH;
	struct path old, *p;

	if (own == NO_PATH)
		return false;
	p = &now.paths[own];
	old = *p;
	for (int i = PEER_1; i <= PEER_2; i++)
		if (now.has[i] != NO_PATH && path_of(now.has[i])->kind.mac == p->kind.mac &&
		    same_segment(path_of(now.has[i]), p) && wins(now.has[i], best))
			best = now.has[i];
	p->sync = best != NO_PATH && path_of(best)->seq >= p->seq;
	p->sync_seq = p->sync ? path_of(best)->seq : 0;
	p->sync_proxy = p->sync && path_of(best)->kind.proxy;
	p->sync_sticky = p->sync && path_of(best)->kind.sticky;
	return p->sync != old.sync || p->sync_seq != old.sync_seq ||
	       p->sync_proxy != old.sync_proxy || p->sync_sticky != old.sync_sticky;
}

/* evpn_route_select_install(). old_sync: what the best path was before. */
static void select_best(bool changed, int gone, bool old_sync)
{
	int old = now.best, new = NO_PATH;

	for (int i = PEER_1; i <= OWN; i++)
		if (now.has[i] != NO_PATH && wins(now.has[i], new))
			new = now.has[i];
	now.best = new;
	if (new == old && !changed)
		return;
	/* one that goes is there until the selection ends */
	if (gone != NO_PATH && path_of(gone)->who == OWN)
		now.has[OWN] = gone;
	if (to_zebra(new)) {
		queue(new, true);
		if (path_of(new)->who != OWN && old != NO_PATH && path_of(old)->who == OWN &&
		    !both_static(old, new))
			now.has[OWN] = NO_PATH;
	} else if (old != NO_PATH && old != new && (path_of(old)->who != OWN || old_sync)) {
		queue(old, false);
	}
	if (gone != NO_PATH && path_of(gone)->who == OWN)
		now.has[OWN] = NO_PATH;
}

/* update_evpn_route() behind the change of the local path */
static void select_own(bool old_sync)
{
	int own = now.has[OWN];

	select_best(true, NO_PATH, old_sync);
	if (now.has[OWN] == NO_PATH)
		return;
	if (now.best != own) {
		if (both_static(own, now.best))
			return;
		/* the reinstall finds the local path still there */
		queue(now.best, true);
		now.has[OWN] = NO_PATH;
	} else if (old_sync && !path_of(own)->sync) {
		queue(own, false);
	}
}

static int path_add(enum who who, const struct kind *kind, uint32_t seq)
{
	assert(now.count < MANY);
	now.paths[now.count] = (struct path){ .who = who, .kind = *kind, .seq = seq };
	now.has[who] = now.count;
	return now.count++;
}

static bool own_sync(void)
{
	return now.has[OWN] != NO_PATH && path_of(now.has[OWN])->sync;
}

static void peer_changed(int gone, bool changed)
{
	bool old_sync = own_sync();

	select_best(changed, gone, old_sync);
	if (set_sync())
		select_own(old_sync);
}

static void bgpd_reads(void)
{
	const struct message *m;
	bool old_sync = own_sync();
	int own = now.has[OWN];

	if (now.to_bgpd_read == now.to_bgpd_count)
		return;
	m = &now.to_bgpd[now.to_bgpd_read++];
	if (m->add) {
		if (own == NO_PATH) {
			path_add(OWN, &m->path.kind, m->path.seq);
		} else {
			now.paths[own].kind = m->path.kind;
			now.paths[own].seq = m->path.seq;
		}
		set_sync();
		select_own(old_sync);
	} else if (own != NO_PATH) {
		bool beside = now.best != own;

		now.has[OWN] = NO_PATH;
		select_best(false, own, old_sync);
		if (beside && to_zebra(now.best))
			queue(now.best, true);
	}
}

/* the events */

static void step(enum event_kind event)
{
	enum who who = event == E_TWO_COMES || event == E_TWO_GOES ? PEER_2 : PEER_1;
	int path = now.has[who];

	switch (event) {
	case E_ONE_COMES:
	case E_TWO_COMES:
		if (path != NO_PATH)
			return;
		path_add(who, &v->kind[who], who == PEER_1 ? 1 : 2);
		peer_changed(NO_PATH, false);
		return;
	case E_ONE_MOVES_ON:
		if (path == NO_PATH)
			return;
		now.paths[path].seq += 2;
		peer_changed(NO_PATH, now.best == path);
		return;
	case E_ONE_GOES:
	case E_TWO_GOES:
		if (path == NO_PATH)
			return;
		now.has[who] = NO_PATH;
		peer_changed(path, false);
		return;
	case E_HOST_HEARD:
		host_heard();
		return;
	case E_HOST_GONE:
		host_gone();
		return;
	case E_BGPD_READS:
		bgpd_reads();
		return;
	case E_BGPD_SERVES:
		bgpd_serves();
		return;
	case E_ZEBRA_READS:
		zebra_reads();
		return;
	case E_COUNT:
		return;
	}
}

static bool settle(void)
{
	for (int i = 0; i < 20; i++) {
		bool quiet = now.to_bgpd_read == now.to_bgpd_count &&
			     now.to_zebra_read == now.to_zebra_count &&
			     now.slot.word == BGP_ZEBRA_WORD_NONE;

		if (quiet)
			return true;
		while (now.to_bgpd_read < now.to_bgpd_count)
			bgpd_reads();
		bgpd_serves();
		while (now.to_zebra_read < now.to_zebra_count)
			zebra_reads();
	}
	return false;
}

/* What is wrong when nothing is left to read, NULL for nothing. */
static const char *disagree(void)
{
	const struct path *best = path_of(now.best), *own = path_of(now.has[OWN]);

	if (now.kept && !to_zebra(now.best))
		return "zebra keeps a route that bgpd has not selected";
	if (now.kept && now.route.path.kind.mac != best->kind.mac)
		return "zebra keeps the route of another MAC";
	if (!now.kept && to_zebra(now.best))
		return "zebra has not the route of bgpd";
	if (v->own_row_stays)
		return NULL;
	if (best && best->who != OWN && own && !both_static(now.best, now.has[OWN]))
		return "bgpd has a route of this node that lost";
	/* a static host beside the static route of a peer stays with both */
	if (own && now.best != now.has[OWN])
		return NULL;
	if (row_ready() != !!own)
		return own ? "bgpd has a host that zebra has not"
			   : "zebra has a host that bgpd has not";
	if (own && own->kind.mac != now.mac)
		return "bgpd has the host with another MAC";
	if (best && best->who != OWN && !best->kind.es && (!now.row || now.local))
		return "zebra has not the row of the peer";
	return NULL;
}

static const char *sequence(uint32_t number, enum event_kind *events)
{
	const char *wrong;

	memset(&now, 0, sizeof(now));
	now.best = NO_PATH;
	for (int i = PEER_1; i <= OWN; i++)
		now.has[i] = NO_PATH;
	for (int i = 0; i < STEPS; i++) {
		events[i] = number % E_COUNT;
		number /= E_COUNT;
		step(events[i]);
	}
	if (!settle())
		return "it does not end";
	wrong = disagree();
	if (wrong)
		return wrong;
	hold_expires();
	if (!settle())
		return "it does not end";
	return disagree();
}

static void sequences(void)
{
	enum event_kind events[STEPS];
	uint32_t count = 1, wrong = 0;

	for (int i = 0; i < STEPS; i++)
		count *= E_COUNT;
	for (uint32_t number = 0; number < count; number++) {
		const char *what = sequence(number, events);

		if (!what || wrong++)
			continue;
		printf("%s:", v->name);
		for (int i = 0; i < STEPS; i++)
			printf(" %s,", event_names[events[i]]);
		printf(" %s, the best path is of %s\n", what,
		       now.best == NO_PATH ? "nobody" : who_names[path_of(now.best)->who]);
	}
	if (wrong)
		printf("%u of %u orders\n", wrong, count);
	result(v->name, wrong == 0);
}

int main(int argc, char **argv)
{
	for (v = variants; v < variants + array_size(variants); v++)
		sequences();
	return failed ? 1 : 0;
}
