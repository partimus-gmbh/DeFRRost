// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbor row of an address on an SVI, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_neigh_row.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZNEIGH_ROW, "EVPN neighbor row");

/* A row in one of these has a MAC */
#define STATES_WITH_MAC                                                                           \
	(NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE)
/* The kernel asks and ages the host of such a row */
#define STATES_KEPT (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE)
/*
 * The kernel has the MAC of such a row and no answer to wait for. In NUD_DELAY somebody has sent
 * to the host: the kernel is going to ask it in some seconds and tells nobody until then
 */
#define STATES_UNASKED (NUD_STALE | NUD_DELAY)

static bool mac_same(const struct ethaddr *a, const struct ethaddr *b)
{
	return !memcmp(a, b, sizeof(*a));
}

/* ---- a row ---- */

/* Whose marks a row has, there is somebody at the address or not */
static enum zneigh_whose marks_of(uint8_t protocol, uint8_t flags, uint32_t ext_flags)
{
	if (protocol != RTPROT_ZEBRA)
		return ZNEIGH_HOSTS;
	if (CHECK_FLAG(flags, NTF_EXT_LEARNED))
		return ZNEIGH_REMOTE;
	return CHECK_FLAG(ext_flags, NTF_E_MH_PEER_SYNC) ? ZNEIGH_SYNC : ZNEIGH_HOSTS;
}

enum zneigh_whose zneigh_whose(uint8_t protocol, uint8_t flags, uint32_t ext_flags, uint16_t state)
{
	return CHECK_FLAG(state, STATES_WITH_MAC) ? marks_of(protocol, flags, ext_flags)
						  : ZNEIGH_NOBODYS;
}

struct zneigh_row zneigh_row(uint8_t protocol, uint8_t flags, uint32_t ext_flags, uint16_t state,
			     const struct ethaddr *mac)
{
	struct zneigh_row row = {
		.whose = mac ? zneigh_whose(protocol, flags, ext_flags, state) : ZNEIGH_NOBODYS,
		.there = true,
		.state = state,
	};

	if (row.whose == ZNEIGH_NOBODYS) {
		row.marks_left = marks_of(protocol, flags, ext_flags) != ZNEIGH_HOSTS;
		return row;
	}
	row.synced = !!CHECK_FLAG(ext_flags, NTF_E_MH_PEER_SYNC);
	row.router = !!CHECK_FLAG(flags, NTF_ROUTER);
	row.mac = *mac;
	return row;
}

/* zebra has made it, whether there is somebody at the address or not */
static bool row_zebras(const struct zneigh_row *row)
{
	return row->whose == ZNEIGH_REMOTE || row->whose == ZNEIGH_SYNC || row->marks_left;
}

/* ---- the wish ---- */

enum zneigh_owner zneigh_claim(const struct zneigh_facts *facts)
{
	if (facts->has_l3 && facts->next_hop && !is_zero_mac(&facts->next_hop_mac))
		return ZNEIGH_OWNER_L3;
	return facts->has_l2 ? ZNEIGH_OWNER_L2 : ZNEIGH_OWNER_NOBODY;
}

/*
 * A host of a segment has said that it has the address, and nobody knows whether it
 * answers. The kernel does not ask it by itself, and a peer that has heard it says so.
 */
static bool claim_stands(const struct zneigh_facts *facts)
{
	return facts->kind == ZNEIGH_KIND_LOCAL && facts->announced && facts->at_segment &&
	       !facts->active && !facts->peer_active;
}

/*
 * The wish of the L2 instance but for the refused MAC.
 *
 * While a port here has the MAC of the address the row is the kernel's, whether a
 * route stands or not. The host can be here, and with the MAC that the row has
 * already it says so to nobody: its request changes nothing, and the kernel is
 * silent. As the kernel's own the row is asked for, and an answer is told. A MAC
 * that is a peer's static one moves to no port here, and its row stays the route's.
 */
static struct zneigh_wish wish_of_entry(const struct zneigh_facts *facts)
{
	struct zneigh_wish wish = {};
	bool has_mac = !is_zero_mac(&facts->mac);

	if (facts->gateway) {
		wish.want = ZNEIGH_WANT_EMPTY;
	} else if (facts->kind == ZNEIGH_KIND_NONE && facts->here) {
		wish.want = ZNEIGH_WANT_KERNEL;
		wish.ask = true;
		wish.mac = facts->left_mac;
	} else if (facts->kind == ZNEIGH_KIND_REMOTE && !facts->frozen && has_mac && facts->here &&
		   !facts->peers_mac) {
		wish.want = ZNEIGH_WANT_KERNEL;
		wish.ask = true;
		wish.mac = facts->mac;
	} else if (facts->kind == ZNEIGH_KIND_REMOTE && !facts->frozen && has_mac) {
		wish.want = ZNEIGH_WANT_REMOTE;
		wish.mac = facts->mac;
		wish.router = facts->router;
		wish.heard = facts->kernel_vouches && !facts->bound;
	} else if (facts->kind == ZNEIGH_KIND_LOCAL && (facts->peer_active || facts->peer_proxy) &&
		   has_mac) {
		wish.want = ZNEIGH_WANT_SYNC;
		wish.mac = facts->mac;
		wish.router = facts->router;
		wish.router_stays = facts->active;
		wish.stale = facts->unheard;
		wish.ask = facts->unheard && facts->in_reach;
		wish.question = facts->question;
	} else if (facts->kind == ZNEIGH_KIND_LOCAL ||
		   (facts->kind == ZNEIGH_KIND_NONE && !facts->known)) {
		wish.want = ZNEIGH_WANT_KERNEL;
		wish.moved = facts->asks;
		wish.ask_once = !facts->claimed && (claim_stands(facts) || facts->asks);
		wish.ask = facts->kind == ZNEIGH_KIND_NONE || facts->claimed || wish.ask_once;
		if (facts->kind == ZNEIGH_KIND_LOCAL) {
			wish.mac = facts->mac;
			wish.question = facts->question;
		}
	}
	return wish;
}

/*
 * The kernel tells of a host's row when it changes. Behind a route that has
 * come and gone nobody would hear of the host again while its old row is there.
 */
static bool old_row_goes(const struct zneigh_facts *facts)
{
	/* it can be here again: the kernel asks it, and tells of the answer */
	bool back = facts->here && mac_same(&facts->left_mac, &facts->refused_mac);

	return facts->refused || (facts->given_up && facts->kind == ZNEIGH_KIND_NONE && !back);
}

struct zneigh_wish zneigh_wish(const struct zneigh_facts *facts)
{
	struct zneigh_wish wish = {};

	switch (zneigh_claim(facts)) {
	case ZNEIGH_OWNER_L3:
		wish.want = ZNEIGH_WANT_REMOTE;
		wish.mac = facts->next_hop_mac;
		break;

	case ZNEIGH_OWNER_L2:
		wish = wish_of_entry(facts);
		if (old_row_goes(facts) &&
		    (wish.want == ZNEIGH_WANT_NONE || wish.want == ZNEIGH_WANT_KERNEL))
			wish.refused = facts->refused_mac;
		break;

	case ZNEIGH_OWNER_NOBODY:
		/* an instance that is withdrawn has forgotten its hosts, they can be there */
		if (!facts->stopping) {
			wish.want = ZNEIGH_WANT_KERNEL;
			wish.ask = true;
		}
		break;
	}
	return wish;
}

/* The wish is a row, not that there is none or none of zebra's */
static bool wish_is_row(const struct zneigh_wish *wish)
{
	return wish->want == ZNEIGH_WANT_REMOTE || wish->want == ZNEIGH_WANT_SYNC;
}

/* The question of a wish that is asked once more if nobody has answered it */
static bool wish_asks_again(const struct zneigh_wish *wish)
{
	return wish->want == ZNEIGH_WANT_KERNEL && wish->ask && !wish->ask_once &&
	       !is_zero_mac(&wish->mac);
}

void zneigh_wish_seen(struct zneigh_wish *wish, const struct zneigh_facts *facts,
		      const struct zneigh_obj *obj)
{
	/* the object knows the row best, with what zebra has written */
	bool shown = obj && !is_zero_mac(&obj->shown);

	wish->seen = (struct ethaddr){};
	wish->there = false;
	wish->again = obj && obj->again && wish_asks_again(wish);
	/* tried again: nothing was told meanwhile, and what the kernel has now is the row */
	if (obj && zfdb_dev_failed(obj->last.outcome) && zneigh_wish_same(&obj->sent, wish))
		return;
	if (wish->want == ZNEIGH_WANT_SYNC)
		wish->seen = shown ? obj->shown : facts->before.mac;
	else if (!wish_is_row(wish))
		wish->there = (shown ? obj->shown_whose : facts->before.whose) != ZNEIGH_NOBODYS;
}

bool zneigh_wish_same(const struct zneigh_wish *a, const struct zneigh_wish *b)
{
	return a->want == b->want && a->ask == b->ask && a->ask_once == b->ask_once &&
	       a->stale == b->stale && a->moved == b->moved && a->router == b->router &&
	       a->router_stays == b->router_stays && a->heard == b->heard &&
	       a->question == b->question && mac_same(&a->mac, &b->mac) &&
	       mac_same(&a->refused, &b->refused);
}

/*
 * zebra's row of a host elsewhere, and a host here has the address or can have it:
 * the row has its MAC already, or the kernel hears a host in it
 */
static bool row_is_for_host(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	return row->whose == ZNEIGH_REMOTE && wish->want == ZNEIGH_WANT_KERNEL &&
	       !is_zero_mac(&wish->mac) && (row->synced || mac_same(&row->mac, &wish->mac));
}

/* A row goes for a wish that is no row */
static bool row_goes(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	if (row->whose == ZNEIGH_NOBODYS)
		return row->marks_left || (row->there && wish->want == ZNEIGH_WANT_EMPTY);
	if (wish->want == ZNEIGH_WANT_EMPTY)
		return true;
	if (!is_zero_mac(&wish->refused) && mac_same(&row->mac, &wish->refused))
		return true;
	if (row->whose == ZNEIGH_REMOTE)
		return !row_is_for_host(row, wish);
	return row->whose == ZNEIGH_SYNC && wish->want == ZNEIGH_WANT_NONE;
}

/* It stays, without its mark */
static bool row_loses_mark(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	return (row->whose == ZNEIGH_SYNC || row->whose == ZNEIGH_REMOTE) &&
	       wish->want == ZNEIGH_WANT_KERNEL && !row_goes(row, wish);
}

/* The row is one to which the question of the wish goes */
static bool row_to_question(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	return wish->question && (row->whose == ZNEIGH_HOSTS || row->whose == ZNEIGH_SYNC) &&
	       CHECK_FLAG(row->state, STATES_UNASKED) && mac_same(&row->mac, &wish->mac);
}

/*
 * The kernel does not ask the host of its row by itself, and the tables do not know
 * whether it answers. In NUD_REACHABLE it has, and that was told while a route had
 * the address: the kernel tells of it again behind the question.
 */
static bool row_to_ask(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	uint16_t states = wish->ask_once && !wish->moved ? NUD_STALE : NUD_STALE | NUD_REACHABLE;

	if (row_to_question(row, wish))
		return row->whose == ZNEIGH_HOSTS && !row_goes(row, wish);
	return row->whose == ZNEIGH_HOSTS && CHECK_FLAG(row->state, states) &&
	       wish->want == ZNEIGH_WANT_KERNEL && wish->ask && !is_zero_mac(&wish->mac) &&
	       !row_goes(row, wish);
}

/* A host has said its MAC since the wish was made */
static bool row_has_unread_word(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	return wish->want == ZNEIGH_WANT_SYNC && !is_zero_mac(&wish->seen) &&
	       (row->whose == ZNEIGH_HOSTS || row->whose == ZNEIGH_SYNC) &&
	       CHECK_FLAG(row->state, STATES_KEPT) && !mac_same(&row->mac, &wish->mac) &&
	       !mac_same(&row->mac, &wish->seen);
}

bool zneigh_as_wished(const struct zneigh_row *row, const struct zneigh_wish *wish)
{
	bool same_mac = mac_same(&row->mac, &wish->mac);

	switch (wish->want) {
	case ZNEIGH_WANT_REMOTE:
		return row->whose == ZNEIGH_REMOTE && row->synced == wish->heard &&
		       CHECK_FLAG(row->state, wish->heard ? STATES_KEPT : NUD_NOARP) && same_mac &&
		       row->router == wish->router;
	case ZNEIGH_WANT_SYNC:
		return row->whose == ZNEIGH_SYNC && CHECK_FLAG(row->state, STATES_KEPT) &&
		       !(wish->stale && CHECK_FLAG(row->state, NUD_REACHABLE)) && same_mac &&
		       !row_to_question(row, wish) &&
		       (wish->router_stays || row->router == wish->router);
	case ZNEIGH_WANT_NONE:
	case ZNEIGH_WANT_KERNEL:
	case ZNEIGH_WANT_EMPTY:
		break;
	}
	return !row_goes(row, wish) && !row_loses_mark(row, wish) && !row_to_ask(row, wish);
}

/* ---- a message about the row ---- */

static bool zebra_wrote(const struct ethaddr *mac, const struct zneigh_obj *obj)
{
	for (unsigned int i = 0; i < ZNEIGH_WROTE; i++)
		if (mac_same(mac, &obj->wrote[i]))
			return true;
	return false;
}

/*
 * A read of the table shows what zebra itself has written too, in front of the result of
 * the write. No message does: with the same MAC that is a host that has spoken
 */
static bool zebra_writes(const struct zneigh_row *row, const struct zneigh_obj *obj)
{
	return row->of_read && obj && obj->state == ZFDB_OUT && mac_same(&row->mac, &obj->sent.mac);
}

/*
 * The entry has another MAC by now, and zebra has not written that yet: the row is from
 * before. With nothing to be written the read is younger than all that zebra has done.
 *
 * No word of a host is thrown away with it: the kernel has told of it by a message, and
 * zebra ends when it hears that messages were dropped, see read_events(). If that ever
 * changes, a read can be the only one to tell, and must not be dropped here.
 *
 * A row in FAILED is none of these: it comes without a MAC and without of_read, as the end
 * of the row that it is.
 */
bool zneigh_is_old(const struct zneigh_facts *facts, const struct zneigh_row *row,
		   const struct zneigh_obj *obj)
{
	return row->of_read && obj && zneigh_claim(facts) == ZNEIGH_OWNER_L2 &&
	       (obj->state == ZFDB_DUE || obj->state == ZFDB_OUT || obj->state == ZFDB_HOLD) &&
	       facts->kind != ZNEIGH_KIND_NONE && !mac_same(&row->mac, &facts->mac);
}

/*
 * Somebody has put this MAC into a row of zebra's. Nobody has if the row had the
 * MAC before, or if nothing is known of the row yet: then it is an earlier
 * zebra's, and the tables have what is newer.
 */
static bool mac_is_new(const struct zneigh_facts *facts, const struct ethaddr *mac,
		       const struct zneigh_obj *obj)
{
	const struct ethaddr *was = &facts->before.mac;

	if (!obj)
		return false;
	/* the object can be younger than what the entry has heard of the row */
	if (!is_zero_mac(&obj->shown))
		was = &obj->shown;
	return !is_zero_mac(was) && !mac_same(mac, was);
}

/*
 * A host has put this MAC into a synchronized row. zebra can have written the MAC too,
 * but of that the kernel tells when it asks (PROBE), not with STALE as the first word.
 */
static bool host_said(const struct zneigh_facts *facts, const struct zneigh_row *row,
		      const struct zneigh_obj *obj)
{
	if (!mac_is_new(facts, &row->mac, obj) || zebra_writes(row, obj))
		return false;
	return !zebra_wrote(&row->mac, obj) ||
	       (CHECK_FLAG(row->state, NUD_STALE) && facts->before.there &&
		!mac_same(&row->mac, &facts->before.mac));
}

/*
 * A host here has put its MAC into the row of one elsewhere. That zebra once
 * wrote the MAC says nothing: a host comes back from another node with it.
 */
static bool host_has_come(const struct zneigh_facts *facts, const struct zneigh_row *row,
			  const struct zneigh_obj *obj)
{
	if (facts->kind != ZNEIGH_KIND_REMOTE || !facts->said_here ||
	    !CHECK_FLAG(row->state, STATES_KEPT) || mac_same(&row->mac, &facts->mac))
		return false;
	/* the MAC was there before in a row of its own, and is in a remote one now */
	if (obj && row->whose == ZNEIGH_REMOTE && mac_same(&row->mac, &obj->shown) &&
	    obj->shown_whose != ZNEIGH_REMOTE)
		return true;
	return mac_is_new(facts, &row->mac, obj);
}

/*
 * Nobody has told of the row, and no object knows it. If somebody else has the address
 * a row that says REACHABLE is asked: the timer of the kernel can have said it.
 */
static bool to_be_asked(const struct zneigh_facts *facts, const struct zneigh_row *row,
			const struct zneigh_obj *obj)
{
	return facts->kind == ZNEIGH_KIND_REMOTE && !mac_same(&row->mac, &facts->mac) &&
	       CHECK_FLAG(row->state, NUD_REACHABLE) && facts->before.whose == ZNEIGH_NOBODYS &&
	       (!obj || is_zero_mac(&obj->shown));
}

/*
 * Whether the host of a row answers here. While the kernel asks it (DELAY,
 * PROBE) that is not known, and is soon: until then the host is what it was,
 * and one that nothing was heard of has not answered.
 */
static bool host_answers(const struct zneigh_facts *facts, const struct zneigh_row *row,
			 const struct zneigh_obj *obj)
{
	if (to_be_asked(facts, row, obj))
		return false;
	if (CHECK_FLAG(row->state, NUD_REACHABLE | NUD_NOARP | NUD_PERMANENT))
		return true;
	/* one that has only said its address was taken to answer while its MAC was at no segment */
	return CHECK_FLAG(row->state, NUD_DELAY | NUD_PROBE) && facts->kind == ZNEIGH_KIND_LOCAL &&
	       facts->active && !facts->announced && mac_same(&row->mac, &facts->mac);
}

/* The tables have the address elsewhere, or with a host that has another MAC */
static bool other_has_it(const struct zneigh_facts *facts, const struct zneigh_row *row)
{
	return facts->kind == ZNEIGH_KIND_REMOTE ||
	       (facts->kind == ZNEIGH_KIND_LOCAL && !mac_same(&row->mac, &facts->mac));
}

/*
 * Nobody had this row before with this MAC: somebody has put it there now. The object
 * knows the row best, with what zebra has written, of which no message tells. Without
 * one it is the message before. A synchronized row that has lost its mark is no new one:
 * zebra takes it off, and does not always know that it did.
 */
static bool row_is_new(const struct zneigh_facts *facts, const struct zneigh_row *row,
		       const struct zneigh_obj *obj)
{
	if (!obj || is_zero_mac(&obj->shown))
		return facts->before.whose == ZNEIGH_NOBODYS ||
		       !mac_same(&row->mac, &facts->before.mac);
	if (!mac_same(&row->mac, &obj->shown))
		return true;
	return obj->shown_whose != row->whose &&
	       !(obj->shown_whose == ZNEIGH_SYNC && row->whose == ZNEIGH_HOSTS);
}

/*
 * Whether a message about a row that was there says that its host has answered. The
 * rest is the kernel's own doing with the MAC it has, whether there still is a host or
 * not:
 *
 * - STALE: the row has grown old. A host that says the MAC which the row has changes
 *   nothing, and nothing is told.
 * - DELAY and PROBE: the kernel asks. An answer is told.
 * - REACHABLE without a PROBE before: the timer of the kernel has found that an older
 *   confirmation still counts. A question of zebra's is not told, there can be one
 *   while a port here has the MAC of the entry.
 */
static bool old_row_answers(const struct zneigh_facts *facts, const struct zneigh_row *row)
{
	if (CHECK_FLAG(row->state, NUD_NOARP | NUD_PERMANENT))
		return true;
	return CHECK_FLAG(row->state, NUD_REACHABLE) &&
	       (CHECK_FLAG(facts->before.state, NUD_PROBE) ||
		(facts->here && mac_same(&row->mac, &facts->mac)));
}

/* The message about a row says no more than the one before */
static bool nothing_new(const struct zneigh_facts *facts, const struct zneigh_row *row,
			const struct zneigh_obj *obj)
{
	/* the question can be zebra's, and the answer is told */
	if (CHECK_FLAG(row->state, NUD_DELAY | NUD_PROBE) && mac_same(&row->mac, &facts->mac))
		return true;
	return !row_is_new(facts, row, obj) && !old_row_answers(facts, row);
}

/*
 * The row is from before this zebra, and nobody had told it of the address: that a host was
 * there is all it says
 */
static bool row_was_found(const struct zneigh_facts *facts, const struct zneigh_row *row)
{
	return facts->starting && row->of_read && facts->kind == ZNEIGH_KIND_NONE &&
	       !zneigh_row_answers(row);
}

/* What the kernel's own row says of its host */
static enum zneigh_news news_of_host(const struct zneigh_facts *facts,
				     const struct zneigh_row *row, const struct zneigh_obj *obj)
{
	bool counts = !facts->at_segment && !facts->claimed;

	if (other_has_it(facts, row) && nothing_new(facts, row, obj))
		return ZNEIGH_NEWS_NONE;
	/*
	 * Nobody has said here that the address is a host's: the question can be
	 * zebra's, of op_unmark(). A read of the table shows the row like that, or a
	 * message when another program changes it. The answer is told, and so is the
	 * end of the row without one
	 */
	if (facts->kind == ZNEIGH_KIND_NONE && !facts->at_segment &&
	    CHECK_FLAG(row->state, NUD_PROBE))
		return ZNEIGH_NEWS_NONE;
	/* against a host elsewhere with another MAC it has to answer */
	if (facts->kind == ZNEIGH_KIND_REMOTE && !mac_same(&row->mac, &facts->mac))
		counts = false;
	return counts || host_answers(facts, row, obj) ? ZNEIGH_NEWS_ANSWERED
						       : ZNEIGH_NEWS_NOT_ACTIVE;
}

/*
 * A read says how the row is, not since when, and the kernel leaves it as it is when the
 * MAC moves. What the host answers at the new place is told by a message
 */
static bool answer_is_old(const struct zneigh_facts *facts, const struct zneigh_row *row)
{
	return row->of_read && facts->elsewhere && row->whose != ZNEIGH_NOBODYS &&
	       CHECK_FLAG(row->state, NUD_REACHABLE) && mac_same(&row->mac, &facts->mac);
}

/*
 * The kernel has asked the host of the entry and has heard nothing. Its own row has failed
 * then and has no MAC any more: it is about the one that the row had. A row with zebra's
 * mark stays and is stale again. The kernel tells when it asks by itself, and nothing of a
 * question that zebra has written. One that somebody has deleted is none of these.
 */
static bool no_answer(const struct zneigh_facts *facts, const struct zneigh_row *row,
		      const struct zneigh_obj *obj)
{
	const struct ethaddr *had = obj && !is_zero_mac(&obj->shown) ? &obj->shown
								     : &facts->before.mac;

	if (!facts->shared || facts->kind != ZNEIGH_KIND_LOCAL || row->of_read)
		return false;
	if (row->whose == ZNEIGH_NOBODYS)
		return row->there && row->state == NUD_FAILED && mac_same(had, &facts->mac);
	return row->whose == ZNEIGH_SYNC && CHECK_FLAG(row->state, NUD_STALE) &&
	       mac_same(&row->mac, &facts->mac) &&
	       (facts->questioned || (CHECK_FLAG(facts->before.state, NUD_PROBE) &&
				      mac_same(&facts->before.mac, &facts->mac)));
}

enum zneigh_news zneigh_news(const struct zneigh_facts *facts, const struct zneigh_row *row,
			     const struct zneigh_obj *obj)
{
	if (zneigh_claim(facts) != ZNEIGH_OWNER_L2 || answer_is_old(facts, row))
		return ZNEIGH_NEWS_NONE;
	if (no_answer(facts, row, obj))
		return ZNEIGH_NEWS_NO_ANSWER;

	switch (row->whose) {
	case ZNEIGH_NOBODYS:
		return ZNEIGH_NEWS_GONE;
	case ZNEIGH_HOSTS:
		return news_of_host(facts, row, obj);
	case ZNEIGH_REMOTE:
		if (host_has_come(facts, row, obj))
			return host_answers(facts, row, obj) ? ZNEIGH_NEWS_ANSWERED
							     : ZNEIGH_NEWS_NOT_ACTIVE;
		break;
	case ZNEIGH_SYNC:
		if (facts->kind == ZNEIGH_KIND_REMOTE && nothing_new(facts, row, obj))
			break;
		if (host_answers(facts, row, obj))
			return ZNEIGH_NEWS_ANSWERED;
		/* a claim leaves the mark at the row, and is asked as over a remote one */
		if (to_be_asked(facts, row, obj) || host_has_come(facts, row, obj))
			return ZNEIGH_NEWS_NOT_ACTIVE;
		if (facts->kind == ZNEIGH_KIND_LOCAL &&
		    (mac_same(&row->mac, &facts->mac) || host_said(facts, row, obj)))
			return ZNEIGH_NEWS_NOT_ACTIVE;
		/* an earlier zebra had the host from a peer, and nobody has said it to this one */
		if (row_was_found(facts, row) && CHECK_FLAG(row->state, STATES_KEPT))
			return ZNEIGH_NEWS_NOT_ACTIVE;
		break;
	}
	return ZNEIGH_NEWS_NONE;
}

bool zneigh_announced(const struct zneigh_facts *facts, const struct zneigh_row *row,
		      const struct zneigh_obj *obj)
{
	if (row->whose == ZNEIGH_NOBODYS ||
	    CHECK_FLAG(row->state, NUD_REACHABLE | NUD_NOARP | NUD_PERMANENT))
		return false;
	/* a claim is told as STALE, in any other state the kernel is asking already */
	if (CHECK_FLAG(row->state, NUD_STALE) && !zebra_writes(row, obj) &&
	    (row->whose == ZNEIGH_HOSTS ? row_is_new(facts, row, obj)
					: mac_is_new(facts, &row->mac, obj)))
		return true;
	return facts->announced && mac_same(&row->mac, &facts->mac);
}

bool zneigh_row_answers(const struct zneigh_row *row)
{
	return CHECK_FLAG(row->state, NUD_REACHABLE | NUD_NOARP | NUD_PERMANENT);
}

bool zneigh_row_silent(const struct zneigh_row *row, const struct ethaddr *mac)
{
	return !mac_same(&row->mac, mac) || CHECK_FLAG(row->state, STATES_UNASKED);
}

enum zaddr_spoke zneigh_row_spoke(const struct zneigh_row *row)
{
	if (CHECK_FLAG(row->state, NUD_NOARP | NUD_PERMANENT))
		return ZADDR_SPOKE_PERMANENT;
	return zneigh_row_answers(row) ? ZADDR_SPOKE : ZADDR_SPOKE_NOT;
}

enum zaddr_host zneigh_host_word(const struct zneigh_facts *facts, const struct zneigh_row *row,
				 const struct zneigh_obj *obj, enum zneigh_news what,
				 enum zaddr_host was)
{
	const bool same = mac_same(&row->mac, &facts->mac);

	if (what != ZNEIGH_NEWS_ANSWERED && what != ZNEIGH_NEWS_NOT_ACTIVE)
		return was;
	/* what the timer of the kernel can have said is asked for */
	if (what == ZNEIGH_NEWS_ANSWERED && zneigh_row_answers(row))
		return ZADDR_HOST_ANSWERED;
	/* the kernel asks the host, and until then it is what it was */
	if (CHECK_FLAG(row->state, NUD_DELAY | NUD_PROBE) && facts->kind == ZNEIGH_KIND_LOCAL &&
	    same && (was == ZADDR_HOST_ANSWERED || was == ZADDR_HOST_SILENT))
		return was;
	/* others can speak for it, and it is asked before this node gives it up */
	if (facts->shared && facts->kind == ZNEIGH_KIND_LOCAL && same &&
	    CHECK_FLAG(row->state, NUD_STALE) &&
	    (was == ZADDR_HOST_ANSWERED || was == ZADDR_HOST_SILENT))
		return ZADDR_HOST_SILENT;
	/* until the host has answered, or the question to it is over */
	if (row_was_found(facts, row) ||
	    (facts->kind == ZNEIGH_KIND_LOCAL && same && was == ZADDR_HOST_FOUND))
		return ZADDR_HOST_FOUND;
	if (facts->kind == ZNEIGH_KIND_REMOTE ? !same : was == ZADDR_HOST_CONTESTS)
		return ZADDR_HOST_CONTESTS;
	return zneigh_announced(facts, row, obj) ? ZADDR_HOST_CLAIMED : ZADDR_HOST_OLD;
}

bool zneigh_route_takes(const struct zneigh_facts *facts, uint32_t has, bool told,
			const struct ethaddr *mac, uint32_t seq)
{
	/*
	 * It is not newer than the claim, and has the address again if nobody answers here.
	 * The number of a claim is higher than that of the host before, unless zebra has
	 * started since: then they can be equal.
	 */
	if (claim_stands(facts) && (seq < has || (seq == has && !mac_same(mac, &facts->mac))))
		return false;
	if (seq >= has)
		return true;
	/* BGP has selected it, and has weighed the number of a route that stands here */
	return facts->kind != ZNEIGH_KIND_LOCAL || !told;
}

void zneigh_shown(struct zneigh_obj *obj, const struct zneigh_row *row)
{
	obj->shown_whose = row->whose;
	obj->ended = row->whose == ZNEIGH_NOBODYS;
	/* the end of zebra's question, or a word that makes it one of the past */
	obj->again = obj->asked && obj->ended;
	if (obj->ended || !CHECK_FLAG(row->state, NUD_PROBE))
		obj->asked = false;
	/* a row that nobody has any more says nothing about who had it */
	if (row->whose == ZNEIGH_NOBODYS)
		return;
	obj->shown = row->mac;
	obj->told = true;
}

/* ---- the operation ---- */

static enum zfdb_dev_msg op_send(struct zneigh_operation *op, enum zneigh_phase phase,
				 enum zfdb_dev_msg msg)
{
	op->phase = phase;
	return msg;
}

static enum zfdb_dev_msg op_end(struct zneigh_operation *op, enum zfdb_dev_outcome outcome, int err)
{
	op->phase = ZNEIGH_PHASE_END;
	op->result.outcome = outcome;
	op->result.err = err;
	return ZFDB_DEV_MSG_END;
}

/*
 * zebra does not say of a host that it answers if the kernel did not, and takes
 * no question away that the kernel asks it. The row does not say when an answer came that
 * the wish does not know of, and nobody is told of what is written here: so the kernel is
 * to ask, and tells what comes of it
 */
static uint16_t op_state(const struct zneigh_operation *op, const struct ethaddr *mac)
{
	bool same = op->found.whose != ZNEIGH_NOBODYS && mac_same(&op->found.mac, mac);

	if (op->questions)
		return NUD_PROBE;
	if (same && op->found.state == NUD_REACHABLE && !op->wish.stale)
		return NUD_REACHABLE;
	if (same && op->found.state == NUD_REACHABLE && op->wish.ask)
		return NUD_PROBE;
	return same && op->found.state == NUD_PROBE ? NUD_PROBE : NUD_STALE;
}

/* Write the wish, over what the last look showed if there was one */
static enum zfdb_dev_msg op_write(struct zneigh_operation *op, enum zneigh_phase phase,
				  enum zfdb_dev_msg msg)
{
	const struct zneigh_wish *wish = &op->wish;
	bool remote = wish->want == ZNEIGH_WANT_REMOTE;
	bool kept = !remote || wish->heard;

	/* with this MAC in any other state the kernel asks already, or has an answer */
	op->questions = wish->question && !(mac_same(&op->found.mac, &wish->mac) &&
					    !CHECK_FLAG(op->found.state, STATES_UNASKED));
	/* it asks another host: a write leaves that question on its way, with the new MAC */
	op->result.unasked = op->questions && CHECK_FLAG(op->found.state, NUD_PROBE);
	if (op->result.unasked)
		op->questions = false;

	op->write = (struct zneigh_write){
		.learned = remote,
		.synced = kept,
		.router = wish->router,
		.state = kept ? op_state(op, &wish->mac) : NUD_NOARP,
		.mac = wish->mac,
	};
	if (wish->router_stays && op->found.whose != ZNEIGH_NOBODYS)
		op->write.router = op->found.router;
	return op_send(op, phase, msg);
}

/*
 * The row that was found stays as the kernel's own, or until its host does not
 * answer. A delete would be told as the end of the host that has a remote row now.
 */
static enum zfdb_dev_msg op_unmark(struct zneigh_operation *op)
{
	bool to_host = row_is_for_host(&op->found, &op->wish);
	const struct ethaddr *mac = to_host ? &op->wish.mac : &op->found.mac;
	bool answered = op->wish.ask_once && !op->wish.moved && op->found.state == NUD_REACHABLE;
	bool asks = to_host || (op->wish.ask && !answered);

	op->questions = row_to_question(&op->found, &op->wish);
	asks |= op->questions;

	op->result.asked = asks || op->found.state == NUD_PROBE;
	op->write = (struct zneigh_write){
		.router = op->found.router && mac_same(mac, &op->found.mac),
		.state = asks ? NUD_PROBE : op_state(op, mac),
		.mac = *mac,
	};
	return op_send(op, ZNEIGH_PHASE_UNMARK, ZFDB_DEV_MSG_PUT);
}

/*
 * Nobody has answered. The kernel asks as for an address that it knows nothing of: all
 * of the subnet, and until it has an answer a host's own request is told
 */
static enum zfdb_dev_msg op_ask_again(struct zneigh_operation *op)
{
	op->questions = false;
	op->write = (struct zneigh_write){ .use = true };
	return op_send(op, ZNEIGH_PHASE_UNMARK, ZFDB_DEV_MSG_PUT);
}

static enum zfdb_dev_msg op_start(struct zneigh_operation *op)
{
	op->found = (struct zneigh_row){};
	op->refused = 0;
	op->questions = false;
	op->result = (struct zfdb_dev_result){};

	if (wish_is_row(&op->wish))
		return op_write(op, ZNEIGH_PHASE_CREATE, ZFDB_DEV_MSG_CREATE);
	return op_send(op, ZNEIGH_PHASE_LOOK_UNWANTED, ZFDB_DEV_MSG_LOOK);
}

/*
 * A write was refused: a row of zebra's that is not the wished one must not stay, but for
 * one that has the word of a host which nobody has read yet
 */
static enum zfdb_dev_msg op_refused(struct zneigh_operation *op)
{
	if (row_has_unread_word(&op->found, &op->wish))
		return op_end(op, ZFDB_DEV_NOT_KNOWN, op->refused);
	if (row_zebras(&op->found))
		return op_send(op, ZNEIGH_PHASE_DELETE_REFUSED, ZFDB_DEV_MSG_DELETE);
	return op_end(op, ZFDB_DEV_REFUSED, op->refused);
}

/* A row that is no host's any more was a host's until now */
static enum zfdb_dev_msg op_end_replaced(struct zneigh_operation *op, enum zfdb_dev_outcome outcome)
{
	op->result.replaced = op->found.whose == ZNEIGH_HOSTS;
	return op_end(op, outcome, 0);
}

/* The wish is no row, and the kernel says that there is none */
static enum zfdb_dev_msg op_end_absent(struct zneigh_operation *op)
{
	/* one word is not enough against what it has told: the wish is tried again */
	if (op->wish.there)
		return op_end(op, ZFDB_DEV_NOT_KNOWN, EAGAIN);
	return op_end(op, ZFDB_DEV_NO_ROW, 0);
}

enum zfdb_dev_msg zneigh_next(struct zneigh_operation *op, const struct zneigh_answer *answer)
{
	bool taken = answer && answer->kind == ZFDB_DEV_ANSWER_TAKEN;
	bool found = answer && answer->kind == ZFDB_DEV_ANSWER_ROW;
	bool error = answer && answer->kind == ZFDB_DEV_ANSWER_ERROR;
	bool absent = error && answer->err == ENOENT;

	if (found)
		op->found = answer->row;
	if (taken && op->questions && op->phase != ZNEIGH_PHASE_DELETE_REFUSED &&
	    op->phase != ZNEIGH_PHASE_DELETE_UNWANTED)
		op->result.questioned = true;

	switch (op->phase) {
	case ZNEIGH_PHASE_START:
		return op_start(op);

	case ZNEIGH_PHASE_CREATE:
	case ZNEIGH_PHASE_CREATE_AGAIN:
		if (taken)
			return op_end(op, ZFDB_DEV_STANDS, 0);
		if (!error)
			break;
		if (answer->err == EEXIST)
			return op_send(op,
				       op->phase == ZNEIGH_PHASE_CREATE ? ZNEIGH_PHASE_LOOK
									: ZNEIGH_PHASE_LOOK_AGAIN,
				       ZFDB_DEV_MSG_LOOK);
		op->refused = answer->err;
		return op_send(op, ZNEIGH_PHASE_LOOK_REFUSED, ZFDB_DEV_MSG_LOOK);

	case ZNEIGH_PHASE_LOOK:
	case ZNEIGH_PHASE_LOOK_AGAIN:
		if (found && zneigh_as_wished(&op->found, &op->wish))
			return op_end(op, ZFDB_DEV_STANDS, 0);
		/* the tables hear of it, and wish anew. If they do not it is tried again */
		if (found && row_has_unread_word(&op->found, &op->wish))
			return op_end(op, ZFDB_DEV_NOT_KNOWN, EAGAIN);
		if (found)
			return op_write(op, ZNEIGH_PHASE_PUT, ZFDB_DEV_MSG_PUT);
		if (!absent)
			break;
		/*
		 * It went meanwhile, or the look has missed it. A put would go over what a host
		 * has written there, a create does not
		 */
		if (op->phase == ZNEIGH_PHASE_LOOK)
			return op_write(op, ZNEIGH_PHASE_CREATE_AGAIN, ZFDB_DEV_MSG_CREATE);
		return op_end(op, ZFDB_DEV_NOT_KNOWN, EAGAIN);

	case ZNEIGH_PHASE_LOOK_REFUSED:
		if (found && zneigh_as_wished(&op->found, &op->wish))
			return op_end(op, ZFDB_DEV_STANDS, 0);
		if (found || absent)
			return op_refused(op);
		break;

	case ZNEIGH_PHASE_PUT:
		if (taken)
			return op_end_replaced(op, ZFDB_DEV_STANDS);
		if (!error)
			break;
		/* a host can have written there since the look, and a delete asks for no MAC */
		op->refused = answer->err;
		return op_send(op, ZNEIGH_PHASE_LOOK_REFUSED, ZFDB_DEV_MSG_LOOK);

	case ZNEIGH_PHASE_DELETE_REFUSED:
		if (taken || absent)
			return op_end(op, ZFDB_DEV_REFUSED, op->refused);
		break;

	case ZNEIGH_PHASE_LOOK_UNWANTED:
		if (absent)
			return op_end_absent(op);
		if (!found)
			break;
		if (row_goes(&op->found, &op->wish))
			return op_send(op, ZNEIGH_PHASE_DELETE_UNWANTED, ZFDB_DEV_MSG_DELETE);
		if (row_loses_mark(&op->found, &op->wish) || row_to_ask(&op->found, &op->wish))
			return op_unmark(op);
		if (op->wish.again && op->found.there && op->found.state == NUD_FAILED)
			return op_ask_again(op);
		op->result.asked = op->found.whose == ZNEIGH_HOSTS && op->found.state == NUD_PROBE;
		return op_end(op, ZFDB_DEV_LEFT, 0);

	case ZNEIGH_PHASE_DELETE_UNWANTED:
		if (taken)
			return op_end_replaced(op, ZFDB_DEV_NO_ROW);
		if (absent)
			return op_end_absent(op);
		break;

	case ZNEIGH_PHASE_UNMARK:
		if (taken)
			return op_end(op, ZFDB_DEV_LEFT, 0);
		/* a question makes no row */
		if (absent)
			return op_end_absent(op);
		/* the row stays: with its mark it is better than none */
		if (error)
			return op_end(op, ZFDB_DEV_REFUSED, answer->err);
		break;

	case ZNEIGH_PHASE_END:
		return ZFDB_DEV_MSG_END;
	}
	/* the answer does not say what the kernel has */
	return op_end(op, ZFDB_DEV_NOT_KNOWN, answer ? answer->err : 0);
}

/* ---- the object ---- */

/* The MAC of a wish that is sent, in front of the ones before it */
static void obj_wrote(struct zneigh_obj *obj, const struct ethaddr *mac)
{
	if (is_zero_mac(mac) || mac_same(mac, &obj->wrote[0]))
		return;
	for (unsigned int i = ZNEIGH_WROTE - 1; i > 0; i--)
		obj->wrote[i] = obj->wrote[i - 1];
	obj->wrote[0] = *mac;
}

/* Whose the row is that an operation with this wish leaves */
static enum zneigh_whose whose_wished(const struct zneigh_wish *wish)
{
	switch (wish->want) {
	case ZNEIGH_WANT_REMOTE:
		return ZNEIGH_REMOTE;
	case ZNEIGH_WANT_SYNC:
		return ZNEIGH_SYNC;
	case ZNEIGH_WANT_KERNEL:
		return ZNEIGH_HOSTS;
	case ZNEIGH_WANT_NONE:
	case ZNEIGH_WANT_EMPTY:
		break;
	}
	return ZNEIGH_NOBODYS;
}

/*
 * A row of an earlier zebra that nobody wants yet waits for its route. What
 * this one has written, or has refused, is taken away at once.
 */
static bool obj_asleep(const struct zneigh_obj *obj, const struct zneigh_event *ev)
{
	bool unwanted = ev->wish.want == ZNEIGH_WANT_NONE || ev->wish.want == ZNEIGH_WANT_KERNEL;

	/* the host of a question has spoken since zebra started: its row is no leftover */
	return !ev->start_over && unwanted && !ev->wish.moved && !ev->wish.question &&
	       !obj->sent_one && is_zero_mac(&obj->noted);
}

struct zfdb_do zneigh_step(struct zneigh_obj *obj, const struct zneigh_event *ev)
{
	bool queued = ev->kind == ZFDB_EV_QUEUED && obj->state == ZFDB_OUT && !obj->request;
	struct zfdb_event base = ev->base;
	struct zfdb_do todo;
	bool asked = false, again = false;

	switch (ev->kind) {
	case ZFDB_EV_KICK:
		if (obj->state == ZFDB_NONE && ev->device_lives)
			*obj = (struct zneigh_obj){};
		break;
	case ZFDB_EV_SEND:
		base.same = zneigh_wish_same(&obj->sent, &ev->wish);
		base.asleep = obj_asleep(obj, ev);
		break;
	case ZFDB_EV_ANSWER:
		base.stands = ev->result.outcome == ZFDB_DEV_STANDS;
		base.failed = zfdb_dev_failed(ev->result.outcome) ||
			      ev->result.outcome == ZFDB_DEV_OUTCOME_NONE;
		/*
		 * The object stays until the kernel tells what came of the question. That can
		 * have been read in front of this answer
		 */
		asked = ev->result.outcome == ZFDB_DEV_LEFT && (ev->result.asked || obj->asked) &&
			wish_asks_again(&obj->sent);
		again = asked ? obj->ended : obj->again || (base.failed && obj->sent.again);
		base.again = again && !base.failed;
		base.ends = ev->result.outcome == ZFDB_DEV_NO_ROW ||
			    (ev->result.outcome == ZFDB_DEV_LEFT && !asked);
		break;
	case ZFDB_EV_PASS:
		/* the operations for one address wait for each other */
		return (struct zfdb_do){};
	case ZFDB_EV_QUEUED:
	case ZFDB_EV_PAUSE_OVER:
	case ZFDB_EV_DEVICE_ENDED:
	case ZFDB_EV_STOP:
		break;
	}

	todo = zfdb_step(&obj->base, &base);

	if (todo.send) {
		/* a wish that a pause holds is not sent, and says nothing of the row */
		if (ev->kind == ZFDB_EV_SEND && wish_is_row(&ev->wish))
			obj->service = ev->service;
		obj->sent = ev->wish;
		obj->told = false;
		/* it is in the wish now, or nobody is to be asked any more */
		obj->again = false;
		obj->ended = false;
		if (wish_is_row(&ev->wish))
			obj_wrote(obj, &ev->wish.mac);
	}
	if (queued && ev->request)
		obj->sent_one = true;
	else if (queued)
		obj->last = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NOT_KNOWN };
	if (todo.answered)
		obj->last = ev->result;
	if (todo.answered) {
		obj->asked = !again && (asked || (base.failed && obj->asked));
		obj->again = again;
	}
	/* what the kernel told in front of the write was read by now */
	if (todo.answered && base.stands && !obj->told) {
		obj->shown = obj->sent.mac;
		obj->shown_whose = whose_wished(&obj->sent);
		/* the hosts of the rows before it can come back */
		memset(obj->wrote, 0, sizeof(obj->wrote));
	}
	/* the host's row was replaced or taken away, or the host is here again */
	if (obj->given_up && (obj->state == ZFDB_SETTLED || obj->state == ZFDB_NONE)) {
		obj->given_up = false;
		obj->noted = (struct ethaddr){};
	}
	return todo;
}

void zneigh_note(struct zneigh_obj *obj, const struct ethaddr *mac)
{
	obj->noted = *mac;
	obj->given_up = false;
}

void zneigh_give_up(struct zneigh_obj *obj, const struct ethaddr *mac)
{
	obj->noted = *mac;
	obj->given_up = true;
}

/* ---- the table ---- */

struct neigh_entry {
	struct zfdb_entry entry;
	struct zneigh_obj obj;
};

static struct zneigh_obj *obj_of(struct zfdb_entry *entry)
{
	return &container_of(entry, struct neigh_entry, entry)->obj;
}

static const struct zneigh_calls *neigh_calls(const struct zfdb_table *table)
{
	return container_of(table->calls, struct zneigh_calls, base);
}

struct zfdb_key zneigh_key(ifindex_t ifindex, int64_t incarnation, const struct ipaddr *ip)
{
	return (struct zfdb_key){ .ifindex = ifindex, .incarnation = incarnation, .ip = *ip };
}

/*
 * 169.254.0.1 is the next hop of IPv4 routes with an IPv6 one on any
 * interface, and somebody else's.
 */
static bool neigh_is_key(const struct zfdb_key *key)
{
	if (IS_IPADDR_V4(&key->ip) && key->ip.ipaddr_v4.s_addr == htonl(0xa9fe0001))
		return false;
	return !ipaddr_is_zero(&key->ip) && !ipaddr_is_mcast(&key->ip);
}

static struct zfdb_entry *neigh_make(void)
{
	struct neigh_entry *neigh = XCALLOC(MTYPE_ZNEIGH_ROW, sizeof(*neigh));

	neigh->entry.obj = &neigh->obj.base;
	return &neigh->entry;
}

static void neigh_free(struct zfdb_entry *entry)
{
	struct neigh_entry *neigh = container_of(entry, struct neigh_entry, entry);

	XFREE(MTYPE_ZNEIGH_ROW, neigh);
}

static void neigh_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct zneigh_event plain = {};

	/* what the table makes itself has no wish and no result */
	if (ev->kind == ZFDB_EV_SEND || ev->kind == ZFDB_EV_STOP || ev->kind == ZFDB_EV_ANSWER) {
		*todo = zneigh_step(obj_of(entry), container_of(ev, struct zneigh_event, base));
		return;
	}
	plain.base = *ev;
	*todo = zneigh_step(obj_of(entry), &plain);
}

/* obj is NULL if the address has none */
static bool known_here(const struct zneigh_obj *obj, const struct zneigh_facts *facts)
{
	return obj && facts->has_l2 && zfdb_row_known(obj->service, facts->service);
}

static struct zneigh_wish wish_now(struct zfdb_table *table, const struct zfdb_key *key,
				   const struct zneigh_obj *obj, uint32_t *service)
{
	static const struct ethaddr none;
	struct zneigh_facts facts = neigh_calls(table)->facts(table->arg, key,
							      obj ? &obj->noted : &none,
							      obj ? &obj->shown : &none);
	struct zneigh_wish wish;

	facts.given_up = obj && obj->given_up;
	facts.known = known_here(obj, &facts);
	if (service)
		*service = facts.service;
	wish = zneigh_wish(&facts);
	zneigh_wish_seen(&wish, &facts, obj);
	return wish;
}

static void neigh_send(struct zfdb_table *table, struct zfdb_entry *entry,
		       enum zfdb_event_kind kind)
{
	const struct zneigh_obj *obj = obj_of(entry);
	struct zneigh_event ev = { .kind = kind };
	struct zfdb_do todo;

	if (kind != ZFDB_EV_STOP || obj->state != ZFDB_SETTLED || obj->asleep)
		ev.wish = wish_now(table, &entry->key, obj, &ev.service);
	ev.start_over = neigh_calls(table)->start_over(table->arg);
	zfdb_table_step(table, entry, &ev.base, &todo);
	if (todo.send) {
		const struct zfdb_key key = entry->key;
		uint32_t request = neigh_calls(table)->send(table->arg, &key, &ev.wish);

		zfdb_table_queued(table, entry, request);
		if (!request && ev.wish.question)
			neigh_calls(table)->question_over(table->arg, &key, ev.wish.question, NULL);
	}
}

static const struct zfdb_kind neigh_kind = {
	.is_key = neigh_is_key,
	.make = neigh_make,
	.free = neigh_free,
	.step = neigh_step,
	.send = neigh_send,
	.waits = true,
};

void zneigh_table_init(struct zfdb_table *table, const struct zneigh_calls *calls, void *arg)
{
	zfdb_table_setup(table, &neigh_kind, &calls->base, arg);
}

void zneigh_table_kick(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	struct zneigh_wish wish;

	if (!entry) {
		if (table->stopped || !neigh_is_key(key))
			return;
		wish = wish_now(table, key, NULL, NULL);
		if (!wish_is_row(&wish) && wish.want != ZNEIGH_WANT_EMPTY &&
		    !((wish.ask || wish.question) && !is_zero_mac(&wish.mac)))
			return;
	}
	zfdb_table_kick_found(table, key, entry);
}

void zneigh_table_note(struct zfdb_table *table, const struct zfdb_key *key,
		       const struct ethaddr *mac)
{
	struct zfdb_entry *entry = zfdb_table_kicked(table, key);

	if (!entry)
		return;
	zneigh_note(obj_of(entry), mac);
	table->calls->wake(table->arg);
}

void zneigh_table_give_up(struct zfdb_table *table, const struct zfdb_key *key,
			  const struct ethaddr *mac)
{
	struct zfdb_entry *entry = zfdb_table_kicked(table, key);

	if (!entry)
		return;
	zneigh_give_up(obj_of(entry), mac);
	table->calls->wake(table->arg);
}

bool zneigh_is_over(const struct zneigh_obj *obj)
{
	return obj->state == ZFDB_SETTLED && !obj->stands && !obj->asleep && !obj->asked;
}

void zneigh_table_heard(struct zfdb_table *table, const struct zfdb_key *key,
			const struct zneigh_row *row, const struct zneigh_facts *facts)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	const struct zneigh_obj *obj = entry ? obj_of(entry) : NULL;
	/* nobody needs the object any more, as when its device ends */
	struct zfdb_event over = { .kind = ZFDB_EV_DEVICE_ENDED };
	struct zneigh_wish wish;
	struct zfdb_do todo;

	if (table->stopped || !neigh_is_key(key))
		return;
	if (entry)
		zneigh_shown(obj_of(entry), row);
	if (facts && (!obj || is_zero_mac(&obj->noted))) {
		struct zneigh_facts seen = *facts;

		seen.known = known_here(obj, facts);
		wish = zneigh_wish(&seen);
	} else {
		wish = wish_now(table, key, obj, NULL);
	}
	if (zneigh_as_wished(row, &wish) && !(obj && obj->again && wish_asks_again(&wish)) &&
	    (entry || !row_zebras(row))) {
		if (obj && zneigh_is_over(obj))
			zfdb_table_step(table, entry, &over, &todo);
		return;
	}
	zfdb_table_kick_found(table, key, entry);
	if (entry)
		return;
	entry = zfdb_table_entry(table, key);
	if (entry)
		zneigh_shown(obj_of(entry), row);
}

void zneigh_table_answer(struct zfdb_table *table, const struct zfdb_key *key, uint32_t request,
			 const struct zfdb_dev_result *result)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	struct zneigh_event ev = {
		.kind = ZFDB_EV_ANSWER,
		.request = request,
		.result = *result,
	};
	const struct zfdb_key about = *key;
	uint32_t question;
	struct zfdb_do todo;

	if (!entry)
		return;
	question = obj_of(entry)->sent.question;
	/* the object can end with the answer */
	if (zfdb_table_step(table, entry, &ev.base, &todo)) {
		if (todo.answered && result->outcome == ZFDB_DEV_REFUSED &&
		    zfdb_table_refused(table, result->err))
			neigh_calls(table)->refused(table->arg, key, &obj_of(entry)->sent,
						    result->err);
		zfdb_table_answered(table);
	}
	if (todo.answered && question)
		neigh_calls(table)->question_over(table->arg, &about, question, result);
}

const struct zneigh_obj *zneigh_table_find(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	return entry ? obj_of(entry) : NULL;
}
