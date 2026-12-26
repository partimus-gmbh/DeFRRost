// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every state of a bridge domain's binding to zebra that
 * bgp_evpn_bd_bind_step() reaches from the zero value, with a shadow of
 * whether the VNI is live that the actions keep (a publish sets it, an
 * unpublish clears it, a new VNI starts without it). Breadth first, every
 * input in every state, each state once, then every two inputs in a row
 * from every state reached. Every answer is checked against the table
 * below, and the rules after every step, each by name. No action can fail:
 * a publish always succeeds, a request not sent is the absence of its
 * input.
 *
 * A second walk joins the step with what it is for, one address that bgpd
 * tells zebra with one of two MACs, see struct joined.
 *
 * A third walk joins it with zebra's judge of the bridge domain, the time that
 * one gives an SVI outside of the tenant's VRF, and the kernel, see struct
 * whole, and runs again with one part of the wiring wrong at a time.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_bd_bind.h"
#include "bgpd/bgp_evpn_bd_link.h"
#include "zebra/zebra_evpn_place.h"

#define BINDS  (BGP_EVPN_BD_ENDED + 1)
#define INPUTS BGP_EVPN_BD_INPUTS

struct node {
	struct bgp_evpn_bd_bind_state state;
	/* the shadow: the VNI is live */
	bool live;
};

static const char *const bind_names[BINDS] = {
	[BGP_EVPN_BD_ABSENT] = "absent",
	[BGP_EVPN_BD_PRESENT] = "present",
	[BGP_EVPN_BD_STALE] = "stale",
	[BGP_EVPN_BD_ENDED] = "ended",
};

static const char *const input_names[INPUTS] = {
	[BGP_EVPN_BD_IN_MADE] = "made",
	[BGP_EVPN_BD_IN_ADD] = "add",
	[BGP_EVPN_BD_IN_ADD_OTHER_VRF] = "add for another VRF",
	[BGP_EVPN_BD_IN_DEL] = "del",
	[BGP_EVPN_BD_IN_ZEBRA_UP] = "zebra up",
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = "sync(complete)",
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = "sync(incomplete)",
	[BGP_EVPN_BD_IN_SENT] = "sent",
	[BGP_EVPN_BD_IN_COVERED] = "covered",
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = "new incarnation",
	[BGP_EVPN_BD_IN_RETIRE] = "retire",
};

/*
 * The table, by input and by the binding before (absent, present, held,
 * incompatible, stale): the binding after, what dropped becomes (k kept,
 * s set, c cleared) and the actions in order (P publish, R reinstall,
 * U unpublish, E recall, A ask, a ask where dropped was set, W want, S sweep with
 * the input's completeness, F free).
 */
struct cell {
	enum bgp_evpn_bd_bind next;
	char dropped;
	const char *actions;
};

#define AB BGP_EVPN_BD_ABSENT
#define PR BGP_EVPN_BD_PRESENT
#define ST BGP_EVPN_BD_STALE
#define EN BGP_EVPN_BD_ENDED

static const struct cell table[INPUTS][BGP_EVPN_BD_ENDED] = {
	/* made: only from the zero value, see refusals */
	[BGP_EVPN_BD_IN_MADE] = { { AB, 's', "W" }, { PR, 'k', "" }, { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_ADD] = { { PR, 'k', "Pa" }, { PR, 'k', "P" }, { PR, 'k', "RP" } },
	[BGP_EVPN_BD_IN_ADD_OTHER_VRF] = { { AB, 's', "" }, { AB, 's', "UE" }, { AB, 's', "UE" } },
	[BGP_EVPN_BD_IN_DEL] = { { AB, 'k', "" }, { AB, 'k', "UE" }, { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_ZEBRA_UP] = { { AB, 's', "" }, { ST, 's', "" }, { ST, 's', "" } },
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = { { AB, 'k', "" }, { PR, 'k', "S" }, { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = { { AB, 'k', "" }, { PR, 'k', "S" }, { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_SENT] = { { AB, 'c', "" }, { PR, 'c', "" }, { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_COVERED] = { { AB, 'c', "" }, { PR, 'c', "" }, { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = { { AB, 'k', "" }, { AB, 'k', "E" }, { AB, 'k', "E" } },
	[BGP_EVPN_BD_IN_RETIRE] = { { EN, 'k', "F" }, { EN, 'k', "UEF" }, { EN, 'k', "UEF" } },
};

static const char *const rules[] = {
#define TABLE 0
	"every answer is the table's",
#define LIVE_PUBLISHED 1
	"the VNI is live exactly while the binding is present or stale",
#define DROPPED_WRITERS 2
	"dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect and an add for another VRF",
#define ASK_EXACT 3
	"the replay is asked exactly where the binding goes present from absent with dropped set",
#define WANT_EXACT 4
	"the replay is wanted exactly at the make",
#define PUBLISH_BY_ADD 5
	"exactly an add publishes, a reinstall only from stale and right before the publish",
#define UNPUBLISH_EXACT 6
	"a publication is withdrawn exactly where the binding leaves present or stale, but for a new VNI",
#define QUIET_INPUTS 7
	"a request does nothing, a new VNI changes only the binding and withdraws nothing",
#define ZEBRA_UP_STALE 8
	"zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present",
#define ENDED_TERMINAL 9
	"nothing follows the end",
#define REFUSALS 10
	"the make comes only to the zero value, a refused input changes nothing",
#define ALL_REACHED 11
	"every binding with dropped set and clear is reached, and the end",
#define RECALL_EXACT 12
	"what zebra was told is recalled exactly where the binding leaves present or stale, a new VNI among them",
#define RECALL_ORDER 13
	"a recall stands behind the unpublish and before the free, never with a publish, an ask or a want",
#define JOINED_NONE 14
	"joined: nothing under way and not published, zebra has nothing of the VNI",
#define JOINED_SELECTION 15
	"joined: nothing under way and published in this zebra, zebra has what bgpd selected",
#define JOINED_SILENT 16
	"joined: no install leaves bgpd while the VNI is not live",
#define JOINED_MET 17
	"joined: a recall met each address in zebra, behind an install zebra had still to read, in a VNI made again",
#define WHOLE_REST 18
	"whole: nothing under way, published exactly with both at one commit and a VNI that has no SVI, one in the tenant's VRF, or one in default while that is missing or its time runs",
#define WHOLE_TIME 19
	"whole: the time runs only while the SVI is in default beside the tenant's VRF, and no longer than it is",
#define WHOLE_WORD 20
	"whole: a publication ends only by zebra's word, for the device, an SVI elsewhere, the end of the time or another VRF, or by a commit of bgpd",
#define WHOLE_NEW 21
	"whole: a bridge domain that did not serve never does with its SVI outside",
#define WHOLE_ALONE 22
	"whole: without zebra no publication ends or starts",
#define WHOLE_LINK 23
	"whole: at rest linked exactly while the SVI is in the tenant's VRF, and never by the VRF before",
#define WHOLE_MET 24
	"whole: a time that runs, its end, a VRF back under another number, a zebra that starts and an add for another VRF are met",
#define WHOLE_OTHER 25
	"whole: nothing is published by an add for another VRF than the tenant's as bgpd has it",
#define WHOLE_HOSTS 26
	"whole: nothing under way and published, bgpd has zebra's hosts",
#define WHOLE_SHOWN 27
	"whole: nothing under way and published, bgpd shows of the SVI what the kernel has",
};

#define RULES array_size(rules)

static unsigned long broken[RULES];
static char first_broken[RULES][200];

static void rule(int r, bool ok, const char *what)
{
	if (ok)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}

static bool published(enum bgp_evpn_bd_bind bind)
{
	return bind == BGP_EVPN_BD_PRESENT || bind == BGP_EVPN_BD_STALE;
}

static bool has(const struct bgp_evpn_bd_bind_out *out, enum bgp_evpn_bd_action action)
{
	for (int k = 0; k < out->n; k++)
		if (out->actions[k] == action)
			return true;
	return false;
}

static bool is_sweep(enum bgp_evpn_bd_action action)
{
	return action == BGP_EVPN_BD_DO_SWEEP_COMPLETE || action == BGP_EVPN_BD_DO_SWEEP_INCOMPLETE;
}

static char letter(enum bgp_evpn_bd_action action)
{
	switch (action) {
	case BGP_EVPN_BD_DO_PUBLISH:
		return 'P';
	case BGP_EVPN_BD_DO_REINSTALL:
		return 'R';
	case BGP_EVPN_BD_DO_UNPUBLISH:
		return 'U';
	case BGP_EVPN_BD_DO_RECALL:
		return 'E';
	case BGP_EVPN_BD_DO_ASK:
		return 'A';
	case BGP_EVPN_BD_DO_WANT:
		return 'W';
	case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
	case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		return 'S';
	case BGP_EVPN_BD_DO_FREE:
		return 'F';
	}
	return '?';
}

/* The table's answer for state at input, as the actions' letters, against out. */
static bool table_holds(struct bgp_evpn_bd_bind_state state, enum bgp_evpn_bd_bind_input input,
			const struct bgp_evpn_bd_bind_out *out)
{
	const struct cell *cell = &table[input][state.bind];
	bool dropped = cell->dropped == 's' ? true : cell->dropped == 'c' ? false : state.dropped;
	char want[8], got[8];
	int n = 0;

	for (const char *a = cell->actions; *a; a++) {
		if (*a == 'a') {
			if (state.dropped)
				want[n++] = 'A';
			continue;
		}
		want[n++] = *a;
	}
	want[n] = '\0';
	for (n = 0; n < out->n; n++)
		got[n] = letter(out->actions[n]);
	got[n] = '\0';
	if (has(out, BGP_EVPN_BD_DO_SWEEP_COMPLETE) !=
	    (input == BGP_EVPN_BD_IN_SYNC_COMPLETE && strchr(want, 'S')))
		return false;
	return out->next.bind == cell->next && out->next.dropped == dropped && !strcmp(want, got);
}

/* Whether input is refused in state. */
static bool refusal(struct bgp_evpn_bd_bind_state state, enum bgp_evpn_bd_bind_input input)
{
	if (state.bind == BGP_EVPN_BD_ENDED)
		return true;
	return input == BGP_EVPN_BD_IN_MADE && (state.bind != BGP_EVPN_BD_ABSENT || state.dropped);
}

/* The step of from at input, its rules checked; to the next node. */
static void step(const struct node *from, enum bgp_evpn_bd_bind_input input, struct node *to)
{
	struct bgp_evpn_bd_bind_state s = from->state;
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(s, input);
	struct bgp_evpn_bd_bind_state n = out.next;
	bool set, clear;
	char what[200];

	snprintfrr(what, sizeof(what), "%s%s, live %d, %s", bind_names[s.bind],
		   s.dropped ? " dropped" : "", from->live, input_names[input]);

	*to = *from;
	if (refusal(s, input)) {
		rule(REFUSALS,
		     out.refused && out.n == 0 && n.bind == s.bind && n.dropped == s.dropped, what);
		rule(ENDED_TERMINAL,
		     s.bind != BGP_EVPN_BD_ENDED || (out.refused && n.bind == s.bind), what);
		return;
	}
	rule(REFUSALS, !out.refused, what);
	to->state = n;
	for (int k = 0; k < out.n; k++) {
		if (out.actions[k] == BGP_EVPN_BD_DO_PUBLISH)
			to->live = true;
		if (out.actions[k] == BGP_EVPN_BD_DO_UNPUBLISH)
			to->live = false;
	}
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION)
		to->live = false;

	rule(TABLE, table_holds(s, input, &out), what);
	rule(LIVE_PUBLISHED, to->live == published(n.bind), what);

	clear = input == BGP_EVPN_BD_IN_SENT || input == BGP_EVPN_BD_IN_COVERED;
	set = input == BGP_EVPN_BD_IN_MADE || input == BGP_EVPN_BD_IN_ZEBRA_UP ||
	      input == BGP_EVPN_BD_IN_ADD_OTHER_VRF;
	rule(DROPPED_WRITERS, clear ? !n.dropped : set ? n.dropped : n.dropped == s.dropped, what);

	rule(ASK_EXACT,
	     has(&out, BGP_EVPN_BD_DO_ASK) ==
		     (s.bind == BGP_EVPN_BD_ABSENT && n.bind == BGP_EVPN_BD_PRESENT && s.dropped),
	     what);

	rule(WANT_EXACT, has(&out, BGP_EVPN_BD_DO_WANT) == (input == BGP_EVPN_BD_IN_MADE), what);

	rule(PUBLISH_BY_ADD, has(&out, BGP_EVPN_BD_DO_PUBLISH) == (input == BGP_EVPN_BD_IN_ADD),
	     what);
	for (int k = 0; k < out.n; k++)
		if (out.actions[k] == BGP_EVPN_BD_DO_REINSTALL)
			rule(PUBLISH_BY_ADD,
			     s.bind == BGP_EVPN_BD_STALE && k + 1 < out.n &&
				     out.actions[k + 1] == BGP_EVPN_BD_DO_PUBLISH,
			     what);

	rule(UNPUBLISH_EXACT,
	     has(&out, BGP_EVPN_BD_DO_UNPUBLISH) == (published(s.bind) && !published(n.bind) &&
						     input != BGP_EVPN_BD_IN_NEW_INCARNATION),
	     what);

	if (input == BGP_EVPN_BD_IN_SENT || input == BGP_EVPN_BD_IN_COVERED)
		rule(QUIET_INPUTS, out.n == 0 && n.bind == s.bind, what);
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION)
		rule(QUIET_INPUTS,
		     out.n == has(&out, BGP_EVPN_BD_DO_RECALL) && n.dropped == s.dropped, what);

	rule(RECALL_EXACT,
	     has(&out, BGP_EVPN_BD_DO_RECALL) == (published(s.bind) && !published(n.bind)), what);
	for (int k = 0; k < out.n; k++) {
		if (out.actions[k] != BGP_EVPN_BD_DO_RECALL)
			continue;
		rule(RECALL_ORDER,
		     (k ? out.actions[k - 1] == BGP_EVPN_BD_DO_UNPUBLISH
			: input == BGP_EVPN_BD_IN_NEW_INCARNATION) &&
			     (k + 1 == out.n || out.actions[k + 1] == BGP_EVPN_BD_DO_FREE) &&
			     !has(&out, BGP_EVPN_BD_DO_PUBLISH) &&
			     !has(&out, BGP_EVPN_BD_DO_ASK) && !has(&out, BGP_EVPN_BD_DO_WANT),
		     what);
	}

	if (input == BGP_EVPN_BD_IN_ZEBRA_UP)
		rule(ZEBRA_UP_STALE,
		     (n.bind == BGP_EVPN_BD_ABSENT || n.bind == BGP_EVPN_BD_STALE) && n.dropped,
		     what);
	for (int k = 0; k < out.n; k++)
		if (is_sweep(out.actions[k]))
			rule(ZEBRA_UP_STALE,
			     s.bind == BGP_EVPN_BD_PRESENT &&
				     (out.actions[k] == BGP_EVPN_BD_DO_SWEEP_COMPLETE) ==
					     (input == BGP_EVPN_BD_IN_SYNC_COMPLETE),
			     what);
	if ((input == BGP_EVPN_BD_IN_SYNC_COMPLETE || input == BGP_EVPN_BD_IN_SYNC_INCOMPLETE) &&
	    s.bind == BGP_EVPN_BD_PRESENT)
		rule(ZEBRA_UP_STALE, out.n == 1 && is_sweep(out.actions[0]), what);
}

static unsigned int encode(const struct node *node)
{
	return (node->state.bind * 2 + node->state.dropped) * 2 + node->live;
}

#define CODES (BINDS * 4)

/*
 * The step joined with bgpd's selection of one address of the VNI, bgpd's
 * queue to zebra, the two streams and zebra's row for the address. What
 * the row has to be is the selection as the events made it, never what the
 * step says. Every event in every state, breadth first to the end.
 */
enum mac { MAC_NONE = 0, MAC_A, MAC_B, MACS };

/* bgpd's queue holds one place for the address, a withdrawal keeps an install zebra was not told */
enum slot {
	SLOT_EMPTY = 0,
	SLOT_INSTALL, /* + MAC_A or MAC_B - 1 */
	SLOT_DELETE = SLOT_INSTALL + 2,
	SLOT_INSTALL_DELETE = SLOT_DELETE + 2,
	SLOTS = SLOT_INSTALL_DELETE + 2,
};

/* A stream is its messages as the digits of a number, the oldest the lowest, 0: no more */
enum to_zebra { TELL_INSTALL = 1, TELL_DELETE = TELL_INSTALL + 2, TELL_RECALL = 5, TELLS };
enum to_bgpd { SAY_DEL = 1, SAY_ADD, SAY_SYNC, SAYS };
#define TELL_CODES (TELLS * TELLS * TELLS)
#define SAY_CODES  (SAYS * SAYS)

struct joined {
	struct bgp_evpn_bd_bind_state state;
	bool live;
	enum mac selected;
	unsigned int slot;
	unsigned int tell;
	unsigned int say;
	/* zebra has the VNI, and the MAC of its row for the address */
	bool vni;
	enum mac row;
};

#define JOINED_CODES (BINDS * 2 * 2 * MACS * SLOTS * TELL_CODES * SAY_CODES * 2 * MACS)

static unsigned int joined_encode(const struct joined *j)
{
	unsigned int code = j->state.bind;

	code = code * 2 + j->state.dropped;
	code = code * 2 + j->live;
	code = code * MACS + j->selected;
	code = code * SLOTS + j->slot;
	code = code * TELL_CODES + j->tell;
	code = code * SAY_CODES + j->say;
	code = code * 2 + j->vni;
	return code * MACS + j->row;
}

static void joined_decode(unsigned int code, struct joined *j)
{
	j->row = code % MACS;
	code /= MACS;
	j->vni = code % 2;
	code /= 2;
	j->say = code % SAY_CODES;
	code /= SAY_CODES;
	j->tell = code % TELL_CODES;
	code /= TELL_CODES;
	j->slot = code % SLOTS;
	code /= SLOTS;
	j->selected = code % MACS;
	code /= MACS;
	j->live = code % 2;
	code /= 2;
	j->state.dropped = code % 2;
	j->state.bind = code / 2;
}

/* A message at the end of a stream with room for codes: false where it is full. */
static bool stream_put_last(unsigned int *stream, unsigned int message, unsigned int base,
			    unsigned int codes)
{
	unsigned int place = 1;

	while (*stream / place)
		place *= base;
	if (place >= codes)
		return false;
	*stream += message * place;
	return true;
}

static unsigned int stream_take(unsigned int *stream, unsigned int base)
{
	unsigned int message = *stream % base;

	*stream /= base;
	return message;
}

static bool tell(struct joined *j, unsigned int message)
{
	return stream_put_last(&j->tell, message, TELLS, TELL_CODES);
}

static bool say(struct joined *j, unsigned int message)
{
	return stream_put_last(&j->say, message, SAYS, SAY_CODES);
}

static const char *joined_text(const struct joined *j, const char *event)
{
	static char text[200];

	snprintfrr(text, sizeof(text),
		   "%s%s, live %d, selected %d, slot %u, to zebra %u, to bgpd %u, zebra %d row %d, %s",
		   bind_names[j->state.bind], j->state.dropped ? " dropped" : "", j->live,
		   j->selected, j->slot, j->tell, j->say, j->vni, j->row, event);
	return text;
}

/* One input of the step with its actions: false where a stream has no room for them. */
static bool joined_input(struct joined *j, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(j->state, input);

	if (out.refused)
		return false;
	j->state = out.next;
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION) {
		/* the VNI ended with its table, its selection and its places in the queue */
		j->live = false;
		j->selected = MAC_NONE;
		j->slot = SLOT_EMPTY;
	}
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
			j->live = true;
			break;
		case BGP_EVPN_BD_DO_REINSTALL:
			if (j->selected)
				j->slot = SLOT_INSTALL + j->selected - 1;
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			j->live = false;
			j->selected = MAC_NONE;
			j->slot = SLOT_EMPTY;
			break;
		case BGP_EVPN_BD_DO_RECALL:
			if (!tell(j, TELL_RECALL))
				return false;
			break;
		case BGP_EVPN_BD_DO_ASK:
		case BGP_EVPN_BD_DO_WANT:
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		case BGP_EVPN_BD_DO_FREE:
			break;
		}
	}
	return true;
}

/* bgpd selects mac for the address, MAC_NONE: no route is left. */
static bool joined_select(struct joined *j, enum mac mac)
{
	if (!j->live || j->selected == mac)
		return false;
	if (mac)
		j->slot = SLOT_INSTALL + mac - 1;
	else if (j->slot == SLOT_INSTALL + (unsigned int)j->selected - 1)
		j->slot = SLOT_INSTALL_DELETE + j->selected - 1;
	else
		j->slot = SLOT_DELETE + j->selected - 1;
	j->selected = mac;
	return true;
}

/* bgpd's queue runs. */
static bool joined_queue(struct joined *j)
{
	struct joined was = *j;
	unsigned int slot = j->slot;

	if (slot == SLOT_EMPTY)
		return false;
	j->slot = SLOT_EMPTY;
	if (slot >= SLOT_INSTALL_DELETE) {
		slot -= SLOT_INSTALL_DELETE;
		rule(JOINED_SILENT, j->live, joined_text(&was, "the queue"));
		return tell(j, TELL_INSTALL + slot) && tell(j, TELL_DELETE + slot);
	}
	if (slot >= SLOT_DELETE)
		return tell(j, TELL_DELETE + slot - SLOT_DELETE);
	rule(JOINED_SILENT, j->live, joined_text(&was, "the queue"));
	return tell(j, TELL_INSTALL + slot - SLOT_INSTALL);
}

/* A recall met zebra's row with A, with B, with nothing, and an install in the VNI made again. */
static bool recall_met[MACS], recall_met_new_vni;

/* zebra reads one message. */
static bool joined_zebra_reads(struct joined *j)
{
	unsigned int message;

	if (!j->tell)
		return false;
	message = stream_take(&j->tell, TELLS);
	if (!j->vni)
		return true;
	if (message == TELL_RECALL) {
		recall_met[j->row] = true;
		/* bgpd has still to read that the VNI ended and is there again */
		if (j->row && j->say == SAY_ADD)
			recall_met_new_vni = true;
		j->row = MAC_NONE;
	} else if (message >= TELL_DELETE) {
		/* a withdrawal names a MAC: of another one than the row's it changes nothing */
		if (j->row == message - TELL_DELETE + MAC_A)
			j->row = MAC_NONE;
	} else {
		j->row = message - TELL_INSTALL + MAC_A;
	}
	return true;
}

/* bgpd reads one message. */
static bool joined_bgpd_reads(struct joined *j)
{
	if (!j->say)
		return false;
	switch (stream_take(&j->say, SAYS)) {
	case SAY_DEL:
		return joined_input(j, BGP_EVPN_BD_IN_DEL);
	case SAY_ADD:
		return joined_input(j, BGP_EVPN_BD_IN_ADD);
	default:
		return joined_input(j, BGP_EVPN_BD_IN_SYNC_COMPLETE);
	}
}

/* A new zebra has the VNI (say: its add) or not (0), and tells bgpd all there is. */
static bool joined_zebra_restarts(struct joined *j, unsigned int message)
{
	j->tell = 0;
	j->say = 0;
	j->vni = message;
	j->row = MAC_NONE;
	return joined_input(j, BGP_EVPN_BD_IN_ZEBRA_UP) && (!message || say(j, message)) &&
	       say(j, SAY_SYNC);
}

/* Event number event of j; false where it cannot come. */
static bool joined_event(struct joined *j, unsigned int event)
{
	switch (event) {
	case 0:
	case 1:
	case 2:
		return joined_select(j, event);
	case 3:
		return joined_queue(j);
	case 4:
		return joined_zebra_reads(j);
	case 5:
		return joined_bgpd_reads(j);
	case 6:
		/* zebra ends the VNI with its rows */
		if (!j->vni)
			return false;
		j->vni = false;
		j->row = MAC_NONE;
		return say(j, SAY_DEL);
	case 7:
		/* zebra makes the VNI, or says it again with another SVI */
		j->vni = true;
		return say(j, SAY_ADD);
	case 8:
	case 9:
		return joined_zebra_restarts(j, event == 8 ? 0 : SAY_ADD);
	case 10:
		return joined_input(j, BGP_EVPN_BD_IN_SENT);
	case 11:
		return joined_input(j, BGP_EVPN_BD_IN_NEW_INCARNATION);
	default:
		return joined_input(j, BGP_EVPN_BD_IN_RETIRE);
	}
}

#define JOINED_EVENTS 13

static void joined_walk(void)
{
	unsigned int *queue = calloc(JOINED_CODES, sizeof(*queue)), head = 0, tail = 0, code;
	bool *seen = calloc(JOINED_CODES, sizeof(*seen));
	struct joined from, to;

	assert(queue && seen);
	memset(&from, 0, sizeof(from));
	assert(joined_input(&from, BGP_EVPN_BD_IN_MADE));
	queue[tail++] = joined_encode(&from);
	seen[queue[0]] = true;
	while (head != tail) {
		joined_decode(queue[head++], &from);
		if (from.vni && !from.tell && !from.say && !from.slot) {
			if (!from.live)
				rule(JOINED_NONE, !from.row, joined_text(&from, "at rest"));
			else if (from.state.bind != BGP_EVPN_BD_STALE)
				rule(JOINED_SELECTION, from.row == from.selected,
				     joined_text(&from, "at rest"));
		}
		for (unsigned int event = 0; event < JOINED_EVENTS; event++) {
			to = from;
			if (!joined_event(&to, event))
				continue;
			code = joined_encode(&to);
			if (seen[code])
				continue;
			seen[code] = true;
			queue[tail++] = code;
		}
	}
	rule(JOINED_MET,
	     recall_met[MAC_NONE] && recall_met[MAC_A] && recall_met[MAC_B] && recall_met_new_vni,
	     "the recalls zebra read");
	printf("bd binding joined with one address: %u states\n", tail);
	free(queue);
	free(seen);
}

/*
 * The third walk: a tenant whose Linux VRF is RED or BLUE, which a commit
 * changes in zebra and in bgpd one behind the other, in either order; the VRF
 * RED that goes and is made again, each time under the other of two numbers,
 * and BLUE, which stays; the SVI, which the kernel puts into the default VRF
 * when RED goes or an operator moves, and the device of the VNI; zebra, which
 * looks at the bridge domain behind each change, gives an SVI outside of the
 * tenant's VRF its time (zevpn_svi_wait_step()), has a word for it
 * (zevpn_svi_word()) and writes what changed into one stream; bgpd, which
 * reads one message and makes the step; the connection, lost and made; a
 * start of zebra and one of bgpd. Every event in every state, breadth first
 * to the end. What has to be published is asked of the kernel, in the walk's
 * own words, never of a step.
 */
enum place { SVI_NONE = 0, SVI_RED_A, SVI_RED_B, SVI_DEFAULT, SVI_BLUE, PLACES };

static const char *const place_names[PLACES] = {
	[SVI_NONE] = "none",	      [SVI_RED_A] = "in RED", [SVI_RED_B] = "in RED (2)",
	[SVI_DEFAULT] = "in default", [SVI_BLUE] = "in BLUE",
};

/*
 * What an add says of the SVI. "Routed" is one word: in which VRF, and under
 * which number, is what the walk knows and no message has.
 */
enum kind { NO_SVI = 0, NO_VRF, OUTSIDE, ROUTED_RED_A, ROUTED_RED_B, ROUTED_BLUE, KINDS };

static enum zapi_evpn_svi kind_word(enum kind kind)
{
	return kind == NO_SVI	 ? ZAPI_EVPN_SVI_NONE
	       : kind == NO_VRF	 ? ZAPI_EVPN_SVI_NO_VRF
	       : kind == OUTSIDE ? ZAPI_EVPN_SVI_OUTSIDE
				 : ZAPI_EVPN_SVI_ROUTED;
}

/* zebra's messages: an add with its kind, for BLUE or RED, with the hosts or without them */
#define ADDS (KINDS * 2 * 2)
enum word {
	WORD_ADD = 1,
	WORD_RED_A = WORD_ADD + ADDS,
	WORD_RED_B,
	WORD_RED_GONE,
	WORD_DEL,
	WORD_SYNC
};
#define WORD_BITS  5
#define STREAM_MAX 5
/* the ticks that an SVI may be outside */
#define TICKS 2

static bool is_add(unsigned int word)
{
	return word >= WORD_ADD && word < WORD_ADD + ADDS;
}

static enum kind add_kind(unsigned int word)
{
	return (word - WORD_ADD) / 4;
}

static bool add_blue(unsigned int word)
{
	return (word - WORD_ADD) & 2;
}

static bool add_hosts(unsigned int word)
{
	return (word - WORD_ADD) & 1;
}

struct whole {
	/* the tenant's VRF is BLUE, as zebra and as bgpd have applied it */
	bool zebra_blue;
	bool bgpd_blue;
	/* the kernel: RED is there, the number it has or had last, the SVI, the device */
	bool red;
	unsigned int number;
	enum place svi;
	bool device;
	/* the ticks since the SVI is outside, no more than TICKS */
	unsigned int outside;
	/* zebra: its time and the ticks of that, whether it serves, the last word of the VNI */
	struct zevpn_svi_wait wait;
	unsigned int ticks;
	bool serves;
	unsigned int said;
	/* zebra's messages bgpd has still to read, the oldest lowest */
	unsigned int stream;
	bool connected;
	/* bgpd: the binding, what was said of the SVI of the VNI it published, the hosts */
	struct bgp_evpn_bd_bind_state state;
	bool live;
	enum kind told;
	bool hosts;
	/* the VRF RED as zebra gave it */
	bool has_red;
	unsigned int red_number;
};

/* one part of the wiring wrong, each found by the rule beside it */
enum fault {
	FAULT_NONE = 0,
	RED_END_UNSEEN,
	RED_BACK_UNSEEN,
	NO_TIME,
	TIME_STARTS_AGAIN,
	TIME_FOR_A_NEW_ONE,
	END_UNTOLD,
	SVI_UNTOLD,
	LINK_ANYWHERE,
	DEL_ENDS_NOTHING,
	OTHER_VRF_TAKEN,
	OTHER_VRF_SKIPPED,
	HOSTS_FORGOTTEN,
	VRF_NOT_COMPARED,
	FAULTS,
};

static enum fault fault;

static const struct {
	const char *name;
	int rule;
} faults[FAULTS] = {
	[RED_END_UNSEEN] = { "zebra does not look when the VRF ends", WHOLE_REST },
	[RED_BACK_UNSEEN] = { "zebra does not look when the VRF is back", WHOLE_REST },
	[NO_TIME] = { "an SVI outside gets no time", WHOLE_WORD },
	[TIME_STARTS_AGAIN] = { "each look starts the time again", WHOLE_TIME },
	[TIME_FOR_A_NEW_ONE] = { "a bridge domain that did not serve gets the time", WHOLE_NEW },
	[END_UNTOLD] = { "the end of the time is not told", WHOLE_REST },
	[SVI_UNTOLD] = { "another word for the SVI is not told to the VNI", WHOLE_SHOWN },
	[LINK_ANYWHERE] = { "a link does not ask for the word for the SVI", WHOLE_LINK },
	[DEL_ENDS_NOTHING] = { "zebra's delete ends no publication", WHOLE_REST },
	[OTHER_VRF_TAKEN] = { "an add for another VRF publishes", WHOLE_OTHER },
	[OTHER_VRF_SKIPPED] = { "an add for another VRF ends no publication", WHOLE_REST },
	[HOSTS_FORGOTTEN] = { "the hosts behind an add for another VRF are not asked again",
			      WHOLE_HOSTS },
	[VRF_NOT_COMPARED] = { "zebra does not tell another VRF alone", WHOLE_REST },
};

static unsigned long long whole_encode(const struct whole *w)
{
	/* no code is 0, the set's empty place */
	unsigned long long code = 1ULL << (WORD_BITS * STREAM_MAX) | w->stream;

	code = code << 1 | w->zebra_blue;
	code = code << 1 | w->bgpd_blue;
	code = code << 1 | w->red;
	code = code << 1 | w->number;
	code = code << 3 | w->svi;
	code = code << 1 | w->device;
	code = code << 2 | w->outside;
	code = code << 1 | w->wait.runs;
	code = code << 1 | w->wait.over;
	code = code << 2 | w->ticks;
	code = code << 1 | w->serves;
	code = code << 5 | w->said;
	code = code << 1 | w->connected;
	code = code << 2 | w->state.bind;
	code = code << 1 | w->state.dropped;
	code = code << 1 | w->live;
	code = code << 3 | w->told;
	code = code << 1 | w->hosts;
	code = code << 1 | w->has_red;
	return code << 1 | w->red_number;
}

static unsigned int take_bits(unsigned long long *code, unsigned int bits)
{
	unsigned int value = *code & ((1U << bits) - 1);

	*code >>= bits;
	return value;
}

static void whole_decode(unsigned long long code, struct whole *w)
{
	*w = (struct whole){};
	w->red_number = take_bits(&code, 1);
	w->has_red = take_bits(&code, 1);
	w->hosts = take_bits(&code, 1);
	w->told = take_bits(&code, 3);
	w->live = take_bits(&code, 1);
	w->state.dropped = take_bits(&code, 1);
	w->state.bind = take_bits(&code, 2);
	w->connected = take_bits(&code, 1);
	w->said = take_bits(&code, 5);
	w->serves = take_bits(&code, 1);
	w->ticks = take_bits(&code, 2);
	w->wait.over = take_bits(&code, 1);
	w->wait.runs = take_bits(&code, 1);
	w->outside = take_bits(&code, 2);
	w->device = take_bits(&code, 1);
	w->svi = take_bits(&code, 3);
	w->number = take_bits(&code, 1);
	w->red = take_bits(&code, 1);
	w->bgpd_blue = take_bits(&code, 1);
	w->zebra_blue = take_bits(&code, 1);
	w->stream = take_bits(&code, WORD_BITS * STREAM_MAX);
}

static const char *whole_text(const struct whole *w, const char *event)
{
	static char text[400];

	snprintfrr(text, sizeof(text),
		   "%s, BLUE at zebra %d, at bgpd %d, RED %d.%u, SVI %s, device %d, outside %u, zebra serves %d, time %d.%u over %d, said %u, stream %x, connected %d, binding %s%s, live %d, told %u, hosts %d, has RED %d.%u",
		   event, w->zebra_blue, w->bgpd_blue, w->red, w->number, place_names[w->svi],
		   w->device, w->outside, w->serves, w->wait.runs, w->ticks, w->wait.over, w->said,
		   w->stream, w->connected, bind_names[w->state.bind],
		   w->state.dropped ? " dropped" : "", w->live, w->told, w->hosts, w->has_red,
		   w->red_number);
	return text;
}

/* Rule r of w, which event made. */
static void whole_rule(int r, bool ok, const char *event, const struct whole *w)
{
	if (!ok)
		rule(r, false, whole_text(w, event));
}

/* zebra writes one message, without a connection none: false where the stream is full. */
static bool whole_say(struct whole *w, unsigned int word)
{
	unsigned int k = 0;

	if (!w->connected)
		return true;
	while (w->stream >> (WORD_BITS * k))
		k++;
	if (k == STREAM_MAX)
		return false;
	w->stream |= word << (WORD_BITS * k);
	return true;
}

/* The VRF of the tenant is there, and the SVI is in it, for BLUE or for RED */
static bool whole_runs(const struct whole *w, bool blue)
{
	return blue || w->red;
}

static bool whole_in(const struct whole *w, bool blue)
{
	return blue ? w->svi == SVI_BLUE : w->red && (w->svi == SVI_RED_A || w->svi == SVI_RED_B);
}

/* The SVI of the VNI is up in the default VRF and the tenant's VRF is there */
static bool whole_outside(const struct whole *w)
{
	return w->device && w->svi == SVI_DEFAULT && whole_runs(w, w->zebra_blue);
}

/* The word that zebra has without the time: of a tenant's VRF that ended no SVI is in it */
static enum zevpn_word whole_word(const struct whole *w)
{
	if (!w->device)
		return ZEVPN_PLACE_NO_VXLAN_DEVICE;
	if (w->svi != SVI_NONE && w->svi != SVI_DEFAULT && !whole_in(w, w->zebra_blue))
		return ZEVPN_PLACE_VRF_MISMATCH;
	return ZEVPN_PLACE_UP;
}

/* The add of a VNI that is up, by zebra's own word for the SVI */
static unsigned int whole_add(const struct whole *w, bool hosts)
{
	const struct zevpn_svi_facts facts = {
		.tenant = true,
		.up = w->svi != SVI_NONE,
		.vrf_runs = whole_runs(w, w->zebra_blue),
		.in_vrf = whole_in(w, w->zebra_blue),
	};
	enum kind kind = NO_SVI;

	switch (zevpn_svi_word(&facts)) {
	case ZAPI_EVPN_SVI_NO_TENANT:
	case ZAPI_EVPN_SVI_NONE:
		break;
	case ZAPI_EVPN_SVI_NO_VRF:
		kind = NO_VRF;
		break;
	case ZAPI_EVPN_SVI_OUTSIDE:
		kind = OUTSIDE;
		break;
	case ZAPI_EVPN_SVI_ROUTED:
		kind = w->svi == SVI_BLUE ? ROUTED_BLUE : ROUTED_RED_A + w->svi - SVI_RED_A;
		break;
	}
	return WORD_ADD + 4 * kind + 2 * w->zebra_blue + hosts;
}

/* zebra looks, and says what changed, or all that is up where bgpd asked. */
static bool whole_look(struct whole *w, bool asked)
{
	const bool ran = w->wait.runs, serves = w->serves || fault == TIME_FOR_A_NEW_ONE;
	const enum zevpn_word word = whole_word(w);
	unsigned int said = 0;
	bool hosts;

	w->wait.since = 0;
	w->wait = zevpn_svi_wait_step(&w->wait, whole_outside(w), serves && fault != NO_TIME,
				      ZEVPN_SVI_WAIT_USEC / TICKS * w->ticks);
	w->wait.since = 0;
	if (!w->wait.runs || !ran || fault == TIME_STARTS_AGAIN)
		w->ticks = 0;
	whole_rule(WHOLE_NEW,
		   w->serves || !whole_outside(w) ||
			   zevpn_svi_wait_word(&w->wait, word) != ZEVPN_PLACE_UP,
		   "a look", w);
	w->serves = zevpn_svi_wait_word(&w->wait, word) == ZEVPN_PLACE_UP;
	if (w->serves)
		said = whole_add(w, false);
	if (!said && w->said) {
		whole_rule(WHOLE_WORD,
			   word != ZEVPN_PLACE_UP || (whole_outside(w) && w->outside == TICKS),
			   "a delete", w);
		w->said = 0;
		return (fault == END_UNTOLD && word == ZEVPN_PLACE_UP) || whole_say(w, WORD_DEL);
	}
	if (fault == VRF_NOT_COMPARED && said && w->said && add_kind(said) == add_kind(w->said))
		w->said = said;
	if (!said || (!asked && said == w->said))
		return true;
	/* the hosts go behind the add of a VNI that bgpd did not have, or that it asked for */
	hosts = asked || !w->said;
	w->said = said;
	return whole_say(w, whole_add(w, hosts));
}

/* A change of the kernel: zebra looks behind it. */
static bool whole_changed(struct whole *w)
{
	if (!whole_outside(w))
		w->outside = 0;
	return whole_look(w, false);
}

/* One input with its actions: false where zebra's answer finds no room. */
static bool whole_input(struct whole *w, enum bgp_evpn_bd_bind_input input, unsigned int add)
{
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(w->state, input);
	const bool was = w->live;

	assert(!out.refused);
	if (fault == HOSTS_FORGOTTEN && input == BGP_EVPN_BD_IN_ADD_OTHER_VRF)
		out.next.dropped = w->state.dropped;
	w->state = out.next;
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
			w->live = true;
			if (!was || fault != SVI_UNTOLD)
				w->told = add_kind(add);
			w->hosts |= add_hosts(add);
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			w->live = false;
			w->told = NO_SVI;
			w->hosts = false;
			break;
		case BGP_EVPN_BD_DO_ASK:
		case BGP_EVPN_BD_DO_WANT:
			if (!w->connected)
				break;
			w->state = bgp_evpn_bd_bind_step(w->state, BGP_EVPN_BD_IN_SENT).next;
			if (!whole_look(w, true))
				return false;
			break;
		case BGP_EVPN_BD_DO_REINSTALL:
		case BGP_EVPN_BD_DO_RECALL:
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		case BGP_EVPN_BD_DO_FREE:
			break;
		}
	}
	return true;
}

/* bgpd's connection is made: the full replay is asked, zebra says all there is. */
static bool whole_connect(struct whole *w)
{
	w->connected = true;
	w->stream = 0;
	w->state = bgp_evpn_bd_bind_step(w->state, BGP_EVPN_BD_IN_COVERED).next;
	return (!w->red || whole_say(w, WORD_RED_A + w->number)) && whole_look(w, true) &&
	       whole_say(w, WORD_SYNC);
}

static void whole_object_ends(struct whole *w)
{
	w->state = (struct bgp_evpn_bd_bind_state){};
	w->live = false;
	w->told = NO_SVI;
	w->hosts = false;
}

static bool whole_bgpd_starts(struct whole *w)
{
	whole_object_ends(w);
	w->has_red = false;
	w->red_number = 0;
	w->connected = false;
	return whole_input(w, BGP_EVPN_BD_IN_MADE, 0) && whole_connect(w);
}

/* bgpd reads word. */
static bool whole_read(struct whole *w, unsigned int word)
{
	switch (word) {
	case WORD_RED_A:
	case WORD_RED_B:
		/* bgpd does not live with a VRF under another number: it starts anew */
		if (w->has_red && w->red_number != word - WORD_RED_A)
			return whole_bgpd_starts(w);
		w->has_red = true;
		w->red_number = word - WORD_RED_A;
		return true;
	case WORD_RED_GONE:
		w->has_red = false;
		w->red_number = 0;
		return true;
	case WORD_DEL:
		return fault == DEL_ENDS_NOTHING || whole_input(w, BGP_EVPN_BD_IN_DEL, 0);
	case WORD_SYNC:
		return whole_input(w, BGP_EVPN_BD_IN_SYNC_COMPLETE, 0);
	default:
		if (add_blue(word) == w->bgpd_blue || fault == OTHER_VRF_TAKEN)
			return whole_input(w, BGP_EVPN_BD_IN_ADD, word);
		return fault == OTHER_VRF_SKIPPED ||
		       whole_input(w, BGP_EVPN_BD_IN_ADD_OTHER_VRF, word);
	}
}

enum whole_event {
	/* the kernel takes the SVI out of RED in front of its end, or behind it */
	RED_ENDS = 0,
	RED_ENDS_FIRST,
	RED_MADE,
	/* the SVI goes, or is put into RED, the default VRF, BLUE */
	SVI_ENDS,
	SVI_TO_RED,
	SVI_TO_DEFAULT,
	SVI_TO_BLUE,
	DEVICE,
	READ,
	/* a commit without anything of the tenant, one that gives it the other VRF */
	COMMIT,
	ZEBRA_APPLIES,
	BGPD_APPLIES,
	TICK,
	LOST,
	MADE,
	ZEBRA_STARTS,
	BGPD_STARTS,
	WHOLE_EVENTS,
};

static const char *const event_names[WHOLE_EVENTS] = {
	[RED_ENDS] = "RED ends",
	[RED_ENDS_FIRST] = "RED ends before its SVI is out",
	[RED_MADE] = "RED made",
	[SVI_ENDS] = "the SVI ends",
	[SVI_TO_RED] = "the SVI into RED",
	[SVI_TO_DEFAULT] = "the SVI into default",
	[SVI_TO_BLUE] = "the SVI into BLUE",
	[DEVICE] = "the device",
	[READ] = "bgpd reads",
	[COMMIT] = "a commit",
	[ZEBRA_APPLIES] = "zebra has the other VRF",
	[BGPD_APPLIES] = "bgpd has the other VRF",
	[TICK] = "a tick",
	[LOST] = "the connection lost",
	[MADE] = "the connection made",
	[ZEBRA_STARTS] = "zebra starts",
	[BGPD_STARTS] = "bgpd starts",
};

static bool whole_move(struct whole *w, enum place svi)
{
	if (w->svi == svi)
		return false;
	w->svi = svi;
	return whole_changed(w);
}

/* event of w, word: the message a read takes; false where it cannot come. */
static bool whole_do(struct whole *w, enum whole_event event, unsigned int word)
{
	bool in_red = w->svi == SVI_RED_A || w->svi == SVI_RED_B;

	switch (event) {
	case RED_ENDS:
	case RED_ENDS_FIRST:
		if (!w->red || (event == RED_ENDS_FIRST && !in_red))
			return false;
		/* as the kernel does it: out, down, up */
		if (event == RED_ENDS && in_red &&
		    !(whole_move(w, SVI_DEFAULT) && whole_move(w, SVI_NONE) &&
		      whole_move(w, SVI_DEFAULT)))
			return false;
		w->red = false;
		/* zebra looks before bgpd hears of the end */
		if (fault != RED_END_UNSEEN && !whole_changed(w))
			return false;
		return whole_say(w, WORD_RED_GONE) &&
		       (event == RED_ENDS || whole_move(w, SVI_DEFAULT));
	case RED_MADE:
		if (w->red)
			return false;
		w->red = true;
		w->number = !w->number;
		return whole_say(w, WORD_RED_A + w->number) &&
		       (fault == RED_BACK_UNSEEN || whole_changed(w));
	case SVI_ENDS:
		return whole_move(w, SVI_NONE);
	case SVI_TO_RED:
		return w->red && whole_move(w, SVI_RED_A + w->number);
	case SVI_TO_DEFAULT:
		return whole_move(w, SVI_DEFAULT);
	case SVI_TO_BLUE:
		return whole_move(w, SVI_BLUE);
	case DEVICE:
		w->device = !w->device;
		/* what zebra had of the bridge domain ends with the device */
		if (!w->device) {
			w->wait = (struct zevpn_svi_wait){};
			w->ticks = 0;
			w->serves = false;
		}
		return whole_changed(w);
	case READ:
		if (!word)
			return false;
		w->stream >>= WORD_BITS;
		return whole_read(w, word);
	case COMMIT:
		return whole_look(w, false);
	case ZEBRA_APPLIES:
		w->zebra_blue = !w->zebra_blue;
		return whole_changed(w);
	case BGPD_APPLIES:
		/* the object ends, the new one asks for the VNI */
		w->bgpd_blue = !w->bgpd_blue;
		whole_object_ends(w);
		return whole_input(w, BGP_EVPN_BD_IN_MADE, 0);
	case TICK:
		if (!whole_outside(w))
			return false;
		if (w->outside < TICKS)
			w->outside++;
		if (!w->wait.runs)
			return true;
		return ++w->ticks < TICKS || whole_look(w, false);
	case LOST:
		if (!w->connected)
			return false;
		w->connected = false;
		w->stream = 0;
		return true;
	case MADE:
		return !w->connected && whole_input(w, BGP_EVPN_BD_IN_ZEBRA_UP, 0) &&
		       whole_connect(w);
	case ZEBRA_STARTS:
		/* what it had is gone, it makes the bridge domain and looks */
		w->connected = false;
		w->stream = 0;
		w->wait = (struct zevpn_svi_wait){};
		w->ticks = 0;
		w->serves = false;
		w->said = 0;
		return whole_look(w, false) && whole_input(w, BGP_EVPN_BD_IN_ZEBRA_UP, 0) &&
		       whole_connect(w);
	case BGPD_STARTS:
		return whole_bgpd_starts(w);
	case WHOLE_EVENTS:
		break;
	}
	return false;
}

/* The link of the VNI to the instance of its tenant, by its own decision. */
static bool whole_linked(const struct whole *w)
{
	struct bgp *instance = w->bgpd_blue || w->has_red ? (struct bgp *)w : NULL;
	struct bgp_evpn_bd_link_in in = {
		.bind = w->state.bind,
		.tenant = "RED",
		.ipvrf_tenant = "RED",
		.l3vni = 4000,
		.instance = instance,
		.instance_l3vni = 4000,
		.svi = fault == LINK_ANYWHERE ? ZAPI_EVPN_SVI_ROUTED : kind_word(w->told),
		.linked = instance,
	};

	return bgp_evpn_bd_link_decide(&in) == BGP_EVPN_BD_LINK_OK;
}

/* The rules of w, which event (a read of word) made from was. */
static void whole_check(const struct whole *was, enum whole_event event, unsigned int word,
			const struct whole *w)
{
	const char *name = event_names[event];
	bool anew, in;

	whole_rule(WHOLE_TIME, !w->wait.runs || (whole_outside(w) && w->outside < TICKS), name, w);

	/* a new bgpd has published nothing yet, by its start or by a message that ends it */
	anew = event == BGPD_STARTS || event == BGPD_APPLIES ||
	       (event == READ && (word == WORD_RED_A || word == WORD_RED_B) && was->has_red &&
		was->red_number != word - WORD_RED_A);
	if (was->live && !w->live && !anew)
		whole_rule(WHOLE_WORD,
			   event == READ && (word == WORD_DEL || word == WORD_SYNC ||
					     (is_add(word) && add_blue(word) != w->bgpd_blue)),
			   name, w);
	if (event == READ && is_add(word) && add_blue(word) != w->bgpd_blue)
		whole_rule(WHOLE_OTHER, !w->live, name, w);
	if (!was->connected && !w->connected && event != BGPD_APPLIES)
		whole_rule(WHOLE_ALONE, w->live == was->live, name, w);
	/* the VRF bgpd has now, not the one the SVI was in when zebra said it */
	whole_rule(WHOLE_LINK,
		   !whole_linked(w) ||
			   w->told == (w->bgpd_blue ? ROUTED_BLUE : ROUTED_RED_A + w->red_number),
		   name, w);

	/* RED went while nobody told bgpd: it keeps the VRF, a limit of the inventory */
	if (w->stream || !w->connected || (w->has_red && !w->red))
		return;
	in = whole_in(w, w->zebra_blue);
	whole_rule(WHOLE_LINK,
		   whole_linked(w) == (w->device && in && w->zebra_blue == w->bgpd_blue), name, w);
	whole_rule(WHOLE_REST,
		   w->live == (w->zebra_blue == w->bgpd_blue && w->device &&
			       (w->svi == SVI_NONE || in ||
				(w->svi == SVI_DEFAULT &&
				 (!whole_runs(w, w->zebra_blue) || w->wait.runs)))),
		   name, w);
	if (!w->live)
		return;
	whole_rule(WHOLE_HOSTS, w->hosts, name, w);
	whole_rule(WHOLE_SHOWN,
		   kind_word(w->told) == (w->svi == SVI_NONE		 ? ZAPI_EVPN_SVI_NONE
					  : in				 ? ZAPI_EVPN_SVI_ROUTED
					  : whole_runs(w, w->zebra_blue) ? ZAPI_EVPN_SVI_OUTSIDE
									 : ZAPI_EVPN_SVI_NO_VRF),
		   name, w);
}

/* A set of codes, open addressing. */
#define WHOLE_SLOTS (1U << 24)

static bool whole_new(unsigned long long *set, unsigned long long code)
{
	unsigned int k = (code * 0x9e3779b97f4a7c15ULL) >> 42;

	while (set[k] && set[k] != code)
		k = (k + 1) % WHOLE_SLOTS;
	if (set[k])
		return false;
	set[k] = code;
	return true;
}

/* Every state and every event in it; with a fault up to the first break of its rule. */
static unsigned int whole_walk(void)
{
	unsigned long long *set = calloc(WHOLE_SLOTS, sizeof(*set));
	unsigned long long *queue = calloc(WHOLE_SLOTS / 2, sizeof(*queue));
	unsigned int head = 0, tail = 0, word;
	bool runs = false, over = false, back = false, starts = false, other = false;
	struct whole from = {}, to;

	assert(set && queue);
	/* RED is there with the SVI in it, bgpd starts */
	from.red = true;
	from.svi = SVI_RED_A;
	from.device = true;
	assert(whole_bgpd_starts(&from));
	queue[tail++] = whole_encode(&from);
	whole_new(set, queue[0]);
	while (head != tail && !(fault && broken[faults[fault].rule])) {
		whole_decode(queue[head++], &from);
		word = from.stream & ((1U << WORD_BITS) - 1);
		for (unsigned int event = 0; event < WHOLE_EVENTS; event++) {
			to = from;
			if (!whole_do(&to, event, word))
				continue;
			whole_check(&from, event, word, &to);
			runs |= to.wait.runs && to.live && to.told == OUTSIDE;
			over |= event == TICK && from.serves && !to.serves;
			back |= event == RED_MADE && from.live &&
				from.told == ROUTED_RED_A + from.number;
			starts |= event == ZEBRA_STARTS && from.wait.runs && !to.serves;
			other |= event == READ && is_add(word) && from.live &&
				 add_blue(word) != from.bgpd_blue;
			if (!whole_new(set, whole_encode(&to)))
				continue;
			assert(tail < WHOLE_SLOTS / 2);
			queue[tail++] = whole_encode(&to);
		}
	}
	if (!fault)
		rule(WHOLE_MET, runs && over && back && starts && other, "the states reached");
	free(queue);
	free(set);
	return tail;
}

/* The walk with one fault at a time: whether its own rule finds it. */
static int whole_faults(void)
{
	int failed = 0;

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		memset(broken, 0, sizeof(broken));
		whole_walk();
		printf("bd binding, fault found: %s: %s\n", faults[fault].name,
		       broken[faults[fault].rule] ? "OK" : "failed");
		failed |= !broken[faults[fault].rule];
	}
	return failed;
}

int main(int argc, char **argv)
{
	struct node queue[CODES], zero = {}, from, to, mid;
	bool seen[CODES] = {}, reached[BINDS][2] = {};
	unsigned long states = 0, steps = 0, pairs = 0;
	unsigned int head = 0, tail = 0, r, i, j;
	int failed = 0;
	bool all;

	/* the make, from the zero value */
	step(&zero, BGP_EVPN_BD_IN_MADE, &to);
	steps++;
	seen[encode(&to)] = true;
	queue[tail++] = to;
	while (head != tail) {
		from = queue[head++];
		states++;
		reached[from.state.bind][from.state.dropped] = true;
		for (i = 0; i < INPUTS; i++) {
			step(&from, i, &to);
			steps++;
			if (seen[encode(&to)])
				continue;
			seen[encode(&to)] = true;
			assert(tail < array_size(queue));
			queue[tail++] = to;
		}
	}
	/* every two inputs in a row from every state reached */
	for (head = 0; head < tail; head++)
		for (i = 0; i < INPUTS; i++)
			for (j = 0; j < INPUTS; j++) {
				step(&queue[head], i, &mid);
				step(&mid, j, &to);
				pairs++;
			}

	all = reached[BGP_EVPN_BD_ENDED][0];
	for (r = 0; r < BGP_EVPN_BD_ENDED; r++)
		all = all && reached[r][0] && reached[r][1];
	rule(ALL_REACHED, all, "the states reached");
	joined_walk();
	printf("bd binding, the whole: %u states\n", whole_walk());

	printf("bd binding: %lu states, %lu steps, %lu pairs\n", states, steps, pairs);
	for (r = 0; r < RULES; r++) {
		if (!broken[r]) {
			printf("bd binding, %s: OK\n", rules[r]);
			continue;
		}
		printf("bd binding, %s: failed %lu times, first at: %s\n", rules[r], broken[r],
		       first_broken[r]);
		failed = 1;
	}
	return failed | whole_faults();
}
