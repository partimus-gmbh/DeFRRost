// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_fdb_br.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZFDB_BR, "EVPN FDB row of a bridge");

/* ---- the wish ---- */

static const struct zfdb_br_place no_place;

static bool place_same(const struct zfdb_br_place *a, const struct zfdb_br_place *b)
{
	return a->port == b->port && a->entered == b->entered;
}

static struct zfdb_br_wish wish_net(const struct zfdb_br_claim *claim)
{
	/* without the device's row the frames would be lost, without this one they are flooded */
	if (claim->to.to == ZFDB_DEV_TO_NONE || claim->to_refused)
		return (struct zfdb_br_wish){ .want = ZFDB_BR_NONE };
	return (struct zfdb_br_wish){
		.want = ZFDB_BR_NET,
		.at = claim->vxlan,
		.sticky = claim->is_static,
		.vni = claim->vni,
		.to = claim->to,
	};
}

static struct zfdb_br_wish wish_on_port(const struct zfdb_br_claim *claim, enum zfdb_br_want want)
{
	return (struct zfdb_br_wish){
		.want = want,
		.at = claim->at,
		.inactive = claim->inactive,
	};
}

static struct zfdb_br_wish claim_wish(const struct zfdb_br_claim *claim)
{
	const struct zfdb_br_wish release = { .want = ZFDB_BR_RELEASE };
	const struct zfdb_br_wish gone = { .want = ZFDB_BR_RELEASE, .host_gone = true };
	const struct zfdb_br_wish none = { .want = ZFDB_BR_NONE };

	switch (claim->place) {
	case ZFDB_DEV_PLACE_NONE:
		return none;
	case ZFDB_DEV_PLACE_REMOTE:
		return claim->frozen ? none : wish_net(claim);
	case ZFDB_DEV_PLACE_LOCAL:
		break;
	}
	/* a host that uses a gateway's MAC is none */
	if (claim->gateway)
		return release;
	/* a write names the port alone: it would go to the bridge the port is in now */
	if (!claim->peer_static)
		return claim->port ? wish_on_port(claim, ZFDB_BR_HOST) : gone;
	if (claim->frozen)
		return release;
	switch (claim->goes.at) {
	case ZFDB_PLACE_NOWHERE:
		break;
	case ZFDB_PLACE_PORT:
		return claim->port ? wish_on_port(claim, ZFDB_BR_ACCESS) : release;
	case ZFDB_PLACE_NETWORK:
		return wish_net(claim);
	}
	return release;
}

struct zfdb_br_wish zfdb_br_wish(const struct zfdb_br_facts *facts, bool *asleep)
{
	struct zfdb_br_wish wish = { .want = ZFDB_BR_RELEASE };

	/*
	 * No frame finds the row at VLAN 0 of a filtering bridge, and a write
	 * without a VLAN reaches the MAC's rows in every VLAN of the port.
	 */
	*asleep = facts->no_vlan;
	if (facts->no_vlan || facts->stopping)
		return wish;
	/* the entry replaces the row in place, or the add is refused and it was never gone */
	*asleep = facts->gateway == ZFDB_BR_GATEWAY_COMES;
	if (facts->gateway != ZFDB_BR_GATEWAY_NONE)
		return wish;
	if (!facts->l2.there && !facts->l3.there)
		return wish;
	wish.want = ZFDB_BR_NONE;
	if (facts->l2.there)
		wish = claim_wish(&facts->l2);
	if (wish.want == ZFDB_BR_NONE && facts->l3.there)
		wish = claim_wish(&facts->l3);
	return wish;
}

bool zfdb_br_wish_same(const struct zfdb_br_wish *a, const struct zfdb_br_wish *b)
{
	/* the destination is for a remote FIB, the bridge's row is the same with another */
	return a->want == b->want && place_same(&a->at, &b->at) && a->sticky == b->sticky &&
	       a->inactive == b->inactive;
}

/* ---- the operation ---- */

bool zfdb_br_failed(enum zfdb_br_outcome outcome)
{
	return outcome == ZFDB_BR_OUTCOME_NONE || outcome == ZFDB_BR_REFUSED ||
	       outcome == ZFDB_BR_NOT_KNOWN;
}

const char *zfdb_br_outcome_name(enum zfdb_br_outcome outcome)
{
	switch (outcome) {
	case ZFDB_BR_OUTCOME_NONE:
		return "none";
	case ZFDB_BR_STANDS:
		return "stands";
	case ZFDB_BR_NO_ROW:
		return "none";
	case ZFDB_BR_LEFT:
		return "left";
	case ZFDB_BR_REFUSED:
		return "refused";
	case ZFDB_BR_NO_PLACE:
		return "noSuchPlace";
	case ZFDB_BR_NOT_KNOWN:
		return "notKnown";
	case ZFDB_BR_NO_KERNEL:
		return "noKernel";
	case ZFDB_BR_OWN_ENTRY:
		return "ownEntry";
	}
	return "unknown";
}

/* The kernel's errors that say that the port can have no such row now */
static bool err_no_place(int err)
{
	return err == EPERM || err == EINVAL || err == EOPNOTSUPP || err == ENODEV;
}

/* Behind a delete with this answer the row is not on the port */
static bool answer_gone(const struct zfdb_br_answer *answer)
{
	return answer->kind == ZFDB_DEV_ANSWER_TAKEN ||
	       (answer->kind == ZFDB_DEV_ANSWER_ERROR &&
		(answer->err == ENOENT || err_no_place(answer->err)));
}

/* A VXLAN port that zebra knows of for this key */
static bool port_is_vxlan(const struct zfdb_br_operation *op, ifindex_t port)
{
	if (op->wish.want == ZFDB_BR_NET && port == op->wish.port)
		return true;
	for (unsigned int i = 0; i < ZFDB_BR_BEFORE; i++)
		if (port && (port == op->before[i] || port == op->vxlan[i]))
			return true;
	return false;
}

static bool port_is_access(const struct zfdb_br_operation *op, ifindex_t port)
{
	bool wished = op->wish.want == ZFDB_BR_ACCESS || op->wish.want == ZFDB_BR_HOST;

	return port == op->access || (wished && port == op->wish.port);
}

/*
 * A row names its port and not what that is, and whose the row is depends on
 * it: the marks of zebra's rows on a VXLAN port are an operator's on an access
 * port. And one that ages says on a VXLAN port that a host is there.
 */
static bool port_matters(const struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	return row->extern_learn || row->sticky ||
	       (op->wish.want == ZFDB_BR_RELEASE && row->state == ZFDB_BR_ROW_STATIC &&
		row->watched);
}

static enum zfdb_br_msg op_end(struct zfdb_br_operation *op, enum zfdb_br_outcome outcome, int err)
{
	op->phase = ZFDB_BR_PHASE_END;
	op->result.outcome = outcome;
	op->result.err = err;
	return ZFDB_BR_MSG_END;
}

static enum zfdb_br_msg op_not_known(struct zfdb_br_operation *op,
				     const struct zfdb_br_answer *answer)
{
	return op_end(op, ZFDB_BR_NOT_KNOWN, answer ? answer->err : 0);
}

static enum zfdb_br_msg op_delete(struct zfdb_br_operation *op, enum zfdb_br_phase phase,
				  ifindex_t port)
{
	op->phase = phase;
	op->port = port;
	return ZFDB_BR_MSG_DELETE;
}

static enum zfdb_br_msg op_look(struct zfdb_br_operation *op)
{
	op->phase = ZFDB_BR_PHASE_LOOK;
	return ZFDB_BR_MSG_LOOK;
}

/* Write the wish, or for a release the row on its port so that it ages */
static enum zfdb_br_msg op_put(struct zfdb_br_operation *op)
{
	bool net = op->wish.want == ZFDB_BR_NET;

	op->phase = ZFDB_BR_PHASE_PUT;
	op->port = op->wish.want == ZFDB_BR_RELEASE ? op->ages : op->wish.port;
	op->put = (struct zfdb_br_row){
		.port = op->port,
		.state = op->wish.want == ZFDB_BR_ACCESS || (net && op->wish.sticky)
				 ? ZFDB_BR_ROW_STATIC
				 : ZFDB_BR_ROW_DYNAMIC,
		.sticky = net && op->wish.sticky,
		.extern_learn = net && !op->wish.sticky,
		/* so that a host's own row, which has none, can be told from it */
		.watched = !net,
		.inactive = op->wish.want == ZFDB_BR_RELEASE ? op->result.inactive
							     : op->wish.inactive,
	};
	return ZFDB_BR_MSG_PUT;
}

static enum zfdb_br_msg op_begin(struct zfdb_br_operation *op)
{
	/* a delete names its port: what stands elsewhere is not hit */
	if (op->own && (op->wish.want == ZFDB_BR_NONE || op->wish.want == ZFDB_BR_RELEASE))
		return op_delete(op, ZFDB_BR_PHASE_DELETE_OWN, op->own);
	return op_look(op);
}

static bool row_as_wished(const struct zfdb_br_row *row, const struct zfdb_br_wish *wish)
{
	if (row->port != wish->port || row->state == ZFDB_BR_ROW_LOCAL)
		return false;
	if (wish->want == ZFDB_BR_NET)
		return (row->state == ZFDB_BR_ROW_STATIC) == wish->sticky &&
		       row->sticky == wish->sticky && row->extern_learn == !wish->sticky;
	/* a put cannot make it active, only the host does */
	return row->state == ZFDB_BR_ROW_STATIC && row->watched && !row->extern_learn &&
	       (row->inactive || !wish->inactive);
}

static enum zfdb_br_msg op_found_local(struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	if (op->wish.want != ZFDB_BR_NET && op->wish.want != ZFDB_BR_ACCESS)
		return op_end(op, ZFDB_BR_LEFT, 0);
	if (row->on_bridge && op->local_goes)
		return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
	return op_end(op, ZFDB_BR_REFUSED, 0);
}

static enum zfdb_br_msg op_found(struct zfdb_br_operation *op, bool vxlan)
{
	const struct zfdb_br_row *row = &op->row;
	/* the put of a destination over a gateway's entry leaves "local" beside the mark */
	bool ours = vxlan ? row->extern_learn || (row->sticky && row->state != ZFDB_BR_ROW_LOCAL)
			  : row->watched && row->state != ZFDB_BR_ROW_LOCAL;
	bool on_port = ours && !vxlan;
	/* one with this mark does not age, and it stays under a put */
	bool marked = on_port && row->extern_learn;

	if (row->state == ZFDB_BR_ROW_LOCAL && !ours)
		return op_found_local(op, row);

	op->found = on_port ? row->port : 0;
	op->result.inactive = on_port && row->inactive;

	switch (op->wish.want) {
	case ZFDB_BR_NET:
		if (row_as_wished(row, &op->wish)) {
			op->result.inactive = false;
			return op_end(op, ZFDB_BR_STANDS, 0);
		}
		/* any mark stays under a put, and a sticky row does not move */
		if (!vxlan && row->state == ZFDB_BR_ROW_DYNAMIC && !row->sticky &&
		    !(row->extern_learn && op->wish.sticky))
			return op_put(op);
		return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);

	case ZFDB_BR_ACCESS:
		if (row_as_wished(row, &op->wish))
			return op_end(op, ZFDB_BR_STANDS, 0);
		if (vxlan || marked)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
		return op_put(op);

	case ZFDB_BR_HOST:
		if ((vxlan && ours) || marked)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
		/* on an active one the kernel would not tell when the host speaks */
		if (on_port && (row->state == ZFDB_BR_ROW_STATIC || row->port != op->wish.port ||
				(op->wish.inactive && !row->inactive)))
			return op_put(op);
		return op_end(op, on_port ? ZFDB_BR_STANDS : ZFDB_BR_LEFT, 0);

	case ZFDB_BR_RELEASE:
		if (vxlan && ours)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
		if (on_port && (row->state == ZFDB_BR_ROW_STATIC || marked)) {
			op->ages = row->port;
			return marked ? op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port)
				      : op_put(op);
		}
		return op_end(op, ZFDB_BR_LEFT, 0);

	case ZFDB_BR_NONE:
	case ZFDB_BR_OWN:
		break;
	}
	if (ours)
		return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
	return op_end(op, ZFDB_BR_LEFT, 0);
}

static bool wish_has_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS ||
	       wish->want == ZFDB_BR_HOST;
}

static enum zfdb_br_msg op_found_none(struct zfdb_br_operation *op)
{
	return wish_has_row(&op->wish) ? op_put(op) : op_end(op, ZFDB_BR_NO_ROW, 0);
}

static enum zfdb_br_msg op_looked(struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	op->row = *row;
	if (port_is_vxlan(op, row->port))
		return op_found(op, true);
	if (row->on_bridge || port_is_access(op, row->port) || !port_matters(op, row))
		return op_found(op, false);
	op->phase = ZFDB_BR_PHASE_KIND;
	op->port = row->port;
	return ZFDB_BR_MSG_KIND;
}

static enum zfdb_br_msg op_end_refused(struct zfdb_br_operation *op)
{
	/* the static row has gone with the delete: frames are flooded */
	if (op->wish.want == ZFDB_BR_RELEASE)
		return op_end(op, ZFDB_BR_NO_ROW, 0);
	if (op->wish.want == ZFDB_BR_HOST && err_no_place(op->refused))
		return op_end(op, ZFDB_BR_NO_PLACE, op->refused);
	return op_end(op, ZFDB_BR_REFUSED, op->refused);
}

enum zfdb_br_msg zfdb_br_next(struct zfdb_br_operation *op, const struct zfdb_br_answer *answer)
{
	switch (op->phase) {
	case ZFDB_BR_PHASE_START:
		if (op->unlearn)
			return op_delete(op, ZFDB_BR_PHASE_UNLEARN, op->unlearn);
		return op_begin(op);

	case ZFDB_BR_PHASE_UNLEARN:
		op->result.unlearn_again = !answer_gone(answer);
		if (answer->kind == ZFDB_DEV_ANSWER_LOST)
			break;
		return op_begin(op);

	case ZFDB_BR_PHASE_DELETE_OWN:
		if (!answer_gone(answer))
			break;
		/* what is not there is elsewhere: a host has moved it, and the mark with it */
		if (op->wish.want == ZFDB_BR_NONE && !op->all_vlans &&
		    answer->kind == ZFDB_DEV_ANSWER_TAKEN)
			return op_end(op, ZFDB_BR_NO_ROW, 0);
		return op_look(op);

	case ZFDB_BR_PHASE_LOOK:
		if (answer->kind == ZFDB_DEV_ANSWER_ROW)
			return op_looked(op, &answer->row);
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR || answer->err != ENOENT)
			break;
		return op_found_none(op);

	case ZFDB_BR_PHASE_KIND:
		if (answer->kind == ZFDB_DEV_ANSWER_ROW)
			return op_found(op, answer->vxlan);
		/* the port has ended meanwhile, and its rows with it */
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR || answer->err != ENODEV)
			break;
		return op_found_none(op);

	case ZFDB_BR_PHASE_DELETE_FOUND:
		if (!answer_gone(answer))
			break;
		op->found = 0;
		op->result.inactive = false;
		return wish_has_row(&op->wish) || op->ages ? op_put(op)
							   : op_end(op, ZFDB_BR_NO_ROW, 0);

	case ZFDB_BR_PHASE_PUT:
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN) {
			/* a put takes "inactive" from no row */
			op->result.inactive = op->put.watched &&
					      (op->put.inactive || op->result.inactive);
			return op_end(op,
				      op->wish.want == ZFDB_BR_RELEASE ? ZFDB_BR_LEFT
								       : ZFDB_BR_STANDS,
				      0);
		}
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR)
			break;
		op->refused = answer->err;
		op->result.inactive = false;
		/* zebra's old row would still take frames to its old place */
		if (op->found)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_REFUSED, op->found);
		return op_end_refused(op);

	case ZFDB_BR_PHASE_DELETE_REFUSED:
		if (!answer_gone(answer))
			break;
		return op_end_refused(op);

	case ZFDB_BR_PHASE_PUT_ENTRY:
	case ZFDB_BR_PHASE_PUT_OVER_ENTRY:
	case ZFDB_BR_PHASE_DELETE_ENTRY:
		break;

	case ZFDB_BR_PHASE_END:
		return ZFDB_BR_MSG_END;
	}
	return op_not_known(op, answer);
}

/* ---- what the kernel says of an access port ---- */

static bool key_open(const struct zfdb_br_known *known)
{
	return known->out || known->out_vlan0;
}

/* The row is just what the operation puts there */
static bool word_is_put(const struct zfdb_br_word *word, const struct zfdb_br_wish *out)
{
	return out && (out->want == ZFDB_BR_ACCESS || out->want == ZFDB_BR_HOST) &&
	       word->port == out->port && word->is_static == (out->want == ZFDB_BR_ACCESS) &&
	       word->inactive == out->inactive;
}

/* A release writes the row where it finds it, and the answer does not say where that was */
static bool word_may_be_released(const struct zfdb_br_word *word, const struct zfdb_br_wish *out)
{
	return out && out->want == ZFDB_BR_RELEASE && !word->is_static;
}

enum zfdb_br_heard zfdb_br_heard(const struct zfdb_br_word *word,
				 const struct zfdb_br_known *known, const struct zfdb_br_has *has)
{
	/* a read's rows are in front of messages and answers that are older */
	if (word->read && (key_open(known) || known->unsettled))
		return ZFDB_BR_HEARD_AGAIN;
	/* no put of zebra leaves such a row */
	if (!word->watched)
		return ZFDB_BR_HEARD_HOST;
	/* behind a restart these rows are how zebra finds its hosts again */
	if (word->read)
		return !has->local && has->other && known->object ? ZFDB_BR_HEARD_KICK
								  : ZFDB_BR_HEARD_HOST;
	if (word_is_put(word, known->out) || word_is_put(word, known->out_vlan0))
		return ZFDB_BR_HEARD_ECHO;
	if (has->local && word->port == has->port)
		return ZFDB_BR_HEARD_HOST;
	/* a frame takes "inactive" away: nobody has spoken there */
	if (word->inactive)
		return ZFDB_BR_HEARD_KICK;
	if (word_may_be_released(word, known->out) || word_may_be_released(word, known->out_vlan0))
		return ZFDB_BR_HEARD_AGAIN;
	return ZFDB_BR_HEARD_HOST;
}

bool zfdb_br_heard_end(ifindex_t port, const struct zfdb_br_known *known,
		       const struct zfdb_br_has *has)
{
	/* the operation that is out may have made it */
	return !key_open(known) && has->local && port == has->port;
}

/* ---- what a remote FIB is told ---- */

static bool to_same(const struct zfdb_br_told *a, const struct zfdb_br_told *b)
{
	return a->port == b->port && a->vni == b->vni && a->sticky == b->sticky &&
	       zfdb_dev_wish_same(&a->to, &b->to);
}

/* An add over the old destination would leave something of it */
static bool to_replaces(const struct zfdb_br_told *old, const struct zfdb_br_told *now)
{
	return old->port == now->port && old->vni == now->vni && old->to.to == now->to.to &&
	       (now->sticky || !old->sticky);
}

/* The destination that was told goes: from both rows, or the device's alone */
static unsigned int say_to_gone(struct zfdb_br_say *say, const struct zfdb_br_told *told,
				bool bridge, bool shared)
{
	if (!bridge && shared)
		return 0;
	*say = (struct zfdb_br_say){ .bridge = bridge, .device = !shared, .row = *told };
	return 1;
}

static unsigned int say_on_port(struct zfdb_br_say *say, bool install, ifindex_t port,
				bool is_static, bool inactive)
{
	*say = (struct zfdb_br_say){
		.install = install,
		.bridge = true,
		.is_static = is_static,
		.row = { .what = ZFDB_BR_ACCESS, .port = port, .inactive = inactive },
	};
	return 1;
}

unsigned int zfdb_br_words(struct zfdb_br_told *told, const struct zfdb_br_wish *wish,
			   ifindex_t unlearn, bool shared, bool port_lives,
			   struct zfdb_br_say say[ZFDB_BR_SAY_MAX])
{
	struct zfdb_br_told now = {};
	unsigned int n = 0;

	if (unlearn && told->what == ZFDB_BR_ACCESS && told->port == unlearn) {
		n += say_on_port(&say[n], false, unlearn, true, false);
		*told = now;
	}

	switch (wish->want) {
	case ZFDB_BR_NET:
		now = (struct zfdb_br_told){
			.what = ZFDB_BR_NET,
			.at = wish->at,
			.sticky = wish->sticky,
			.vni = wish->vni,
			.to = wish->to,
		};
		if (told->what == ZFDB_BR_NET && to_same(told, &now))
			break;
		if (told->what == ZFDB_BR_NET && !to_replaces(told, &now))
			n += say_to_gone(&say[n], told, true, shared);
		say[n++] = (struct zfdb_br_say){
			.install = true,
			.bridge = true,
			.device = true,
			.clears = told->what == ZFDB_BR_ACCESS,
			.row = now,
		};
		break;

	case ZFDB_BR_ACCESS:
		now = (struct zfdb_br_told){
			.what = ZFDB_BR_ACCESS,
			.at = wish->at,
			.inactive = wish->inactive,
		};
		if (told->what == ZFDB_BR_ACCESS && told->port == now.port &&
		    told->inactive == now.inactive)
			break;
		if (told->what == ZFDB_BR_NET)
			n += say_to_gone(&say[n], told, false, shared);
		n += say_on_port(&say[n], true, now.port, true, now.inactive);
		break;

	/* from here on the row is the host's, and of those nothing is told */
	case ZFDB_BR_HOST:
		if (told->what == ZFDB_BR_NET)
			n += say_to_gone(&say[n], told, false, shared);
		else if (told->what == ZFDB_BR_ACCESS)
			n += say_on_port(&say[n], true, wish->port, false, wish->inactive);
		break;

	case ZFDB_BR_RELEASE:
		if (told->what == ZFDB_BR_NET)
			n += say_to_gone(&say[n], told, true, shared);
		else if (told->what == ZFDB_BR_ACCESS)
			n += say_on_port(&say[n], port_lives, told->port, !port_lives,
					 port_lives && told->inactive);
		break;

	case ZFDB_BR_NONE:
		if (told->what == ZFDB_BR_NET)
			n += say_to_gone(&say[n], told, true, shared);
		else if (told->what == ZFDB_BR_ACCESS)
			n += say_on_port(&say[n], false, told->port, true, false);
		break;

	case ZFDB_BR_OWN:
		break;
	}
	*told = now;
	return n;
}

unsigned int zfdb_br_last_words(const struct zfdb_br_told *told, bool shared,
				struct zfdb_br_say say[ZFDB_BR_SAY_MAX])
{
	const struct zfdb_br_wish none = { .want = ZFDB_BR_NONE };
	struct zfdb_br_told last = *told;

	return zfdb_br_words(&last, &none, 0, shared, false, say);
}

/* ---- the object ---- */

static bool wants_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS;
}

/* No object is needed any more, if nothing has changed meanwhile */
static bool obj_ends(const struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	if (ev->keep || obj->unlearn.port || wants_row(&obj->sent))
		return false;
	return obj->sent.want == ZFDB_BR_HOST || ev->result.outcome != ZFDB_BR_STANDS;
}

static void before_add(struct zfdb_br_obj *obj, const struct zfdb_br_place *place)
{
	if (place_same(&obj->before[0], place) || place_same(&obj->before[1], place))
		return;
	if (obj->before[0].port)
		obj->before[1] = obj->before[0];
	obj->before[0] = *place;
}

bool zfdb_br_places_hold(struct zfdb_br_obj *obj,
			 bool (*holds)(void *arg, const struct zfdb_br_place *place), void *arg)
{
	struct zfdb_br_place *places[] = { &obj->own, &obj->before[0], &obj->before[1],
					   &obj->unlearn, &obj->unlearn_out };

	for (unsigned int i = 0; i < array_size(places); i++)
		if (places[i]->port && !holds(arg, places[i]))
			*places[i] = no_place;
	return obj->told.port && holds(arg, &obj->told.at);
}

static void obj_queued(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	if (ev->request) {
		obj->own = no_place;
		return;
	}
	obj->last = (struct zfdb_br_result){ .outcome = ZFDB_BR_NOT_KNOWN };
	if (!obj->unlearn.port)
		obj->unlearn = obj->unlearn_out;
	obj->unlearn_out = no_place;
}

static void obj_answered(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	bool stands = ev->result.outcome == ZFDB_BR_STANDS && obj->sent.want == ZFDB_BR_NET;

	obj->last = ev->result;
	/* any answer but "not known" says that no other VXLAN port has a row of zebra */
	if (ev->result.outcome != ZFDB_BR_NOT_KNOWN) {
		obj->own = obj->before[0] = stands ? obj->sent.at : no_place;
		obj->before[1] = no_place;
	}
	/* a key has one row, and the newer port is where the kernel told it last */
	if (ev->result.unlearn_again && !obj->unlearn.port)
		obj->unlearn = obj->unlearn_out;
	obj->unlearn_out = no_place;
}

static void obj_send(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev,
		     struct zfdb_br_do *todo)
{
	if (ev->wish.want == ZFDB_BR_NET)
		before_add(obj, &ev->wish.at);
	todo->op = (struct zfdb_br_operation){
		.wish = ev->wish,
		.own = obj->own.port,
		.before = { obj->before[0].port, obj->before[1].port },
		.vxlan = { ev->vxlan[0], ev->vxlan[1] },
		.access = ev->port_lives && obj->told.what == ZFDB_BR_ACCESS ? obj->told.port : 0,
		.unlearn = obj->unlearn.port,
	};
	todo->tells = obj->told;
	todo->n_say = zfdb_br_words(&todo->tells, &ev->wish, obj->unlearn.port, ev->shared,
				    ev->port_lives, todo->say);
	obj->sent = ev->wish;
	obj->unlearn_out = obj->unlearn;
	obj->unlearn = no_place;
}

/* The host of the operation is on no port of the bridge */
static bool host_is_gone(const struct zfdb_br_wish *sent, enum zfdb_br_outcome outcome)
{
	if (sent->want == ZFDB_BR_HOST)
		return outcome == ZFDB_BR_NO_PLACE;
	return sent->host_gone && !zfdb_br_failed(outcome);
}

struct zfdb_br_do zfdb_br_step(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	bool queued = ev->kind == ZFDB_EV_QUEUED && obj->state == ZFDB_OUT && !obj->request;
	bool answered = ev->kind == ZFDB_EV_ANSWER && obj->state == ZFDB_OUT && ev->request &&
			ev->request == obj->request;
	bool changed = obj->changed;
	struct zfdb_event base = ev->base;
	struct zfdb_br_do todo = {};

	switch (ev->kind) {
	case ZFDB_EV_KICK:
		if (obj->state == ZFDB_NONE && ev->device_lives)
			*obj = (struct zfdb_br_obj){};
		base.waits = true;
		break;
	case ZFDB_EV_SEND:
		/* a port to unlearn does not wait for a wish that is refused */
		base.same = !obj->unlearn.port && zfdb_br_wish_same(&obj->sent, &ev->wish);
		if (ev->asleep && ev->no_vlan) {
			memset(&obj->told, 0, sizeof(obj->told));
			/* what becomes of the row meanwhile is not heard */
			obj->own = no_place;
		}
		break;
	case ZFDB_EV_PASS:
		/*
		 * The words about an access port are judged by the operation that
		 * is out: only one that writes no such row can be passed.
		 */
		base.same = obj->sent.want != ZFDB_BR_NET ||
			    zfdb_br_wish_same(&obj->sent, &ev->wish);
		break;
	case ZFDB_EV_QUEUED:
		if (queued)
			obj_queued(obj, ev);
		break;
	case ZFDB_EV_ANSWER:
		if (!answered)
			break;
		obj_answered(obj, ev);
		base.stands = ev->result.outcome == ZFDB_BR_STANDS;
		/* a kernel that is not asked says the same to a second try: the port waits for a kick */
		base.failed = zfdb_br_failed(ev->result.outcome) ||
			      (ev->result.unlearn_again && ev->result.outcome != ZFDB_BR_NO_KERNEL);
		base.ends = obj_ends(obj, ev);
		todo.host_ends = !changed && host_is_gone(&obj->sent, ev->result.outcome);
		break;
	case ZFDB_EV_PAUSE_OVER:
	case ZFDB_EV_DEVICE_ENDED:
	case ZFDB_EV_STOP:
		break;
	}

	todo.base = zfdb_step(&obj->base, &base);

	/* whether the port was unlearned is not heard any more */
	if (todo.send && ev->kind == ZFDB_EV_PASS && !obj->unlearn.port)
		obj->unlearn = obj->unlearn_out;
	if (todo.send)
		obj_send(obj, ev, &todo);
	if (ev->kind == ZFDB_EV_KICK && obj->state != ZFDB_NONE && obj->state != ZFDB_STOPPED) {
		if (ev->unlearn.port)
			obj->unlearn = ev->unlearn;
		obj->read_again |= ev->read_again;
	}
	if (obj->read_again && (obj->state == ZFDB_SETTLED || obj->state == ZFDB_NONE)) {
		todo.read = ev->kind != ZFDB_EV_DEVICE_ENDED;
		obj->read_again = false;
	}
	return todo;
}

bool zfdb_br_keys_overlap(const struct zfdb_key *a, const struct zfdb_key *b)
{
	return a->ifindex == b->ifindex && a->incarnation == b->incarnation &&
	       !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       (a->vlan == b->vlan || !a->vlan || !b->vlan);
}

/* ---- the table ---- */

struct br_entry {
	struct zfdb_entry entry;
	struct zfdb_br_obj obj;
};

static struct zfdb_br_obj *br_obj(struct zfdb_entry *entry)
{
	return &container_of(entry, struct br_entry, entry)->obj;
}

static const struct zfdb_br_calls *br_calls(const struct zfdb_table *table)
{
	return container_of(table->calls, struct zfdb_br_calls, base);
}

static struct zfdb_entry *br_make(void)
{
	struct br_entry *br = XCALLOC(MTYPE_ZFDB_BR, sizeof(*br));

	br->entry.obj = &br->obj.base;
	return &br->entry;
}

static void br_free(struct zfdb_entry *entry)
{
	struct br_entry *br = container_of(entry, struct br_entry, entry);

	XFREE(MTYPE_ZFDB_BR, br);
}

static void br_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct zfdb_br_event plain = {};

	/* those made below come with what there is beside the common part */
	if (ev->kind == ZFDB_EV_SEND || ev->kind == ZFDB_EV_PASS || ev->kind == ZFDB_EV_STOP ||
	    ev->kind == ZFDB_EV_ANSWER) {
		*container_of(todo, struct zfdb_br_do, base) =
			zfdb_br_step(br_obj(entry), container_of(ev, struct zfdb_br_event, base));
		return;
	}
	/* no read follows from the others: they settle nothing, or the bridge has ended */
	plain.base = *ev;
	*todo = zfdb_br_step(br_obj(entry), &plain).base;
}

struct holds_arg {
	const struct zfdb_table *table;
	const struct zfdb_key *key;
};

static bool br_holds(void *arg, const struct zfdb_br_place *place)
{
	const struct holds_arg *ask = arg;

	return br_calls(ask->table)->holds(ask->table->arg, ask->key, place);
}

static void br_send(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind)
{
	const struct zfdb_br_calls *calls = br_calls(table);
	struct zfdb_br_obj *obj = br_obj(entry);
	const struct zfdb_key key = entry->key;
	struct holds_arg ask = { .table = table, .key = &key };
	struct zfdb_br_event ev = { .kind = kind };
	struct zfdb_br_do todo;
	uint32_t request;

	ev.port_lives = zfdb_br_places_hold(obj, br_holds, &ask);
	if (kind != ZFDB_EV_STOP || obj->state != ZFDB_SETTLED || obj->asleep)
		calls->wish(table->arg, &key, &obj->told, &ev);
	if (!zfdb_table_step(table, entry, &ev.base, &todo.base))
		entry = NULL;
	if (entry && todo.send) {
		todo.op.all_vlans = !key.vlan;
		request = calls->send(table->arg, &key, &todo);
		if (request)
			obj->told = todo.tells;
		zfdb_table_queued(table, entry, request);
	}
	if (todo.read)
		calls->read(table->arg, &key);
}

static bool br_to_group(const struct zfdb_entry *entry, uint32_t group)
{
	const struct zfdb_br_wish *sent = &container_of(entry, struct br_entry, entry)->obj.sent;

	return sent->want == ZFDB_BR_NET && sent->to.to == ZFDB_DEV_TO_GROUP &&
	       sent->to.group == group;
}

static void br_ended(struct zfdb_table *table, const struct zfdb_entry *entry)
{
	const struct zfdb_br_told *told = &container_of(entry, struct br_entry, entry)->obj.told;

	if (told->what != ZFDB_BR_NONE)
		br_calls(table)->ended(table->arg, &entry->key, told);
}

static const struct zfdb_kind br_kind = {
	.make = br_make,
	.free = br_free,
	.step = br_step,
	.send = br_send,
	.to_group = br_to_group,
	.ended = br_ended,
	.waits = true,
};

void zfdb_br_table_init(struct zfdb_table *table, const struct zfdb_br_calls *calls, void *arg)
{
	zfdb_table_setup(table, &br_kind, &calls->base, arg);
}

void zfdb_br_table_kick(struct zfdb_table *table, const struct zfdb_key *key,
			const struct zfdb_br_place *unlearn, bool read_again)
{
	struct zfdb_entry *entry = zfdb_table_kicked(table, key);

	if (!entry)
		return;
	/* due or out now: both wait for the next sending, or for the end of what is open */
	if (unlearn)
		br_obj(entry)->unlearn = *unlearn;
	br_obj(entry)->read_again |= read_again;
	table->calls->wake(table->arg);
}

void zfdb_br_table_send_first(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	const struct zfdb_br_obj *obj = entry ? br_obj(entry) : NULL;

	if (obj && obj->state == ZFDB_OUT && obj->sent.want == ZFDB_BR_NET)
		br_send(table, entry, ZFDB_EV_PASS);
	else
		zfdb_table_send_key(table, key);
}

void zfdb_br_table_take_in(struct zfdb_table *table, const struct zfdb_key *key,
			   const struct zfdb_br_told *told)
{
	struct zfdb_entry *entry = zfdb_table_take_in(table, key);
	struct zfdb_br_obj *obj;

	if (!entry)
		return;
	obj = br_obj(entry);
	obj->told = *told;
	obj->before[0] = told->at;
	obj->last.outcome = ZFDB_BR_STANDS;
	obj->sent = (struct zfdb_br_wish){
		.want = ZFDB_BR_NET,
		.at = told->at,
		.sticky = told->sticky,
		.vni = told->vni,
		.to = told->to,
	};
}

void zfdb_br_table_answer(struct zfdb_table *table, const struct zfdb_key *key, uint32_t request,
			  const struct zfdb_br_result *result)
{
	const struct zfdb_br_calls *calls = br_calls(table);
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	struct zfdb_br_event ev = {
		.kind = ZFDB_EV_ANSWER,
		.request = request,
		.result = *result,
	};
	struct zfdb_br_wish sent;
	struct zfdb_br_do todo;

	if (!entry)
		return;
	sent = br_obj(entry)->sent;
	/* it is a walk over the L3 instances, and a wished row keeps its object anyway */
	ev.keep = !wants_row(&sent) && calls->keep(table->arg, key);
	zfdb_table_step(table, entry, &ev.base, &todo.base);
	if (!todo.answered)
		return;
	zfdb_table_answered(table);
	if (result->outcome == ZFDB_BR_REFUSED && result->err &&
	    zfdb_table_refused(table, result->err))
		calls->refused(table->arg, key, &sent, result->err);
	if (todo.read)
		calls->read(table->arg, key);
	/* the last: it changes the tables, and the key may be kicked */
	if (todo.host_ends)
		calls->host_ends(table->arg, key, sent.port);
}

bool zfdb_br_table_ask(struct zfdb_table *table, const struct zfdb_key *key,
		       enum zfdb_gw_event_kind kind)
{
	return false;
}

void zfdb_br_table_pass_ends(struct zfdb_table *table)
{
}

void zfdb_br_table_entry_heard(struct zfdb_table *table, const struct zfdb_key *key, bool there)
{
}

const struct zfdb_br_obj *zfdb_br_table_find(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	return entry ? br_obj(entry) : NULL;
}

struct zfdb_br_known zfdb_br_table_known(struct zfdb_table *table, const struct zfdb_key *key)
{
	const struct zfdb_br_obj *obj = zfdb_br_table_find(table, key), *vlan0 = NULL;
	struct zfdb_key all = *key;

	if (key->vlan) {
		all.vlan = 0;
		vlan0 = zfdb_br_table_find(table, &all);
	}
	return (struct zfdb_br_known){
		.out = obj && obj->state == ZFDB_OUT ? &obj->sent : NULL,
		.out_vlan0 = vlan0 && vlan0->state == ZFDB_OUT ? &vlan0->sent : NULL,
		.object = obj,
		.unsettled = obj && obj->state != ZFDB_SETTLED,
	};
}
