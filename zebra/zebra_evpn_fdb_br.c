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
DEFINE_MTYPE_STATIC(ZEBRA, ZFDB_BR_GW, "EVPN FDB entry of a gateway");
DEFINE_MTYPE_STATIC(ZEBRA, ZFDB_BR_OWED, "EVPN FDB rows to go from a port");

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
		/* a row that a read has brought can be a peer's again before the read ends */
		.unread = claim->inactive && (!claim->known || claim->reads),
	};
}

static struct zfdb_br_wish claim_wish(const struct zfdb_br_claim *claim)
{
	const struct zfdb_br_wish release = { .want = ZFDB_BR_RELEASE };
	const struct zfdb_br_wish gone = { .want = ZFDB_BR_RELEASE, .host_gone = true };
	const struct zfdb_br_wish unread = { .want = ZFDB_BR_RELEASE, .unread = !claim->reads };
	const struct zfdb_br_wish none = { .want = ZFDB_BR_NONE };

	switch (claim->place) {
	case ZFDB_DEV_PLACE_NONE:
		return claim->known && !claim->reads ? none : unread;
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
	const struct zfdb_br_claim *l2 = &facts->l2, *l3 = &facts->l3;
	struct zfdb_br_wish wish = { .want = ZFDB_BR_RELEASE };

	/*
	 * No frame finds the row at VLAN 0 of a filtering bridge, and a write
	 * without a VLAN reaches the MAC's rows in every VLAN of the port.
	 */
	*asleep = facts->no_vlan;
	if (facts->no_vlan || facts->stopping)
		return wish;
	if (l2->there)
		wish = claim_wish(l2);
	/* a router MAC comes where the L2 instance has no row for the MAC */
	if (l3->there && l3->place != ZFDB_DEV_PLACE_NONE &&
	    (!l2->there || l2->place == ZFDB_DEV_PLACE_NONE || wish.want == ZFDB_BR_NONE))
		wish = claim_wish(l3);
	return wish;
}

bool zfdb_br_wish_same(const struct zfdb_br_wish *a, const struct zfdb_br_wish *b)
{
	/* the destination is for a remote FIB, the bridge's row is the same with another */
	return a->want == b->want && a->gateway == b->gateway && place_same(&a->at, &b->at) &&
	       a->sticky == b->sticky && a->inactive == b->inactive;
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

/* Behind a delete with this answer the row is not there: it went, nobody had it, or its device ended */
static bool answer_gone(const struct zfdb_br_answer *answer)
{
	return answer->kind == ZFDB_DEV_ANSWER_TAKEN ||
	       (answer->kind == ZFDB_DEV_ANSWER_ERROR &&
		(answer->err == ENOENT || answer->err == ENODEV));
}

/*
 * The kernel refused the delete, which says nothing of the row: a port or the
 * bridge that has lost the VLAN keeps the rows there that do not age.
 */
static bool answer_refused(const struct zfdb_br_answer *answer)
{
	return answer->kind == ZFDB_DEV_ANSWER_ERROR && !answer_gone(answer) &&
	       err_no_place(answer->err);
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

/* The put was refused, or the delete, or both */
static enum zfdb_br_msg op_end_refused(struct zfdb_br_operation *op)
{
	/* the static row has gone with the delete: frames are flooded */
	if (op->wish.want == ZFDB_BR_RELEASE && !op->kept_err)
		return op_end(op, ZFDB_BR_NO_ROW, 0);
	if (op->wish.want == ZFDB_BR_HOST && err_no_place(op->refused))
		return op_end(op, ZFDB_BR_NO_PLACE, op->refused);
	return op_end(op, ZFDB_BR_REFUSED, op->refused ?: op->kept_err);
}

/* The row is where it was, and the kernel does not take it away */
static enum zfdb_br_msg op_end_kept(struct zfdb_br_operation *op)
{
	op->result.inactive = false;
	if (!op->row.on_bridge || op->gateway == ZFDB_GW_ASK_NOTHING)
		return op_end_refused(op);
	op->result.own_err = op->kept_err;
	return op_end(op, ZFDB_BR_OWN_ENTRY, 0);
}

static enum zfdb_br_msg op_delete(struct zfdb_br_operation *op, enum zfdb_br_phase phase,
				  ifindex_t port)
{
	/* it was refused there, and the row was found there again */
	if (op->kept_err && op->kept == port)
		return op_end_kept(op);
	op->phase = phase;
	op->port = port;
	return ZFDB_BR_MSG_DELETE;
}

static enum zfdb_br_msg op_look(struct zfdb_br_operation *op)
{
	op->phase = ZFDB_BR_PHASE_LOOK;
	return ZFDB_BR_MSG_LOOK;
}

static bool put_inactive(const struct zfdb_br_operation *op)
{
	if (op->wish.want == ZFDB_BR_RELEASE)
		return op->result.inactive;
	return op->wish.inactive && !(op->wish.unread && op->found_active);
}

/*
 * The kernel does not age a static row. It tells once that its host is silent,
 * and marks the row with it. A host that zebra has as active needs a row
 * without that mark, else its end would never be told. A frame takes the mark
 * away, and so does a put without the watch, no other put does.
 */
static bool put_is_bare(const struct zfdb_br_operation *op)
{
	return op->wish.want == ZFDB_BR_ACCESS && !op->wish.unread && !op->wish.inactive &&
	       op->result.inactive;
}

/* Write the wish, or for a release the row on its port so that it ages */
static enum zfdb_br_msg op_put(struct zfdb_br_operation *op)
{
	bool net = op->wish.want == ZFDB_BR_NET, bare = put_is_bare(op);

	op->phase = bare ? ZFDB_BR_PHASE_PUT_BARE : ZFDB_BR_PHASE_PUT;
	op->port = op->wish.want == ZFDB_BR_RELEASE ? op->ages : op->wish.port;
	op->put = (struct zfdb_br_row){
		.port = op->port,
		.state = op->wish.want == ZFDB_BR_ACCESS || (net && op->wish.sticky)
				 ? ZFDB_BR_ROW_STATIC
				 : ZFDB_BR_ROW_DYNAMIC,
		.sticky = net && op->wish.sticky,
		.extern_learn = net && !op->wish.sticky,
		/* so that a host's own row, which has none, can be told from it */
		.watched = !net && !bare,
		.inactive = put_inactive(op),
	};
	return ZFDB_BR_MSG_PUT;
}

static bool wish_has_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS ||
	       wish->want == ZFDB_BR_HOST;
}

/*
 * A refused delete. What has become of the row says a look, once: a put in
 * front of it takes the row to the wished port, where the kernel deletes it if
 * the put has left a mark. A destination that ages does not take "local" away.
 */
static enum zfdb_br_msg op_delete_refused(struct zfdb_br_operation *op, int err)
{
	if (op->kept_err)
		return op_end_kept(op);
	op->kept_err = err;
	op->kept = op->port;
	if (op->phase == ZFDB_BR_PHASE_DELETE_FOUND && wish_has_row(&op->wish) &&
	    !(op->row.state == ZFDB_BR_ROW_LOCAL && op->wish.want == ZFDB_BR_NET &&
	      !op->wish.sticky))
		return op_put(op);
	return op_look(op);
}

/* What the other owners wish */
static enum zfdb_br_msg op_beneath(struct zfdb_br_operation *op)
{
	/* a delete names its port: what stands elsewhere is not hit */
	if (op->own && (op->wish.want == ZFDB_BR_NONE || op->wish.want == ZFDB_BR_RELEASE))
		return op_delete(op, ZFDB_BR_PHASE_DELETE_OWN, op->own);
	return op_look(op);
}

static enum zfdb_br_msg op_begin(struct zfdb_br_operation *op)
{
	if (op->gateway != ZFDB_GW_ASK_ON)
		return op_beneath(op);
	/* it takes the place of every row, so there is no need to look */
	op->phase = ZFDB_BR_PHASE_PUT_ENTRY;
	op->put = (struct zfdb_br_row){ .state = ZFDB_BR_ROW_LOCAL, .on_bridge = true };
	return ZFDB_BR_MSG_PUT;
}

bool zfdb_br_row_as_wished(const struct zfdb_br_row *row, const struct zfdb_br_wish *wish)
{
	if (row->port != wish->port || row->state == ZFDB_BR_ROW_LOCAL)
		return false;
	if (wish->want == ZFDB_BR_NET)
		return (row->state == ZFDB_BR_ROW_STATIC) == wish->sticky &&
		       row->sticky == wish->sticky && row->extern_learn == !wish->sticky;
	return row->state == ZFDB_BR_ROW_STATIC && row->watched && !row->extern_learn &&
	       (row->inactive == wish->inactive || wish->unread);
}

static enum zfdb_br_msg op_found_local(struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	if (op->wish.want != ZFDB_BR_NET && op->wish.want != ZFDB_BR_ACCESS)
		return op_end(op, ZFDB_BR_LEFT, 0);
	if (row->on_bridge && op->local_goes)
		return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
	return op_end(op, ZFDB_BR_REFUSED, 0);
}

static enum zfdb_br_msg op_own_entry_stands(struct zfdb_br_operation *op)
{
	op->result.inactive = false;
	op->result.own_err = 0;
	return op_end(op, ZFDB_BR_OWN_ENTRY, 0);
}

/* A gateway set has a say about the bridge's own entry, and it is there */
static enum zfdb_br_msg op_found_entry(struct zfdb_br_operation *op)
{
	if (op->gateway != ZFDB_GW_ASK_OFF)
		return op_own_entry_stands(op);
	/*
	 * A destination that ages leaves "local" and frames go up. The mark of
	 * a dynamic row stays under a sticky one. Without a VLAN each copy of
	 * the entry has to go.
	 */
	if (op->wish.want != ZFDB_BR_NET || !op->wish.sticky || op->row.extern_learn ||
	    op->all_vlans)
		return op_delete(op, ZFDB_BR_PHASE_DELETE_ENTRY, op->row.port);
	op_put(op);
	op->phase = ZFDB_BR_PHASE_PUT_OVER_ENTRY;
	return ZFDB_BR_MSG_PUT;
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
	op->found_active = !vxlan && row->port == op->wish.port && !op->result.inactive;

	switch (op->wish.want) {
	case ZFDB_BR_NET:
		if (zfdb_br_row_as_wished(row, &op->wish)) {
			op->result.inactive = false;
			return op_end(op, ZFDB_BR_STANDS, 0);
		}
		/* any mark stays under a put, and a sticky row does not move */
		if (!vxlan && row->state == ZFDB_BR_ROW_DYNAMIC && !row->sticky &&
		    !(row->extern_learn && op->wish.sticky))
			return op_put(op);
		return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);

	case ZFDB_BR_ACCESS:
		if (zfdb_br_row_as_wished(row, &op->wish))
			return op_end(op, ZFDB_BR_STANDS, 0);
		if (vxlan || marked)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
		return op_put(op);

	case ZFDB_BR_HOST:
		if ((vxlan && ours) || marked)
			return op_delete(op, ZFDB_BR_PHASE_DELETE_FOUND, row->port);
		/* on an active one the kernel would not tell when the host speaks */
		if (on_port && (row->state == ZFDB_BR_ROW_STATIC || row->port != op->wish.port ||
				(op->wish.inactive && !row->inactive && !op->wish.unread)))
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

static enum zfdb_br_msg op_found_none(struct zfdb_br_operation *op)
{
	return wish_has_row(&op->wish) ? op_put(op) : op_end(op, ZFDB_BR_NO_ROW, 0);
}

static enum zfdb_br_msg op_looked(struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	op->row = *row;
	if (row->on_bridge && op->gateway != ZFDB_GW_ASK_NOTHING)
		return op_found_entry(op);
	if (port_is_vxlan(op, row->port))
		return op_found(op, true);
	if (row->on_bridge || port_is_access(op, row->port) || !port_matters(op, row))
		return op_found(op, false);
	op->phase = ZFDB_BR_PHASE_KIND;
	op->port = row->port;
	return ZFDB_BR_MSG_KIND;
}

static enum zfdb_br_msg op_put_refused(struct zfdb_br_operation *op,
				       const struct zfdb_br_answer *answer)
{
	if (answer->kind != ZFDB_DEV_ANSWER_ERROR)
		return op_not_known(op, answer);
	op->refused = answer->err;
	op->result.inactive = false;
	/* zebra's old row would still take frames to its old place */
	if (op->found)
		return op_delete(op, ZFDB_BR_PHASE_DELETE_REFUSED, op->found);
	return op_end_refused(op);
}

enum zfdb_br_msg zfdb_br_next(struct zfdb_br_operation *op, const struct zfdb_br_answer *answer)
{
	switch (op->phase) {
	case ZFDB_BR_PHASE_START:
		if (op->unlearn)
			return op_delete(op, ZFDB_BR_PHASE_UNLEARN, op->unlearn);
		return op_begin(op);

	case ZFDB_BR_PHASE_UNLEARN:
		/* it is a learned one, which goes with its port and with the VLAN there */
		op->result.unlearn_again = !answer_gone(answer) && !answer_refused(answer);
		if (answer->kind == ZFDB_DEV_ANSWER_LOST)
			break;
		return op_begin(op);

	case ZFDB_BR_PHASE_PUT_ENTRY:
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN)
			return op_own_entry_stands(op);
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR)
			break;
		op->result.own_err = answer->err ?: EIO;
		return op_beneath(op);

	case ZFDB_BR_PHASE_DELETE_OWN:
		if (answer_refused(answer))
			return op_delete_refused(op, answer->err);
		if (!answer_gone(answer))
			break;
		/* what is not there is elsewhere: a host has moved it, and the mark with it */
		if (op->wish.want == ZFDB_BR_NONE && !op->all_vlans &&
		    op->gateway == ZFDB_GW_ASK_NOTHING && answer->kind == ZFDB_DEV_ANSWER_TAKEN)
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
		if (answer_refused(answer))
			return op_delete_refused(op, answer->err);
		if (!answer_gone(answer))
			break;
		op->found = 0;
		op->result.inactive = false;
		return wish_has_row(&op->wish) || op->ages ? op_put(op)
							   : op_end(op, ZFDB_BR_NO_ROW, 0);

	case ZFDB_BR_PHASE_PUT_OVER_ENTRY:
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN)
			return op_end(op, ZFDB_BR_STANDS, 0);
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR)
			break;
		return op_delete(op, ZFDB_BR_PHASE_DELETE_ENTRY, op->row.port);

	case ZFDB_BR_PHASE_DELETE_ENTRY:
		if (answer_refused(answer))
			return op_delete_refused(op, answer->err);
		if (!answer_gone(answer))
			break;
		return op_found_none(op);

	case ZFDB_BR_PHASE_PUT_BARE:
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN) {
			/* it is zebra's still, and on the wished port now */
			op->result.inactive = false;
			op->found = op->wish.port;
			return op_put(op);
		}
		return op_put_refused(op, answer);

	case ZFDB_BR_PHASE_PUT:
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN && op->kept_err && !op->put_looked) {
			op->put_looked = true;
			return op_look(op);
		}
		if (answer->kind == ZFDB_DEV_ANSWER_TAKEN) {
			/* a put with the watch takes "inactive" from no row */
			op->result.inactive = op->put.watched &&
					      (op->put.inactive || op->result.inactive);
			return op_end(op,
				      op->wish.want == ZFDB_BR_RELEASE ? ZFDB_BR_LEFT
								       : ZFDB_BR_STANDS,
				      0);
		}
		return op_put_refused(op, answer);

	case ZFDB_BR_PHASE_DELETE_REFUSED:
		/* of a wished row nothing is said but that it is refused */
		if (answer_refused(answer) && op->wish.want == ZFDB_BR_RELEASE)
			return op_delete_refused(op, answer->err);
		if (!answer_gone(answer) && !answer_refused(answer))
			break;
		return op_end_refused(op);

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

/*
 * zebra's own put or the word of a host, nobody can tell: a release writes the row
 * where it finds it, and the answer does not say where that was. A row that is to
 * stay active is written as the active one it was.
 */
static bool word_may_be_puts(const struct zfdb_br_word *word, const struct zfdb_br_wish *out)
{
	if (!out)
		return false;
	if (out->want == ZFDB_BR_RELEASE)
		return !word->is_static;
	return out->unread && word->port == out->port &&
	       word->is_static == (out->want == ZFDB_BR_ACCESS);
}

/* The put of a static row that takes "inactive" away, or somebody else's: nobody can tell */
static bool word_is_bare_put(const struct zfdb_br_word *word, const struct zfdb_br_wish *out)
{
	return out && out->want == ZFDB_BR_ACCESS && !out->inactive && !word->watched &&
	       word->is_static && word->port == out->port;
}

enum zfdb_br_heard zfdb_br_heard(const struct zfdb_br_word *word,
				 const struct zfdb_br_known *known, const struct zfdb_br_has *has)
{
	/* a read's rows are in front of the answers to what was written before */
	if (word->read && (key_open(known) || known->unsettled))
		return ZFDB_BR_HEARD_AGAIN;
	if (!word->read &&
	    (word_is_bare_put(word, known->out) || word_is_bare_put(word, known->out_vlan0)))
		return ZFDB_BR_HEARD_AGAIN;
	/* no other put of zebra leaves such a row */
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
	if (word_may_be_puts(word, known->out) || word_may_be_puts(word, known->out_vlan0))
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
			   ifindex_t unlearn, const struct zfdb_br_others *others, bool port_lives,
			   struct zfdb_br_say say[ZFDB_BR_SAY_MAX])
{
	bool shared = others && others->shared;
	struct zfdb_br_told now = {};
	unsigned int n = 0;

	/* the entry has no part in common with another row: it goes, and then nothing is told */
	if (told->what == ZFDB_BR_OWN && wish->want != ZFDB_BR_OWN) {
		say[n++] = (struct zfdb_br_say){ .bridge = true, .row = *told };
		*told = now;
	}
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
		/* the device's row was told by another key since then: it leads here again */
		if (told->what == ZFDB_BR_NET && to_same(told, &now) && !shared)
			break;
		if (told->what == ZFDB_BR_NET && !to_replaces(told, &now))
			n += say_to_gone(&say[n], told, true, shared);
		if (others && others->last.what == ZFDB_BR_NET && !to_replaces(&others->last, &now))
			n += say_to_gone(&say[n], &others->last, false, false);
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
		now.what = ZFDB_BR_OWN;
		if (told->what == ZFDB_BR_OWN)
			break;
		if (told->what == ZFDB_BR_NET)
			n += say_to_gone(&say[n], told, true, shared);
		else if (told->what == ZFDB_BR_ACCESS)
			n += say_on_port(&say[n], false, told->port, true, false);
		say[n++] = (struct zfdb_br_say){ .install = true, .bridge = true, .row = now };
		break;
	}
	*told = now;
	return n;
}

unsigned int zfdb_br_last_words(const struct zfdb_br_told *told, bool shared,
				struct zfdb_br_say say[ZFDB_BR_SAY_MAX])
{
	const struct zfdb_br_wish none = { .want = ZFDB_BR_NONE };
	const struct zfdb_br_others others = { .shared = shared };
	struct zfdb_br_told last = *told;

	return zfdb_br_words(&last, &none, 0, &others, false, say);
}

/* ---- the object ---- */

static bool wants_row(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS;
}

/* No object is needed any more, if nothing has changed meanwhile */
static bool obj_ends(const struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	if (ev->keep || (obj->gw && obj->gw->there) || obj->unlearn.port || wants_row(&obj->sent))
		return false;
	/* that of the bridge's own address is left to the kernel, and a remote FIB has it */
	if (obj->told.what == ZFDB_BR_OWN)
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

bool zfdb_br_known_here(const struct zfdb_br_obj *obj, uint32_t service)
{
	return zfdb_row_known(obj->service, service) && !obj->read_again;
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
	/* a host that speaks behind such a row would not be heard: the kernel has it already */
	obj->read_again |= obj->sent.unread &&
			   (ev->result.outcome == ZFDB_BR_LEFT ||
			    (ev->result.outcome == ZFDB_BR_STANDS && !ev->result.inactive));
	/* any answer but "not known" says that no other VXLAN port has a row of zebra */
	if (ev->result.outcome != ZFDB_BR_NOT_KNOWN) {
		obj->before[0] = stands ? obj->sent.at : no_place;
		/* what changed meanwhile may be the row */
		obj->own = obj->changed ? no_place : obj->before[0];
		obj->before[1] = no_place;
	}
	/*
	 * A key has one row, and the newer port is where the kernel told it last. Where no
	 * kernel is asked the row is not one of this node's, and nobody waits for its end.
	 */
	if (ev->result.unlearn_again && ev->result.outcome != ZFDB_BR_NO_KERNEL &&
	    !obj->unlearn.port)
		obj->unlearn = obj->unlearn_out;
	obj->unlearn_out = no_place;
}

/* ---- what a gateway set asks ---- */

static bool obj_pause_runs(const struct zfdb_br_obj *obj, int64_t now)
{
	return obj->pause && now < obj->next_try;
}

static enum zfdb_gw_ask obj_asks(const struct zfdb_br_obj *obj, bool pause_runs)
{
	return obj->gw ? zfdb_gw_asks(obj->gw, pause_runs) : ZFDB_GW_ASK_NOTHING;
}

/*
 * The put or the delete of the own entry was refused and is still wanted. The
 * pause belongs to it: the row beneath can change and is written, what was
 * refused waits for its time.
 */
static bool obj_entry_was_refused(const struct zfdb_br_obj *obj)
{
	return obj_asks(obj, true) != obj_asks(obj, false);
}

bool zfdb_br_out_for_word(const struct zfdb_br_obj *obj)
{
	enum zfdb_gw_ask word = obj_asks(obj, false);

	return obj->request && !obj->in_pause && obj->sent.gateway == word &&
	       (word == ZFDB_GW_ASK_ON || word == ZFDB_GW_ASK_OFF);
}

/* The record follows whether a frame finds the key's row: true if one does again */
static bool obj_gw_wakes(struct zfdb_br_obj *obj, bool no_vlan, int64_t now)
{
	const struct zfdb_gw_event ev = {
		.kind = no_vlan ? ZFDB_GW_EV_SLEEPS : ZFDB_GW_EV_WAKES,
		.now = now,
	};

	if (!obj->gw || obj->gw_sleeps == no_vlan)
		return false;
	obj->gw_sleeps = no_vlan;
	zfdb_gw_step(obj->gw, &ev);
	return !no_vlan;
}

/* What the answer to an operation says of the own entry */
static enum zfdb_gw_event_kind obj_entry_answer(const struct zfdb_br_obj *obj,
						const struct zfdb_br_result *result)
{
	enum zfdb_gw_ask asked = obj->in_pause ? ZFDB_GW_ASK_LEAVE : obj->sent.gateway;

	switch (result->outcome) {
	case ZFDB_BR_OUTCOME_NONE:
	case ZFDB_BR_NOT_KNOWN:
		return ZFDB_GW_EV_NOT_KNOWN;
	case ZFDB_BR_OWN_ENTRY:
		return result->own_err ? ZFDB_GW_EV_KEPT : ZFDB_GW_EV_IN;
	case ZFDB_BR_NO_KERNEL:
		/* a kernel that is not asked has what is wanted */
		if (asked == ZFDB_GW_ASK_ON ||
		    (asked == ZFDB_GW_ASK_LEAVE && obj->gw->known == ZFDB_GW_IN))
			return ZFDB_GW_EV_IN;
		return ZFDB_GW_EV_OUT;
	case ZFDB_BR_STANDS:
	case ZFDB_BR_NO_ROW:
	case ZFDB_BR_LEFT:
	case ZFDB_BR_REFUSED:
	case ZFDB_BR_NO_PLACE:
		break;
	}
	return result->own_err ? ZFDB_GW_EV_REFUSED : ZFDB_GW_EV_OUT;
}

/* The answer to an operation, for the record: how the object goes on */
static void obj_gw_answered(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev,
			    struct zfdb_event *base)
{
	struct zfdb_gw_event gw = {
		.now = ev->now,
		.asleep = ev->no_vlan,
		.err = ev->result.own_err,
	};

	obj_gw_wakes(obj, ev->no_vlan, ev->now);
	gw.kind = obj_entry_answer(obj, &ev->result);
	switch (zfdb_gw_step(obj->gw, &gw)) {
	case ZFDB_GW_DO_TRY_AGAIN:
		if (obj->in_pause)
			base->keeps = true;
		else
			base->failed = true;
		return;
	case ZFDB_GW_DO_SEND:
		obj->changed = true;
		return;
	case ZFDB_GW_DO_NOTHING:
		break;
	}
	/* a remote FIB was told of another row than the one that stands */
	if (gw.kind != ZFDB_GW_EV_NOT_KNOWN && !gw.asleep &&
	    (ev->result.outcome == ZFDB_BR_OWN_ENTRY || gw.kind == ZFDB_GW_EV_IN) !=
		    (obj->told.what == ZFDB_BR_OWN))
		obj->changed = true;
}

/* A remote FIB is told what the operation is taken to bring */
static void obj_words(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev,
		      struct zfdb_br_do *todo)
{
	const struct zfdb_br_wish entry = { .want = ZFDB_BR_OWN };
	bool in = obj->gw && obj->gw->known == ZFDB_GW_IN;
	/* what was refused once is not taken to go through now, and one whose delete was is there */
	bool own = todo->op.gateway == ZFDB_GW_ASK_ON	   ? !obj->gw->err
		   : todo->op.gateway == ZFDB_GW_ASK_OFF   ? obj->gw->err
		   : todo->op.gateway == ZFDB_GW_ASK_LEAVE ? in
							   : false;

	todo->tells = obj->told;
	/* the entry stays when zebra stops, so nothing is said of it */
	if (ev->kind == ZFDB_EV_STOP && obj->told.what == ZFDB_BR_OWN)
		return;
	todo->n_say = zfdb_br_words(&todo->tells, own ? &entry : &ev->wish, obj->unlearn.port,
				    &ev->others, ev->port_lives, todo->say);
}

/* pause_runs: that of the last operation, before this one is sent */
static void obj_send(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev, bool pause_runs,
		     struct zfdb_br_do *todo)
{
	const struct zfdb_gw_event sent = {
		.kind = ZFDB_GW_EV_SENT,
		.now = ev->now,
		.pause_runs = pause_runs,
	};
	/* a word is not read when zebra stops: a release leaves the own entry as it is */
	bool asks = obj->gw && ev->kind != ZFDB_EV_STOP;

	if (ev->wish.want == ZFDB_BR_NET)
		before_add(obj, &ev->wish.at);
	todo->op = (struct zfdb_br_operation){
		.wish = ev->wish,
		.gateway = asks ? obj_asks(obj, pause_runs) : ZFDB_GW_ASK_NOTHING,
		.own = obj->own.port,
		.before = { obj->before[0].port, obj->before[1].port },
		.vxlan = { ev->vxlan[0], ev->vxlan[1] },
		.access = ev->port_lives && obj->told.what == ZFDB_BR_ACCESS ? obj->told.port : 0,
		.unlearn = obj->unlearn.port,
	};
	obj_words(obj, ev, todo);
	obj->sent = ev->wish;
	obj->sent.gateway = asks ? obj_asks(obj, false) : ZFDB_GW_ASK_NOTHING;
	obj->in_pause = asks && pause_runs && obj_entry_was_refused(obj);
	if (asks)
		zfdb_gw_step(obj->gw, &sent);
	obj->unlearn_out = obj->unlearn;
	obj->unlearn = no_place;
}

/* The host of the operation is on no port of the bridge */
static bool host_is_gone(const struct zfdb_br_wish *sent, enum zfdb_br_outcome outcome)
{
	if (sent->want == ZFDB_BR_HOST)
		return outcome == ZFDB_BR_NO_PLACE;
	/* also if the kernel keeps the row of a port that cannot have it any more */
	return sent->host_gone && (!zfdb_br_failed(outcome) || outcome == ZFDB_BR_REFUSED);
}

struct zfdb_br_do zfdb_br_step(struct zfdb_br_obj *obj, const struct zfdb_br_event *ev)
{
	bool queued = ev->kind == ZFDB_EV_QUEUED && obj->state == ZFDB_OUT && !obj->request;
	bool answered = ev->kind == ZFDB_EV_ANSWER && obj->state == ZFDB_OUT && ev->request &&
			ev->request == obj->request;
	bool changed = obj->changed, pause_runs = obj_pause_runs(obj, ev->now), woken;
	struct zfdb_event base = ev->base;
	struct zfdb_br_wish wish = ev->wish;
	struct zfdb_br_do todo = {};

	switch (ev->kind) {
	case ZFDB_EV_KICK:
		if (obj->state == ZFDB_NONE && ev->device_lives)
			*obj = (struct zfdb_br_obj){};
		base.waits = true;
		break;
	case ZFDB_EV_SEND:
		woken = obj_gw_wakes(obj, ev->no_vlan, ev->now);
		wish.gateway = obj_asks(obj, false);
		/* a port to unlearn does not wait for a wish that is refused */
		base.same = !woken && !obj->unlearn.port && zfdb_br_wish_same(&obj->sent, &wish);
		base.keeps = !woken && obj_entry_was_refused(obj);
		/* what becomes of the row meanwhile is not heard */
		if (ev->asleep && ev->no_vlan)
			obj->own = no_place;
		break;
	case ZFDB_EV_PASS:
		/*
		 * The words about an access port are judged by the operation that
		 * is out: only one that writes no such row can be passed.
		 */
		wish.gateway = obj_asks(obj, false);
		base.same = obj->sent.want != ZFDB_BR_NET || zfdb_br_wish_same(&obj->sent, &wish);
		base.keeps = obj_entry_was_refused(obj);
		break;
	case ZFDB_EV_QUEUED:
		base.keeps = obj->in_pause;
		if (queued)
			obj_queued(obj, ev);
		break;
	case ZFDB_EV_ANSWER:
		if (!answered)
			break;
		obj_answered(obj, ev);
		base.stands = ev->result.outcome == ZFDB_BR_STANDS ||
			      ev->result.outcome == ZFDB_BR_OWN_ENTRY;
		/* a kernel that is not asked says the same to a second try: the port waits for a kick */
		base.failed = zfdb_br_failed(ev->result.outcome) ||
			      (ev->result.unlearn_again && ev->result.outcome != ZFDB_BR_NO_KERNEL);
		/* one from before the record has not looked for the entry */
		if (obj->sent.gateway != ZFDB_GW_ASK_NOTHING && obj->gw)
			obj_gw_answered(obj, ev, &base);
		base.ends = obj_ends(obj, ev);
		todo.host_ends = !changed && host_is_gone(&obj->sent, ev->result.outcome);
		break;
	case ZFDB_EV_PAUSE_OVER:
	case ZFDB_EV_DEVICE_ENDED:
	case ZFDB_EV_STOP:
		break;
	}

	todo.base = zfdb_step(&obj->base, &base);

	/* a wish that a pause holds is not sent, and says nothing of the row */
	if (todo.send && ev->kind != ZFDB_EV_STOP && wish_has_row(&ev->wish))
		obj->service = ev->service;
	/* whether the port was unlearned is not heard any more */
	if (todo.send && ev->kind == ZFDB_EV_PASS && !obj->unlearn.port)
		obj->unlearn = obj->unlearn_out;
	if (todo.send)
		obj_send(obj, ev, pause_runs, &todo);
	if (ev->kind == ZFDB_EV_KICK && obj->state != ZFDB_NONE && obj->state != ZFDB_STOPPED) {
		if (ev->unlearn.port)
			obj->unlearn = ev->unlearn;
		obj->read_again |= ev->read_again;
	}
	if (obj->read_again && (obj->state == ZFDB_SETTLED || obj->state == ZFDB_NONE)) {
		todo.read = ev->kind != ZFDB_EV_DEVICE_ENDED;
		obj->read_again = false;
		/* nobody hears of the end of this read: until a row is wished again it is as before one */
		obj->service = 0;
	}
	return todo;
}

bool zfdb_br_keys_overlap(const struct zfdb_key *a, const struct zfdb_key *b)
{
	/* the kernel knows the index alone, and a new bridge can have that of an older one */
	return a->ifindex == b->ifindex && !memcmp(&a->mac, &b->mac, sizeof(a->mac)) &&
	       (a->vlan == b->vlan || !a->vlan || !b->vlan);
}

/* ---- the table ---- */

struct br_entry {
	struct zfdb_entry entry;
	struct zfdb_br_obj obj;
	/*
	 * A remote FIB has one row of the device for all keys of the MAC, and this
	 * key spoke of it last: no other one takes it back. It is in the tree then.
	 */
	bool speaks;
	struct zfdb_spoken_item spoken_item;
	/* the counts that obj.unlearn and obj.unlearn_out are in */
	struct zfdb_owed *owed[2];
};

/* The rows of a VLAN that have to go from a port, there while there is one */
struct zfdb_owed {
	struct zfdb_table *table;
	struct zfdb_br_place place;
	vlanid_t vlan;
	unsigned int count;
	struct zfdb_owed_item item;
};

static int br_owed_cmp(const struct zfdb_owed *a, const struct zfdb_owed *b)
{
	int ret = numcmp(a->place.port, b->place.port);

	if (!ret)
		ret = numcmp(a->place.entered, b->place.entered);
	return ret ? ret : numcmp(a->vlan, b->vlan);
}

DECLARE_RBTREE_UNIQ(zfdb_owed, struct zfdb_owed, item, br_owed_cmp);

/* By the device's row that was told */
static int br_spoken_cmp(const struct br_entry *a, const struct br_entry *b)
{
	int ret = numcmp(a->obj.told.port, b->obj.told.port);

	if (!ret)
		ret = numcmp(a->obj.told.vni, b->obj.told.vni);
	return ret ? ret : memcmp(&a->entry.key.mac, &b->entry.key.mac, sizeof(a->entry.key.mac));
}

DECLARE_RBTREE_UNIQ(zfdb_spoken, struct br_entry, spoken_item, br_spoken_cmp);

/* Few MACs are a gateway's, so the record is no part of the object */
struct br_gw {
	struct zfdb_gw gw;
	struct zfdb_table *table;
	struct zfdb_entry *entry;
	struct zfdb_gws_item item;
};

DECLARE_DLIST(zfdb_gws, struct br_gw, item);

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

static void br_gw_make(struct zfdb_table *table, struct zfdb_entry *entry)
{
	struct br_gw *br = XCALLOC(MTYPE_ZFDB_BR_GW, sizeof(*br));

	br->table = table;
	br->entry = entry;
	zfdb_gws_add_tail(&table->gws, br);
	br_obj(entry)->gw = &br->gw;
	br_obj(entry)->gw_sleeps = false;
}

static void br_gw_free(struct zfdb_br_obj *obj)
{
	struct br_gw *br = container_of(obj->gw, struct br_gw, gw);

	obj->gw = NULL;
	zfdb_gws_del(&br->table->gws, br);
	XFREE(MTYPE_ZFDB_BR_GW, br);
}

/* Behind an event that can have ended the record */
static void br_gw_look(struct zfdb_entry *entry)
{
	struct zfdb_br_obj *obj = br_obj(entry);

	if (obj->gw && !obj->gw->there)
		br_gw_free(obj);
}

static struct zfdb_owed *br_owed_get(struct zfdb_table *table, const struct zfdb_br_place *place,
				     vlanid_t vlan)
{
	const struct zfdb_owed ref = { .place = *place, .vlan = vlan };
	struct zfdb_owed *owed;

	if (!place->port)
		return NULL;
	owed = zfdb_owed_find(&table->owed, &ref);
	if (!owed) {
		owed = XCALLOC(MTYPE_ZFDB_BR_OWED, sizeof(*owed));
		*owed = ref;
		owed->table = table;
		zfdb_owed_add(&table->owed, owed);
	}
	owed->count++;
	return owed;
}

/* The answer is whether it was the last row */
static bool br_owed_put(struct zfdb_owed *owed)
{
	if (!owed || --owed->count)
		return false;
	zfdb_owed_del(&owed->table->owed, owed);
	XFREE(MTYPE_ZFDB_BR_OWED, owed);
	return true;
}

/*
 * The one place that counts the rows that have to go, behind each change of an object.
 * Both of its places count: the one that waits, and the one an operation has with it.
 */
static void br_owes(struct zfdb_table *table, struct zfdb_entry *entry)
{
	struct br_entry *br = container_of(entry, struct br_entry, entry);
	const bool lives = br->obj.state != ZFDB_NONE && br->obj.state != ZFDB_STOPPED;
	const struct zfdb_br_place now[2] = { lives ? br->obj.unlearn : no_place,
					      lives ? br->obj.unlearn_out : no_place };
	struct zfdb_owed *was[2] = { br->owed[0], br->owed[1] };

	if (!was[0] && !was[1] && !now[0].port && !now[1].port)
		return;
	for (unsigned int i = 0; i < array_size(now); i++)
		br->owed[i] = br_owed_get(table, &now[i], entry->key.vlan);
	for (unsigned int i = 0; i < array_size(was); i++) {
		const struct zfdb_br_place place = was[i] ? was[i]->place : no_place;

		if (br_owed_put(was[i]) && br_calls(table)->unlearned)
			br_calls(table)->unlearned(table->arg, &place, entry->key.vlan);
	}
}

unsigned int zfdb_br_table_owed(const struct zfdb_table *table, const struct zfdb_br_place *place,
				vlanid_t vlan)
{
	const struct zfdb_owed ref = { .place = *place, .vlan = vlan };
	const struct zfdb_owed *owed = zfdb_owed_const_find(&table->owed, &ref);

	return owed ? owed->count : 0;
}

static void br_free(struct zfdb_entry *entry)
{
	struct br_entry *br = container_of(entry, struct br_entry, entry);

	br_owed_put(br->owed[0]);
	br_owed_put(br->owed[1]);

	if (br->obj.gw)
		br_gw_free(&br->obj);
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

static void br_doubt(struct zfdb_entry *entry)
{
	br_obj(entry)->own = no_place;
}

/* No frame finds the row at VLAN 0 of a bridge that filters */
static bool br_no_vlan(const struct zfdb_table *table, const struct zfdb_key *key)
{
	return !key->vlan && br_calls(table)->no_vlan(table->arg, key);
}

struct holds_arg {
	const struct zfdb_table *table;
	const struct zfdb_key *key;
};

/* Another key has told of the device's row since this one did */
static bool br_shared(const struct zfdb_entry *entry)
{
	const struct br_entry *br = container_of(entry, struct br_entry, entry);

	return br->obj.told.what == ZFDB_BR_NET && !br->speaks;
}

/* What another key has told last of the device's row that is wished */
static struct zfdb_br_told br_last_told(const struct zfdb_table *table,
					const struct zfdb_entry *entry,
					const struct zfdb_br_wish *wish)
{
	const struct br_entry ref = {
		.entry.key.mac = entry->key.mac,
		.obj.told = { .port = wish->port, .vni = wish->vni },
	};
	const struct br_entry *last;

	if (wish->want != ZFDB_BR_NET)
		return (struct zfdb_br_told){};
	last = zfdb_spoken_const_find(&table->spoken, &ref);
	return last && &last->entry != entry ? last->obj.told : (struct zfdb_br_told){};
}

/* The key's word is not what a remote FIB has of the device's row any more: no group is held for it */
static void br_silent(struct zfdb_table *table, struct br_entry *br)
{
	if (br->speaks)
		zfdb_spoken_del(&table->spoken, br);
	br->speaks = false;
	zfdb_table_names(table, &br->entry, 0);
}

static void br_leaves(struct zfdb_table *table, struct zfdb_entry *entry)
{
	br_silent(table, container_of(entry, struct br_entry, entry));
}

/* A remote FIB is told this of the key: the group is held, and whoever tells of the device's row */
static void br_told(struct zfdb_table *table, struct zfdb_entry *entry,
		    const struct zfdb_br_told *told)
{
	struct br_entry *br = container_of(entry, struct br_entry, entry), *before;

	if (told->what != ZFDB_BR_NET) {
		br_silent(table, br);
		br->obj.told = *told;
		return;
	}
	/* its place among those that speak is by what it told */
	if (br->speaks)
		zfdb_spoken_del(&table->spoken, br);
	br->obj.told = *told;
	br->speaks = true;
	/* the new group first: it can be the one that is given back */
	zfdb_table_names(table, entry, told->to.to == ZFDB_DEV_TO_GROUP ? told->to.group : 0);
	before = zfdb_spoken_find(&table->spoken, br);
	if (before)
		br_silent(table, before);
	zfdb_spoken_add(&table->spoken, br);
}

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
		calls->wish(table->arg, &key, obj, &ev);
	ev.others.shared = br_shared(entry);
	ev.others.last = br_last_told(table, entry, &ev.wish);
	if (!zfdb_table_step(table, entry, &ev.base, &todo.base))
		entry = NULL;
	else
		br_gw_look(entry);
	if (entry && todo.send) {
		todo.op.all_vlans = !key.vlan;
		request = calls->send(table->arg, &key, &todo);
		if (request)
			br_told(table, entry, &todo.tells);
		zfdb_table_queued(table, entry, request);
	}
	if (todo.read)
		calls->read(table->arg, &key);
}

/* The bridge has no row at the key any more, which nobody tells a remote FIB else */
static void br_takes_back(struct zfdb_table *table, struct zfdb_entry *entry)
{
	const struct zfdb_br_told told = br_obj(entry)->told, none = {};

	if (told.what == ZFDB_BR_NONE)
		return;
	br_calls(table)->last_words(table->arg, &entry->key, &told, br_shared(entry));
	br_told(table, entry, &none);
}

static const struct zfdb_kind br_kind = {
	.is_key = zfdb_key_of_station,
	.make = br_make,
	.free = br_free,
	.step = br_step,
	.stepped = br_owes,
	.doubt = br_doubt,
	.send = br_send,
	.ended = br_takes_back,
	.leaves = br_leaves,
	.waits = true,
};

void zfdb_br_table_init(struct zfdb_table *table, const struct zfdb_br_calls *calls, void *arg)
{
	zfdb_table_setup(table, &br_kind, &calls->base, arg);
	zfdb_gws_init(&table->gws);
	zfdb_spoken_init(&table->spoken);
	zfdb_owed_init(&table->owed);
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
	br_owes(table, entry);
	br_obj(entry)->read_again |= read_again;
	table->calls->wake(table->arg);
}

void zfdb_br_table_send_first(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	const struct zfdb_br_obj *obj = entry ? br_obj(entry) : NULL;

	if (obj && obj->state == ZFDB_OUT && obj->sent.want == ZFDB_BR_NET) {
		zfdb_table_front(table);
		br_send(table, entry, ZFDB_EV_PASS);
	} else {
		zfdb_table_send_key(table, key);
	}
}

void zfdb_br_table_filters(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation)
{
	struct zfdb_entry *entry = zfdb_table_from(table, ifindex, incarnation, 0);

	for (; entry && entry->key.ifindex == ifindex && entry->key.incarnation == incarnation &&
	       !entry->key.vlan;
	     entry = zfdb_table_next(table, entry))
		br_takes_back(table, entry);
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
	bool asked, kept;

	if (!entry)
		return;
	sent = br_obj(entry)->sent;
	asked = br_obj(entry)->gw;
	ev.no_vlan = asked && br_no_vlan(table, key);
	/* it is a walk over the L3 instances, and a wished row keeps its object anyway */
	ev.keep = !wants_row(&sent) && calls->keep(table->arg, key);
	if (zfdb_table_step(table, entry, &ev.base, &todo.base))
		br_gw_look(entry);
	if (!todo.answered)
		return;
	zfdb_table_answered(table);
	/* what stays is another matter than what does not come */
	kept = sent.want == ZFDB_BR_NONE || sent.want == ZFDB_BR_RELEASE;
	if (result->outcome == ZFDB_BR_REFUSED && result->err &&
	    zfdb_table_refused(table, kept ? -result->err : result->err))
		calls->refused(table->arg, key, &sent, result->err);
	kept = result->outcome == ZFDB_BR_OWN_ENTRY;
	if (result->own_err && zfdb_table_refused(table, kept ? -result->own_err : result->own_err))
		calls->refused(table->arg, key,
			       &(struct zfdb_br_wish){ .want = ZFDB_BR_OWN,
						       .gateway = kept ? ZFDB_GW_ASK_OFF
								       : ZFDB_GW_ASK_ON },
			       result->own_err);
	if (todo.read)
		calls->read(table->arg, key);
	/* the last: it changes the tables, and the key may be kicked */
	if (todo.host_ends)
		calls->host_ends(table->arg, key, sent.port);
	/*
	 * What changed meanwhile goes now and not in turn: a node that takes
	 * over or gives up does not wait for a table that loads.
	 */
	if (asked)
		zfdb_table_send_key(table, key);
}

void zfdb_br_table_had(struct zfdb_table *table, const struct zfdb_key *key, uint32_t request,
		       int64_t sent)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	const struct zfdb_gw_event ev = { .kind = ZFDB_GW_EV_HAD, .sent = sent };

	if (entry && br_obj(entry)->request == request && zfdb_br_out_for_word(br_obj(entry)))
		zfdb_gw_step(br_obj(entry)->gw, &ev);
}

/* One event of the record that is not one of an operation */
static enum zfdb_gw_do br_gw_event(struct zfdb_table *table, struct zfdb_entry *entry,
				   enum zfdb_gw_event_kind kind)
{
	const struct zfdb_br_calls *calls = br_calls(table);
	struct zfdb_br_obj *obj = br_obj(entry);
	const struct zfdb_gw_event ev = {
		.kind = kind,
		.now = calls->now(table->arg),
		.asleep = br_no_vlan(table, &entry->key),
		.own_address = calls->own_address(table->arg, &entry->key),
	};
	bool woken = obj_gw_wakes(obj, ev.asleep, ev.now);
	enum zfdb_gw_do todo = zfdb_gw_step(obj->gw, &ev);

	return woken ? ZFDB_GW_DO_SEND : todo;
}

/* Another word ends the pause of what was refused before */
static void br_gw_write(struct zfdb_table *table, struct zfdb_entry *entry)
{
	const struct zfdb_key key = entry->key;

	br_obj(entry)->pause = 0;
	zfdb_table_write(table, &key);
}

bool zfdb_br_table_ask(struct zfdb_table *table, const struct zfdb_key *key,
		       enum zfdb_gw_event_kind kind)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	const struct zfdb_gw *gw;

	if (table->stopped)
		return false;
	if (!entry) {
		entry = zfdb_table_take_in(table, key);
		if (!entry)
			return false;
		entry->obj->stands = false;
	}
	if (!br_obj(entry)->gw)
		br_gw_make(table, entry);
	if (br_gw_event(table, entry, kind) == ZFDB_GW_DO_SEND)
		br_gw_write(table, entry);
	gw = br_obj(entry)->gw;
	/* a set of another bridge domain can have asked first, and for something else */
	return zfdb_gw_confirmed(gw) &&
	       kind == (gw->word == ZFDB_GW_ON ? ZFDB_GW_EV_ON : ZFDB_GW_EV_OFF);
}

void zfdb_br_table_pass_ends(struct zfdb_table *table)
{
	struct br_gw *br;

	if (table->stopped)
		return;
	frr_each_safe (zfdb_gws, &table->gws, br) {
		struct zfdb_entry *entry = br->entry;
		struct zfdb_br_obj *obj = br_obj(entry);
		enum zfdb_gw_do todo = br_gw_event(table, entry, ZFDB_GW_EV_PASS_ENDS);

		if (obj->gw->there) {
			if (todo == ZFDB_GW_DO_SEND)
				br_gw_write(table, entry);
			continue;
		}
		br_gw_free(obj);
		/* only an operation ends an object, and says what the kernel has */
		if (obj->state == ZFDB_SETTLED && !wants_row(&obj->sent) &&
		    obj->told.what != ZFDB_BR_OWN) {
			const struct zfdb_key key = entry->key;

			zfdb_table_kick(table, &key);
		}
	}
}

unsigned int zfdb_br_table_gateways(const struct zfdb_table *table)
{
	return zfdb_gws_count(&table->gws);
}

void zfdb_br_table_entry_heard(struct zfdb_table *table, const struct zfdb_key *key, bool there)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	if (table->stopped || !entry || !br_obj(entry)->gw)
		return;
	if (br_gw_event(table, entry, there ? ZFDB_GW_EV_SEEN : ZFDB_GW_EV_GONE) == ZFDB_GW_DO_SEND)
		zfdb_table_write(table, key);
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
