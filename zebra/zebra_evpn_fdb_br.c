// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "zebra/zebra_evpn_fdb_br.h"

/* ---- the wish ---- */

static struct zfdb_br_wish wish_net(const struct zfdb_br_claim *claim)
{
	/* without the device's row the frames would be lost, without this one they are flooded */
	if (claim->to.to == ZFDB_DEV_TO_NONE || claim->to_refused)
		return (struct zfdb_br_wish){ .want = ZFDB_BR_NONE };
	return (struct zfdb_br_wish){
		.want = ZFDB_BR_NET,
		.port = claim->vxlan,
		.sticky = claim->is_static,
		.vni = claim->vni,
		.to = claim->to,
	};
}

static struct zfdb_br_wish wish_on_port(const struct zfdb_br_claim *claim, enum zfdb_br_want want)
{
	return (struct zfdb_br_wish){
		.want = want,
		.port = claim->port,
		.inactive = claim->inactive,
	};
}

static struct zfdb_br_wish claim_wish(const struct zfdb_br_claim *claim)
{
	const struct zfdb_br_wish release = { .want = ZFDB_BR_RELEASE };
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
	if (!claim->peer_static)
		return wish_on_port(claim, ZFDB_BR_HOST);
	if (claim->frozen || !claim->place_known)
		return release;
	return claim->segment_by_network ? wish_net(claim) : wish_on_port(claim, ZFDB_BR_ACCESS);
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
	return a->want == b->want && a->port == b->port && a->sticky == b->sticky &&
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
		return "waiting";
	case ZFDB_BR_STANDS:
		return "installed";
	case ZFDB_BR_NO_ROW:
		return "none";
	case ZFDB_BR_LEFT:
		return "left";
	case ZFDB_BR_REFUSED:
		return "refused";
	case ZFDB_BR_NO_PLACE:
		return "noSuchPlace";
	case ZFDB_BR_NOT_KNOWN:
		return "unknown";
	case ZFDB_BR_NO_KERNEL:
		return "notAsked";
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

static bool port_is_vxlan(const struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	/* no port is named by what it is in the kernel's row: by what zebra knows, or its mark */
	if (op->wish.want == ZFDB_BR_NET && row->port == op->wish.port)
		return true;
	for (unsigned int i = 0; i < ZFDB_BR_BEFORE; i++)
		if (row->port && (row->port == op->before[i] || row->port == op->vxlan[i]))
			return true;
	/* an old place, no instance names its port any more */
	if (op->vxlan[0] || op->vxlan[1])
		return false;
	/*
	 * Of zebra's rows there a static one is sticky. A static one that is not
	 * was put on an access port over one of these, in a VLAN that was not
	 * looked at: the mark stays.
	 */
	return row->extern_learn && (row->state != ZFDB_BR_ROW_STATIC || row->sticky);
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

static enum zfdb_br_msg op_found(struct zfdb_br_operation *op, const struct zfdb_br_row *row)
{
	bool vxlan = port_is_vxlan(op, row);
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
		if (!vxlan && row->state == ZFDB_BR_ROW_DYNAMIC && !row->sticky)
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
		return op_end(op, row->port == op->wish.port ? ZFDB_BR_STANDS : ZFDB_BR_LEFT, 0);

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
		return op->wish.want == ZFDB_BR_RELEASE ? op_look(op)
							: op_end(op, ZFDB_BR_NO_ROW, 0);

	case ZFDB_BR_PHASE_LOOK:
		if (answer->kind == ZFDB_DEV_ANSWER_ROW)
			return op_found(op, &answer->row);
		if (answer->kind != ZFDB_DEV_ANSWER_ERROR || answer->err != ENOENT)
			break;
		return wish_has_row(&op->wish) ? op_put(op) : op_end(op, ZFDB_BR_NO_ROW, 0);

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

	case ZFDB_BR_PHASE_END:
		return ZFDB_BR_MSG_END;
	}
	return op_not_known(op, answer);
}
