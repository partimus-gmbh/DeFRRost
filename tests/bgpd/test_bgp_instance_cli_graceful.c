// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the commands of a BGP instance
 * (test_bgp_instance_cli.c, whose frame test_bgp_instance_cli.h describes)
 * for graceful restart and graceful shutdown: the four commands of the
 * mode of graceful restart, the restart time and its removal, and graceful
 * shutdown and its removal. Each of them is installed in an instance and
 * outside of any, where it writes a value of the process and walks every
 * instance. Both forms are given here.
 *
 * The three commands that only store (the stale path time, the deferral
 * time, the forwarding state bit) have no case: their recorded tables are
 * their evidence.
 *
 * What a case compares, for every command it gives:
 * - the result code and every byte the command printed,
 * - every call of a stand-in of the program, in the order of the calls:
 *   the function, the instance and the arguments, from the log of the
 *   frame. The stand-ins met here are the frame's (the notification of a
 *   peer, the message to zebra about graceful restart, the soft clear of a
 *   peer), the restart notes' (the capability message to a peer, the import check
 *   of the static routes) and three of this file: the reset of the session
 *   of a peer during a walk (bgp_session_reset_safe), a notification sent
 *   directly (bgp_notify_send) and the redistribution being done again
 *   (bgp_redistribute_redo),
 * - AT each of these calls: what the command had printed, and `struct
 *   world`, which holds for the process its flags and its restart time,
 *   for each instance of the case its VRF, its flags, its mode of graceful
 *   restart, what zebra was told last, the mark that the deferral was
 *   evaluated and the restart time, and for each of its peers the three
 *   flags of graceful restart, the bits they follow, the mode of the peer,
 *   its reset cause, its session and the address families it is activated
 *   in,
 * - the same structure after the command,
 * - the number of calls of every stand-in the frame counts, of the three
 *   of this file, and of all stand-ins together.
 *
 * What is due is not read from the code under test. A model in this file,
 * typed from what the handlers did before any of them was touched, takes
 * the world as the case arranged it, once, BEFORE the first command, and
 * says which calls and texts are due in which order and what the world
 * holds at each call and afterwards. The second command of a case starts
 * from what the model says the first one left, not from the objects. An
 * object that a call names (an instance, a peer, a session) is the one the
 * case took before the command, and so are the name of a peer in a text
 * and the address families a peer is activated in. The model walks the
 * address families with loops of its own. Their bounds (AFI_MAX, SAFI_MAX)
 * are those of the build: a change of how many families there are is not
 * a change the model notices.
 *
 * A mode of graceful restart is kept as the number the instance holds. A
 * case in which a command leaves a number that the table of the modes has
 * no row for ends there and does not give its second command: the code
 * under test reads its table with that number.
 *
 * What the stand-ins answer is the case's: the message to zebra answers
 * per call (success and writes down what zebra was told, success without
 * that, or failure), the notification of a peer answers true or false for
 * all peers of a command, the clear of a peer answers success or that the
 * peer cannot clear inbound.
 *
 * All of it holds for the inputs given here and for no others: the
 * default instance with two peers that never were up (the first takes the
 * mode of the instance, the second takes it too or has a mode of its own),
 * the instance of VRF RED with one peer of its own that takes the mode of
 * the instance and that these cases add and remove, and for graceful
 * shutdown once a third and a fourth instance (a VRF that carries the mark
 * of an instance that EVPN made, and a view), which the case makes and
 * removes. Every command is given twice in a row. A case puts back what it
 * found, the activation of the address families included.
 *
 * Graceful shutdown is given with nothing to tell zebra, and with zebra
 * told that one instance restarts gracefully while no peer of it does:
 * the LAST instance the command clears (the instance of the command, the
 * instance of VRF RED for the walk outside an instance, the view for the
 * walk over four instances), with each answer of the message. With an
 * answer that leaves what zebra was told (success without writing it
 * down, or failure) a message follows every text of the clears of that
 * instance, so the last text of the command has a call behind it at which
 * it is compared. With the answer that writes it down one message is due
 * and the texts behind it have no call behind them.
 *
 * Not seen here: a call of a function without a stand-in, what the
 * replaced functions do when they run (a session reset that takes place, a
 * capability that is sent), any field outside the structure, a walk over
 * no instance (the recorded table no_instance has it), and a text that
 * has no call of a stand-in behind it: that it is printed when it is
 * found and not when the handler returns is from reading the handler.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_open.h"

#include "tests/bgpd/test_bgp_instance_cli.h"
#include "tests/bgpd/test_bgp_instance_cli_graceful.h"

/* The most calls of a command that a case can compare: the log of the frame. */
#define CALLS_MAX PROBE_CALLS_KEPT

/* The most bytes that are kept of what a command had printed at a call. */
#define SAID_MAX 8192

#define INSTANCES_MAX 4
#define PEERS_MAX     2

/* A reset cause no command of this file writes. */
#define CAUSE_BEFORE 0xee

/* The three flags of a peer that follow its mode of graceful restart. */
#define GR_FLAGS                                                                                  \
	(PEER_FLAG_GRACEFUL_RESTART | PEER_FLAG_GRACEFUL_RESTART_HELPER |                         \
	 PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT)

#define CHANGED "Graceful restart configuration changed, reset all peers to take effect\n"

/* What a command of this file may write in a peer. */
struct peer_held {
	uint64_t gr_flags;
	uint8_t new_status;
	/* enum peer_mode, as the number the peer holds */
	int mode;
	uint8_t last_reset;
	struct peer_connection *connection;
	/* no command of this file activates an address family or takes one away */
	uint8_t afc[AFI_MAX][SAFI_MAX];
};

/* What a command of this file may write in an instance, and its VRF. */
struct instance_held {
	vrf_id_t vrf_id;
	uint64_t flags;
	/* enum global_mode and enum zebra_gr_mode, as the numbers the instance holds */
	int mode;
	int told;
	bool deferral_evaluated;
	uint32_t restart_time;
	struct peer_held peer[PEERS_MAX];
};

struct world {
	uint32_t process_flags;
	uint32_t process_restart_time;
	struct instance_held instance[INSTANCES_MAX];
};

/*
 * An instance of a case: what names it, its peers in the order of its
 * list, and what the case arranged that no command writes.
 */
struct instance {
	struct bgp *bgp;
	const char *label;
	const char *enter;
	/* its name in the line of a failed instance, in a mode found, in a shutdown found */
	const char *vrf_text;
	const char *pretty;
	const char *shutdown_text;
	int n_peers;
	struct peer *peer[PEERS_MAX];
	/* how a text names the peer, taken when the peer was taken */
	char host[PEERS_MAX][64];
	/* the startup timer of the instance runs */
	bool timer;
	/* the peer has both dynamic capabilities, its session can be notified */
	bool dynamic[PEERS_MAX];
	bool valid_state[PEERS_MAX];
	/* the instance that the lookup by name gives for it, -1: none */
	int named;
	/* what the clear says per address family when the lookup gives none */
	const char *not_found;
};

static struct instance inst[INSTANCES_MAX];
static int n_inst;

/* The stand-ins of this file. */
static struct {
	int resets;
	int notifies;
	int redos;
} mine;

void __wrap_bgp_session_reset_safe(struct peer *peer, struct listnode **nnode)
{
	struct peer *next;

	if (!probe_running()) {
		__real_bgp_session_reset_safe(peer, nnode);
		return;
	}
	/* what the walk holds as its next peer, read at the call */
	next = nnode && *nnode ? listgetdata(*nnode) : NULL;
	mine.resets++;
	probe_note_call_args("bgp_session_reset_safe", peer->bgp, (uintptr_t)peer, (uintptr_t)next,
			     0, 0, 0);
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	if (!probe_running()) {
		__real_bgp_notify_send(connection, code, sub_code);
		return;
	}
	mine.notifies++;
	probe_note_call_args("bgp_notify_send", connection->peer->bgp, (uintptr_t)connection, code,
			     sub_code, 0, 0);
}

void __wrap_bgp_redistribute_redo(struct bgp *bgp)
{
	if (!probe_running()) {
		__real_bgp_redistribute_redo(bgp);
		return;
	}
	mine.redos++;
	probe_note_call("bgp_redistribute_redo", bgp);
}

static struct world world_of(void)
{
	struct world world;
	int i, p;

	memset(&world, 0, sizeof(world));
	world.process_flags = bm->flags;
	world.process_restart_time = bm->restart_time;
	for (i = 0; i < n_inst; i++) {
		const struct bgp *bgp = inst[i].bgp;
		struct instance_held *held = &world.instance[i];

		held->vrf_id = bgp->vrf_id;
		held->flags = bgp->flags;
		held->mode = bgp->global_gr_present_state;
		held->told = bgp->present_zebra_gr_state;
		held->deferral_evaluated = bgp->gr_select_defer_evaluated;
		held->restart_time = bgp->restart_time;
		for (p = 0; p < inst[i].n_peers; p++) {
			const struct peer *peer = inst[i].peer[p];

			held->peer[p].gr_flags = CHECK_FLAG(peer->flags, GR_FLAGS);
			held->peer[p].new_status = peer->peer_gr_new_status_flag;
			held->peer[p].mode = peer->peer_gr_present_state;
			held->peer[p].last_reset = peer->last_reset;
			held->peer[p].connection = peer->connection;
			memcpy(held->peer[p].afc, peer->afc, sizeof(held->peer[p].afc));
		}
	}
	return world;
}

static void world_due(const char *when, const struct world *got, const struct world *want)
{
	static const char *const ordinal[PEERS_MAX] = { "first", "second" };
	char what[160];
	int i, p;

	probe_due(when, "the flags of the process", got->process_flags, want->process_flags);
	probe_due(when, "the restart time of the process", got->process_restart_time,
		  want->process_restart_time);
	for (i = 0; i < n_inst; i++) {
		const struct instance_held *g = &got->instance[i];
		const struct instance_held *w = &want->instance[i];

		snprintfrr(what, sizeof(what), "the VRF of %s", inst[i].label);
		probe_due(when, what, g->vrf_id, w->vrf_id);
		snprintfrr(what, sizeof(what), "the flags of %s", inst[i].label);
		probe_due(when, what, g->flags, w->flags);
		snprintfrr(what, sizeof(what), "the mode of graceful restart of %s", inst[i].label);
		probe_due(when, what, g->mode, w->mode);
		snprintfrr(what, sizeof(what), "what zebra was told about %s", inst[i].label);
		probe_due(when, what, g->told, w->told);
		snprintfrr(what, sizeof(what), "the mark that %s evaluated the deferral",
			   inst[i].label);
		probe_due(when, what, g->deferral_evaluated, w->deferral_evaluated);
		snprintfrr(what, sizeof(what), "the restart time of %s", inst[i].label);
		probe_due(when, what, g->restart_time, w->restart_time);
		for (p = 0; p < inst[i].n_peers; p++) {
			snprintfrr(what, sizeof(what),
				   "the graceful restart flags of the %s peer of %s", ordinal[p],
				   inst[i].label);
			probe_due(when, what, g->peer[p].gr_flags, w->peer[p].gr_flags);
			snprintfrr(what, sizeof(what),
				   "the graceful restart bits of the %s peer of %s", ordinal[p],
				   inst[i].label);
			probe_due(when, what, g->peer[p].new_status, w->peer[p].new_status);
			snprintfrr(what, sizeof(what), "the mode of the %s peer of %s", ordinal[p],
				   inst[i].label);
			probe_due(when, what, g->peer[p].mode, w->peer[p].mode);
			snprintfrr(what, sizeof(what), "the reset cause of the %s peer of %s",
				   ordinal[p], inst[i].label);
			probe_due(when, what, g->peer[p].last_reset, w->peer[p].last_reset);
			snprintfrr(what, sizeof(what),
				   "the session of the %s peer of %s being another", ordinal[p],
				   inst[i].label);
			probe_due(when, what, g->peer[p].connection != w->peer[p].connection,
				  false);
			snprintfrr(what, sizeof(what),
				   "the activation of the address families of the %s peer of %s being changed",
				   ordinal[p], inst[i].label);
			probe_due(when, what,
				  memcmp(g->peer[p].afc, w->peer[p].afc, sizeof(g->peer[p].afc)) !=
					  0,
				  false);
		}
	}
}

/*
 * What a case found before it arranged anything, so that it can put all
 * of it back: the world, and what the cases arrange beside it.
 */
static struct {
	struct world world;
	struct event *t_startup[INSTANCES_MAX];
	struct {
		uint64_t flags;
		uint64_t cap;
		uint16_t sflags;
		uint8_t down_last_reset;
		uint32_t reset_established;
		uint32_t established;
		time_t down_resettime;
		enum bgp_fsm_status status;
	} peer[INSTANCES_MAX][PEERS_MAX];
} kept;

static void fixture_take(void)
{
	int i, p;

	kept.world = world_of();
	for (i = 0; i < n_inst; i++) {
		kept.t_startup[i] = inst[i].bgp->t_startup;
		inst[i].timer = false;
		for (p = 0; p < inst[i].n_peers; p++) {
			const struct peer *peer = inst[i].peer[p];

			kept.peer[i][p].flags = peer->flags;
			kept.peer[i][p].cap = peer->cap;
			kept.peer[i][p].sflags = peer->sflags;
			kept.peer[i][p].down_last_reset = peer->down_last_reset;
			kept.peer[i][p].reset_established = peer->reset_established;
			kept.peer[i][p].established = peer->established;
			kept.peer[i][p].down_resettime = peer->down_resettime;
			kept.peer[i][p].status = peer->connection->status;
			inst[i].dynamic[p] = false;
			inst[i].valid_state[p] = false;
		}
	}
}

static void fixture_put(void)
{
	int i, p;

	bm->flags = kept.world.process_flags;
	bm->restart_time = kept.world.process_restart_time;
	for (i = 0; i < n_inst; i++) {
		struct bgp *bgp = inst[i].bgp;
		const struct instance_held *held = &kept.world.instance[i];

		bgp->vrf_id = held->vrf_id;
		bgp->flags = held->flags;
		bgp->global_gr_present_state = held->mode;
		bgp->present_zebra_gr_state = held->told;
		bgp->gr_select_defer_evaluated = held->deferral_evaluated;
		bgp->restart_time = held->restart_time;
		bgp->t_startup = kept.t_startup[i];
		for (p = 0; p < inst[i].n_peers; p++) {
			struct peer *peer = inst[i].peer[p];

			/* the session the case found, so that a swap fails this case only */
			peer->connection = held->peer[p].connection;
			peer->connection->status = kept.peer[i][p].status;
			peer->flags = kept.peer[i][p].flags;
			peer->cap = kept.peer[i][p].cap;
			peer->sflags = kept.peer[i][p].sflags;
			peer->peer_gr_new_status_flag = held->peer[p].new_status;
			peer->peer_gr_present_state = held->peer[p].mode;
			peer->last_reset = held->peer[p].last_reset;
			memcpy(peer->afc, held->peer[p].afc, sizeof(peer->afc));
			peer->down_last_reset = kept.peer[i][p].down_last_reset;
			peer->reset_established = kept.peer[i][p].reset_established;
			peer->established = kept.peer[i][p].established;
			peer->down_resettime = kept.peer[i][p].down_resettime;
		}
	}
}

/* The three flags of a peer as its bits say, which every update of them does. */
static uint64_t flags_of_bits(uint8_t new_status)
{
	uint64_t flags = 0;

	if (CHECK_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_HELPER))
		SET_FLAG(flags, PEER_FLAG_GRACEFUL_RESTART_HELPER);
	if (CHECK_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_RESTART))
		SET_FLAG(flags, PEER_FLAG_GRACEFUL_RESTART);
	if (CHECK_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_INHERIT))
		SET_FLAG(flags, PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT);
	return flags;
}

/* The bits of a peer that takes the mode of its instance, for that mode. */
static uint8_t bits_of_mode(uint8_t new_status, int mode)
{
	UNSET_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_HELPER);
	UNSET_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_RESTART);
	if (mode == GLOBAL_GR)
		SET_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_RESTART);
	else if (mode != GLOBAL_DISABLE)
		SET_FLAG(new_status, PEER_GRACEFUL_RESTART_NEW_STATE_HELPER);
	return new_status;
}

/* Arrange a peer: it takes the mode `mode` of its instance, or has `own`. */
static void arrange_peer(struct peer *peer, bool inherits, enum peer_mode own,
			 enum global_mode mode)
{
	uint8_t bits = 0;

	if (inherits) {
		bits = bits_of_mode(PEER_GRACEFUL_RESTART_NEW_STATE_INHERIT, mode);
		peer->peer_gr_present_state = PEER_GLOBAL_INHERIT;
	} else {
		if (own == PEER_GR)
			bits = PEER_GRACEFUL_RESTART_NEW_STATE_RESTART;
		else if (own == PEER_HELPER)
			bits = PEER_GRACEFUL_RESTART_NEW_STATE_HELPER;
		peer->peer_gr_present_state = own;
	}
	peer->peer_gr_new_status_flag = bits;
	UNSET_FLAG(peer->flags, GR_FLAGS);
	SET_FLAG(peer->flags, flags_of_bits(bits));
	peer->last_reset = CAUSE_BEFORE;
}

/* How the second peer of the default instance gets its mode. */
enum second_peer { OWN_HELPER, OWN_RESTART, INHERITS };

static const char *const second_peer_says[] = {
	"the second peer is a helper by its own mode",
	"the second peer restarts by its own mode",
	"the second peer takes the mode of the instance",
};

/*
 * Arrange an instance for a case of the mode: its mode, what zebra was
 * told, the mark of the deferral set, its startup timer running or not,
 * and its peers taking that mode (the second peer of the default instance
 * as `second` says).
 */
static void arrange_instance(int in, enum global_mode mode, enum zebra_gr_mode told, bool timer,
			     enum second_peer second)
{
	struct bgp *bgp = inst[in].bgp;
	int p;

	bgp->global_gr_present_state = mode;
	bgp->present_zebra_gr_state = told;
	bgp->gr_select_defer_evaluated = true;
	/* every instance of the program has its startup timer waiting */
	assert(kept.t_startup[in]);
	inst[in].timer = timer;
	bgp->t_startup = timer ? kept.t_startup[in] : NULL;
	for (p = 0; p < inst[in].n_peers; p++) {
		if (p == 1 && second != INHERITS)
			arrange_peer(inst[in].peer[p], false,
				     second == OWN_RESTART ? PEER_GR : PEER_HELPER, mode);
		else
			arrange_peer(inst[in].peer[p], true, PEER_GLOBAL_INHERIT, mode);
	}
}

/* What is due for one command: the calls, the texts and the world. */
struct due_call {
	const char *callee;
	struct bgp *bgp;
	uintptr_t arg[PROBE_ARGS];
	/* the bytes the command has printed when the call is made */
	size_t said;
	struct world world;
};

static struct {
	int calls;
	struct due_call call[CALLS_MAX];
	char said[SAID_MAX];
	bool cut;
} due;

/* The world as the model has it: before the command, then as it goes on. */
static struct world model;

/*
 * What the messages to zebra of a command answer, one letter per message
 * and the last letter for every further one: W success, and what zebra was
 * told is written down, S success without that, F failure.
 */
static const char *z_answers = "W";
static int z_due;
static int z_seen;

static char z_answer(int k)
{
	int n = strlen(z_answers);

	return z_answers[k < n ? k : n - 1];
}

/* What every notification of a peer answers, and every clear of a peer. */
static bool notified;
static int clear_answer;

static void due_call(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1, uintptr_t a2,
		     uintptr_t a3, uintptr_t a4)
{
	if (due.calls < CALLS_MAX) {
		due.call[due.calls] = (struct due_call){
			callee, bgp, { a0, a1, a2, a3, a4 }, strlen(due.said), model
		};
	}
	due.calls++;
}

static void due_text(const char *fmt, ...) PRINTFRR(1, 2);

static void due_text(const char *fmt, ...)
{
	size_t len = strlen(due.said);
	va_list ap;

	va_start(ap, fmt);
	if (vsnprintfrr(due.said + len, sizeof(due.said) - len, fmt, ap) >=
	    (ssize_t)(sizeof(due.said) - len))
		due.cut = true;
	va_end(ap);
}

/* A peer of the instance `in` restarts gracefully, as the model has it. */
static bool model_restarting_peer(int in)
{
	int p;

	for (p = 0; p < inst[in].n_peers; p++)
		if (CHECK_FLAG(model.instance[in].peer[p].gr_flags, PEER_FLAG_GRACEFUL_RESTART))
			return true;
	return false;
}

/*
 * The look at zebra: a message when what zebra was told last differs from
 * what the peers of the instance say. false: a message was due and its
 * stand-in answered a failure.
 */
static bool model_look_at_zebra(int in)
{
	struct instance_held *held = &model.instance[in];
	bool restarts = model_restarting_peer(in);
	bool disable;
	char answer;

	if (restarts && held->told == ZEBRA_GR_DISABLE)
		disable = false;
	else if (!restarts && held->told == ZEBRA_GR_ENABLE)
		disable = true;
	else
		return true;
	due_call("bgp_zebra_send_capabilities", inst[in].bgp, disable, 0, 0, 0, 0);
	answer = z_answer(z_due++);
	if (answer == 'W')
		held->told = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return answer != 'F';
}

/* The four commands of the mode. */
enum form { GR_SET, GR_UNSET, DISABLE_SET, DISABLE_UNSET };

static const char *const form_line[] = {
	"bgp graceful-restart",
	"no bgp graceful-restart",
	"bgp graceful-restart-disable",
	"no bgp graceful-restart-disable",
};

/* A command has nothing to do in a mode. */
#define NONE 0xff

/* [the mode in place][the command]: the mode afterwards. */
static const uint8_t next_mode[3][4] = {
	[GLOBAL_HELPER] = { GLOBAL_GR, NONE, GLOBAL_DISABLE, NONE },
	[GLOBAL_GR] = { NONE, GLOBAL_HELPER, GLOBAL_DISABLE, NONE },
	[GLOBAL_DISABLE] = { GLOBAL_GR, NONE, NONE, GLOBAL_HELPER },
};

/* The model has a row for the mode. A mode that is none has no row and needs none. */
static bool model_has_row(int mode)
{
	return mode >= 0 && mode < (int)array_size(next_mode);
}

/*
 * The modes that the instances hold are numbers that the code under test
 * can read its table of the modes with: one of its four rows.
 */
static bool live_modes_fit(void)
{
	int i;

	for (i = 0; i < n_inst; i++) {
		int mode = inst[i].bgp->global_gr_present_state;

		if (mode < 0 || mode >= BGP_GLOBAL_GR_MODE)
			return false;
	}
	return true;
}

/*
 * What a command of the mode does for one instance, in an instance and in
 * the walk outside: the mark of the deferral goes when the startup timer
 * runs, whatever follows. A mode that is none fails (-33). A command that
 * has nothing to do in the mode in place says so (-34). Else the mode is
 * stored, and every peer that takes the mode of the instance, in the order
 * of the list, gets its bits and flags, the reset cause and the
 * notification, and its session is reset when the notification answers
 * false. A peer with a mode of its own is passed over. Then zebra is
 * looked at, on every path, and a message that fails makes the code -1.
 */
static int model_instance_step(int in, enum form form)
{
	struct instance_held *held = &model.instance[in];
	uint8_t next = NONE;
	int code, p;

	if (inst[in].timer)
		held->deferral_evaluated = false;

	/* the table is read only with a mode it has a row for */
	if (model_has_row(held->mode))
		next = next_mode[held->mode][form];
	else
		probe_due("the case", "the model having no row for the mode of an instance",
			  held->mode, GLOBAL_INVALID);

	if (!model_has_row(held->mode)) {
		code = BGP_ERR_GR_OPERATION_FAILED;
	} else if (next == NONE) {
		code = BGP_GR_NO_OPERATION;
	} else {
		held->mode = next;
		for (p = 0; p < inst[in].n_peers; p++) {
			struct peer_held *peer = &held->peer[p];

			if (peer->mode != PEER_GLOBAL_INHERIT)
				continue;
			peer->new_status = bits_of_mode(peer->new_status, next);
			peer->gr_flags = flags_of_bits(peer->new_status);
			peer->last_reset = PEER_DOWN_CAPABILITY_CHANGE;
			due_call("peer_notify_config_change", inst[in].bgp,
				 (uintptr_t)peer->connection, 0, 0, 0, 0);
			if (!notified)
				due_call("bgp_session_reset_safe", inst[in].bgp,
					 (uintptr_t)inst[in].peer[p],
					 p + 1 < inst[in].n_peers ? (uintptr_t)inst[in].peer[p + 1]
								  : 0,
					 0, 0, 0);
		}
		code = BGP_GR_SUCCESS;
	}
	if (!model_look_at_zebra(in))
		code = BGP_ERR_INVALID_VALUE;
	return code;
}

/* The text and the result of a code of bgpd at the end of a command. */
static int model_code_result(int code)
{
	if (code == BGP_ERR_INVALID_VALUE) {
		due_text("%% Invalid value\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	if (code == BGP_ERR_GR_OPERATION_FAILED) {
		due_text("%% The Graceful Restart Operation failed due to an err.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

/*
 * A command of the mode in an instance. Only when the step succeeded: the
 * removal of the mode looks at zebra once more, then the text, and the
 * mode that disables then sends every peer of the instance, also one with
 * a mode of its own, the withdrawal of two capabilities.
 */
static int model_gr_instance(int in, enum form form)
{
	int code = model_instance_step(in, form);
	int p;

	if (code == BGP_GR_SUCCESS) {
		if (form == GR_UNSET && !model_look_at_zebra(in))
			code = BGP_ERR_INVALID_VALUE;
		due_text(CHANGED);
		if (form == DISABLE_SET)
			for (p = 0; p < inst[in].n_peers; p++) {
				uintptr_t connection =
					(uintptr_t)model.instance[in].peer[p].connection;

				due_call("bgp_capability_send", inst[in].bgp, connection, AFI_IP,
					 SAFI_UNICAST, CAPABILITY_CODE_RESTART,
					 CAPABILITY_ACTION_UNSET);
				due_call("bgp_capability_send", inst[in].bgp, connection, AFI_IP,
					 SAFI_UNICAST, CAPABILITY_CODE_LLGR,
					 CAPABILITY_ACTION_UNSET);
			}
	}
	return model_code_result(code);
}

/*
 * A command of the mode outside an instance. Nothing at all when the flag
 * of the process is as the command wants it. While the process has
 * neither mode, an instance with a mode of its own is named and the
 * command is refused. Else the flags of the process are written, every
 * instance takes the step, an instance whose code is not 0 gets a line
 * with it, the text follows whatever the instances said, and the code of
 * the last instance decides the end.
 */
static int model_gr_process(enum form form)
{
	bool on = form == GR_SET || form == DISABLE_SET;
	bool disable = form == DISABLE_SET || form == DISABLE_UNSET;
	uint32_t flag = disable ? BM_FLAG_GR_DISABLED : BM_FLAG_GR_RESTARTER;
	bool found = false;
	int code = BGP_GR_FAILURE;
	int in;

	if (on == !!CHECK_FLAG(model.process_flags, flag))
		return CMD_SUCCESS;

	if (!CHECK_FLAG(model.process_flags, BM_FLAG_GR_RESTARTER | BM_FLAG_GR_DISABLED))
		for (in = 0; in < n_inst; in++)
			if (model.instance[in].mode != GLOBAL_HELPER) {
				due_text("%% graceful-restart configuration found in %s, mode %d\n",
					 inst[in].pretty, model.instance[in].mode);
				found = true;
			}
	if (found) {
		due_text(
			"%%Failed: global graceful-restart not permitted with per-vrf configuration\n");
		return CMD_WARNING;
	}

	if (on) {
		UNSET_FLAG(model.process_flags, BM_FLAG_GR_RESTARTER | BM_FLAG_GR_DISABLED);
		SET_FLAG(model.process_flags, flag);
	} else {
		UNSET_FLAG(model.process_flags, flag);
	}

	for (in = 0; in < n_inst; in++) {
		code = model_instance_step(in, form);
		if (code != BGP_GR_SUCCESS)
			due_text("%% Applying global graceful-restart %s config to vrf %s failed, error %d\n",
				 disable ? "disable" : "", inst[in].vrf_text, code);
	}
	due_text(CHANGED);
	return model_code_result(code);
}

/*
 * The restart time of one instance: nothing when it is the one in place.
 * Else it is stored, and for every peer in the order of the list: one with
 * both dynamic capabilities gets the capability message with the action
 * of the command. Another one, when it restarts gracefully by its own mode
 * or by the mode of the instance and its session can be notified, gets the
 * reset cause and a notification.
 */
static void model_restart_time_instance(int in, uint32_t restart_time, int action)
{
	struct instance_held *held = &model.instance[in];
	int p;

	if (held->restart_time == restart_time)
		return;
	held->restart_time = restart_time;
	for (p = 0; p < inst[in].n_peers; p++) {
		struct peer_held *peer = &held->peer[p];

		if (inst[in].dynamic[p]) {
			due_call("bgp_capability_send", inst[in].bgp, (uintptr_t)peer->connection,
				 AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_RESTART, action);
			continue;
		}
		if (peer->mode != PEER_GR &&
		    !(peer->mode == PEER_GLOBAL_INHERIT && held->mode == GLOBAL_GR))
			continue;
		if (!inst[in].valid_state[p])
			continue;
		peer->last_reset = PEER_DOWN_CAPABILITY_CHANGE;
		due_call("bgp_notify_send", inst[in].bgp, (uintptr_t)peer->connection,
			 BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_CONFIG_CHANGE, 0, 0);
	}
}

/* in: the instance of the command, -1: the command is given outside. */
static int model_restart_time(int in, uint32_t restart_time, int action)
{
	if (in >= 0) {
		model_restart_time_instance(in, restart_time, action);
		return CMD_SUCCESS;
	}
	model.process_restart_time = restart_time;
	for (in = 0; in < n_inst; in++)
		model_restart_time_instance(in, restart_time, action);
	return CMD_SUCCESS;
}

/* What the clear says about a peer whose clear answered a failure. */
static void model_clear_text(int in, int p)
{
	if (clear_answer == BGP_ERR_SOFT_RECONFIG_UNCONFIGURED)
		due_text("%% BGP: Inbound soft reconfig for %s not possible as it\n      has neither refresh capability, nor inbound soft reconfig\n",
			 inst[in].host[p]);
}

/*
 * The soft clear of every peer of the instance `in` in every address
 * family: per address family the peers that are in it, in the order of the
 * list, each with its text when its clear failed, and then the look at
 * zebra, whose answer nobody uses. The families are walked by loops of
 * this file, the first kind of address outside and the kind of route
 * inside, and a peer is in a family as the model has it from before the
 * first command.
 */
static void model_clear(int in, enum bgp_clear_type stype)
{
	int afi, safi, p;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			for (p = 0; p < inst[in].n_peers; p++) {
				if (!model.instance[in].peer[p].afc[afi][safi])
					continue;
				due_call("peer_clear_soft", inst[in].bgp,
					 (uintptr_t)inst[in].peer[p], afi, safi, stype, 0);
				model_clear_text(in, p);
			}
			model_look_at_zebra(in);
		}
}

/*
 * What graceful shutdown and its removal do for one instance once the flag
 * is written: the import check of its static routes, its redistribution
 * again, and then the soft clear outbound and inbound of the instance that
 * the lookup by ITS NAME gives. Where the lookup gives none, a line per
 * address family and direction says so and nothing is cleared.
 */
static void model_shutdown_apply(int in)
{
	static const enum bgp_clear_type directions[] = { BGP_CLEAR_SOFT_OUT, BGP_CLEAR_SOFT_IN };
	int afi, safi;
	size_t d;

	due_call("bgp_static_redo_import_check", inst[in].bgp, 0, 0, 0, 0, 0);
	due_call("bgp_redistribute_redo", inst[in].bgp, 0, 0, 0, 0, 0);
	for (d = 0; d < array_size(directions); d++) {
		if (inst[in].named < 0) {
			/* one line per address family, by loops of this file */
			for (afi = AFI_IP; afi < AFI_MAX; afi++)
				for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
					due_text("%s", inst[in].not_found);
			continue;
		}
		model_clear(inst[in].named, directions[d]);
	}
}

/* in: the instance of the command, -1: the command is given outside. */
static int model_shutdown(int in, bool on)
{
	bool found = false;

	if (in >= 0) {
		struct instance_held *held = &model.instance[in];

		if (CHECK_FLAG(model.process_flags, BM_FLAG_GRACEFUL_SHUTDOWN)) {
			if (on)
				due_text(
					"%%Failed: per-vrf graceful-shutdown config not permitted with global graceful-shutdown\n");
			else
				due_text(
					"%%Failed: bgp graceful-shutdown configured globally. Delete per-vrf not permitted\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		if (on == !!CHECK_FLAG(held->flags, BGP_FLAG_GRACEFUL_SHUTDOWN))
			return CMD_SUCCESS;
		if (on)
			SET_FLAG(held->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		else
			UNSET_FLAG(held->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		model_shutdown_apply(in);
		return CMD_SUCCESS;
	}

	if (on == !!CHECK_FLAG(model.process_flags, BM_FLAG_GRACEFUL_SHUTDOWN))
		return CMD_SUCCESS;
	if (on) {
		for (in = 0; in < n_inst; in++)
			if (CHECK_FLAG(model.instance[in].flags, BGP_FLAG_GRACEFUL_SHUTDOWN)) {
				due_text("%% graceful-shutdown configuration found in vrf %s\n",
					 inst[in].shutdown_text);
				found = true;
			}
		if (found) {
			due_text("%%Failed: global graceful-shutdown not permitted\n");
			return CMD_WARNING;
		}
		SET_FLAG(model.process_flags, BM_FLAG_GRACEFUL_SHUTDOWN);
	} else {
		UNSET_FLAG(model.process_flags, BM_FLAG_GRACEFUL_SHUTDOWN);
	}
	for (in = 0; in < n_inst; in++)
		model_shutdown_apply(in);
	return CMD_SUCCESS;
}

/* What was seen at each call of a stand-in during a command. */
static struct {
	int calls;
	struct world world[CALLS_MAX];
	char said[CALLS_MAX][SAID_MAX];
	bool said_cut[CALLS_MAX];
} seen;

static void at_call(const char *callee, struct bgp *bgp)
{
	char answer;

	if (seen.calls < CALLS_MAX) {
		seen.world[seen.calls] = world_of();
		seen.said_cut[seen.calls] = strlcpy(seen.said[seen.calls], probe_answer(),
						    SAID_MAX) >= SAID_MAX;
	}
	seen.calls++;
	/* the answer of this message: the stand-in reads it when this returns */
	if (!strcmp(callee, "bgp_zebra_send_capabilities")) {
		answer = z_answer(z_seen++);
		probe_gr_message_answers(answer == 'F' ? BGP_GR_FAILURE : BGP_GR_SUCCESS,
					 answer == 'W');
	}
}

/*
 * Start what is due for the next command. first: the model takes the world
 * as the case arranged it. For a further command of the case the model
 * keeps what it said the command before left: a repetition is predicted
 * from what was due, not from what the objects hold.
 */
static void begin(bool first)
{
	if (first)
		model = world_of();
	due.calls = 0;
	due.said[0] = '\0';
	due.cut = false;
	z_due = 0;
}

static int due_count(const char *callee)
{
	int n = 0;
	int i;

	for (i = 0; i < due.calls && i < CALLS_MAX; i++)
		if (!strcmp(due.call[i].callee, callee))
			n++;
	return n;
}

static int logged_count(const char *callee)
{
	int n = 0;
	int i;

	for (i = 0; i < probe_calls_total() && i < CALLS_MAX; i++)
		if (probe_logged(i) && !strcmp(probe_logged(i)->callee, callee))
			n++;
	return n;
}

/*
 * Give line in a session that entered `enter` (NULL: outside an instance)
 * and compare everything with what the model said is due. ret is the
 * result that is due. false: an instance holds a mode that is no row of
 * the table of the modes, and the case gives no further command.
 */
static bool give(const char *enter, const char *line, int ret)
{
	struct world after;
	char when[96];
	int got, i, a;

	seen.calls = 0;
	z_seen = 0;
	memset(&mine, 0, sizeof(mine));
	probe_notification_answers(notified);
	probe_clear_answers(clear_answer);

	probe_at_call = at_call;
	got = probe_command(enter, line);
	probe_at_call = NULL;
	after = world_of();
	probe_notification_answers(false);
	probe_clear_answers(0);
	probe_gr_message_answers(BGP_GR_SUCCESS, false);

	probe_due("after it", "the result", got, ret);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), due.said) != 0, false);
	probe_due("the case", "the texts that are due not fitting the record", due.cut, false);
	probe_due("the case", "more calls being due than the log keeps", due.calls > CALLS_MAX,
		  false);
	world_due("after it", &after, &model);

	probe_due("after it", "the number of notifications of a peer", probe_notifications(),
		  due_count("peer_notify_config_change"));
	probe_due("after it", "the number of messages to zebra about graceful restart",
		  probe_gr_messages(), due_count("bgp_zebra_send_capabilities"));
	probe_due("after it", "the number of clears of a peer", probe_clears(),
		  due_count("peer_clear_soft"));
	probe_due("after it", "the number of session resets", mine.resets,
		  due_count("bgp_session_reset_safe"));
	probe_due("after it", "the number of notifications sent directly", mine.notifies,
		  due_count("bgp_notify_send"));
	probe_due("after it", "the number of redistributions done again", mine.redos,
		  due_count("bgp_redistribute_redo"));
	probe_due("after it", "the number of capability messages",
		  logged_count("bgp_capability_send"), due_count("bgp_capability_send"));
	probe_due("after it", "the number of import checks of the static routes",
		  logged_count("bgp_static_redo_import_check"),
		  due_count("bgp_static_redo_import_check"));
	probe_due("after it", "the number of best path runs", probe_best_path_runs(), 0);
	probe_due("after it", "the number of messages to zebra about the stale timer",
		  probe_zebra_messages(), 0);
	probe_due("after it", "the number of cancelled timers", probe_event_cancels(), 0);
	/* no stand-in of the program was called besides the ones that are due */
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  due.calls);
	probe_due("after it", "the number of calls seen", seen.calls, due.calls);

	for (i = 0; i < due.calls && i < seen.calls && i < CALLS_MAX; i++) {
		const struct probe_logged *logged = probe_logged(i);
		const struct due_call *call = &due.call[i];

		snprintfrr(when, sizeof(when), "at call %d (%s)", i + 1, call->callee);
		probe_due(when, "the record missing", logged == NULL, false);
		if (!logged)
			continue;
		probe_due(when, "another function", strcmp(logged->callee, call->callee) != 0,
			  false);
		probe_due(when, "another instance", logged->bgp != call->bgp, false);
		for (a = 0; a < PROBE_ARGS; a++)
			probe_due(when, "an argument", logged->arg[a], call->arg[a]);
		probe_due(when, "what the command had printed being another",
			  strlen(seen.said[i]) != call->said ||
				  strncmp(seen.said[i], due.said, call->said) != 0,
			  false);
		probe_due(when, "what the command had printed not fitting the record",
			  seen.said_cut[i], false);
		world_due(when, &seen.world[i], &call->world);
	}

	probe_due("after it", "an instance holding a mode outside the table of the modes",
		  !live_modes_fit(), false);
	return live_modes_fit();
}

static const char *const calls[] = { "first call", "second call" };

static const char *const mode_says[] = { "helper", "restarting", "disabled", "no mode" };

/*
 * A command of the mode in the instance `in`, from one mode, one state of
 * zebra and one arrangement of the peers, given twice. start names what the
 * notification of a peer answers and whether the startup timer runs.
 */
static void gr_instance_case(int in, enum form form, enum global_mode mode,
			     enum zebra_gr_mode told, enum second_peer second, const char *answers,
			     bool notify_answer, bool timer, const char *name, const char *start)
{
	int call;

	fixture_take();
	arrange_instance(in, mode, told, timer, second);
	z_answers = answers;
	notified = notify_answer;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		begin(call == 0);
		if (!give(inst[in].enter, form_line[form], model_gr_instance(in, form)))
			break;
	}
	notified = false;
	z_answers = "W";
	fixture_put();
	probe_end_case(name, start);
}

/*
 * A command of the mode outside an instance: the flags of the process and
 * the mode of the default instance and of the one of the VRF before it.
 * told_default and told_vrf are what zebra was told about each.
 */
static void gr_process_case(enum form form, uint32_t process_flags, enum global_mode mode_default,
			    enum global_mode mode_vrf, enum zebra_gr_mode told_default,
			    enum zebra_gr_mode told_vrf, const char *answers, bool notify_answer,
			    const char *name, const char *start)
{
	int call;

	fixture_take();
	UNSET_FLAG(bm->flags, BM_FLAG_GR_RESTARTER | BM_FLAG_GR_DISABLED);
	SET_FLAG(bm->flags, process_flags);
	arrange_instance(0, mode_default, told_default, false, OWN_HELPER);
	arrange_instance(1, mode_vrf, told_vrf, true, INHERITS);
	z_answers = answers;
	notified = notify_answer;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		begin(call == 0);
		if (!give(NULL, form_line[form], model_gr_process(form)))
			break;
	}
	notified = false;
	z_answers = "W";
	fixture_put();
	probe_end_case(name, start);
}

/* The peers of a case of the restart time. */
struct restart_peer {
	bool inherits;
	enum peer_mode own;
	uint64_t cap;
	enum bgp_fsm_status status;
};

struct restart_fixture {
	const char *says;
	enum global_mode mode;
	struct restart_peer peer[PEERS_MAX];
};

#define DYNAMIC (PEER_CAP_DYNAMIC_ADV | PEER_CAP_DYNAMIC_RCV)

static const struct restart_fixture restart_fixtures[] = {
	{ "the first peer restarts by the mode of the instance and has a session, the second has both dynamic capabilities",
	  GLOBAL_GR,
	  { { true, PEER_GLOBAL_INHERIT, 0, Established },
	    { false, PEER_HELPER, DYNAMIC, Established } } },
	{ "the first peer has both dynamic capabilities, the second restarts by its own mode and has a session",
	  GLOBAL_HELPER,
	  { { true, PEER_GLOBAL_INHERIT, DYNAMIC, Idle }, { false, PEER_GR, 0, OpenSent } } },
	{ "the first peer does not restart and has a session, the second restarts and has none",
	  GLOBAL_HELPER,
	  { { true, PEER_GLOBAL_INHERIT, 0, Established }, { false, PEER_GR, 0, Active } } },
	{ "each peer has one dynamic capability, the first restarts and waits for the confirmation, the second is a helper",
	  GLOBAL_GR,
	  { { true, PEER_GLOBAL_INHERIT, PEER_CAP_DYNAMIC_ADV, OpenConfirm },
	    { false, PEER_HELPER, PEER_CAP_DYNAMIC_RCV, Established } } },
	{ "graceful restart is disabled for the instance, both peers have a session",
	  GLOBAL_DISABLE,
	  { { false, PEER_DISABLE, 0, Established },
	    { true, PEER_GLOBAL_INHERIT, 0, Established } } },
	{ "both peers restart and have a session",
	  GLOBAL_GR,
	  { { true, PEER_GLOBAL_INHERIT, 0, Established }, { false, PEER_GR, 0, OpenConfirm } } },
};

/* A command of the restart time: the time it stores and from which one. */
struct restart_command {
	const char *line;
	uint32_t before;
	uint32_t restart_time;
	int action;
};

static const struct restart_command restart_commands[] = {
	{ "bgp graceful-restart restart-time 200", 120, 200, CAPABILITY_ACTION_SET },
	{ "bgp graceful-restart restart-time 4095", 200, 4095, CAPABILITY_ACTION_SET },
	{ "bgp graceful-restart restart-time 0", 120, 0, CAPABILITY_ACTION_SET },
	/* the time in place: nothing */
	{ "bgp graceful-restart restart-time 120", 120, 120, CAPABILITY_ACTION_SET },
	{ "bgp graceful-restart restart-time 200", 200, 200, CAPABILITY_ACTION_SET },
	/* the removal stores 120 whatever number it is given */
	{ "no bgp graceful-restart restart-time", 200, 120, CAPABILITY_ACTION_UNSET },
	{ "no bgp graceful-restart restart-time 77", 200, 120, CAPABILITY_ACTION_UNSET },
	{ "no bgp graceful-restart restart-time", 120, 120, CAPABILITY_ACTION_UNSET },
};

static void arrange_restart_peer(int in, int p, const struct restart_peer *peer,
				 enum global_mode mode)
{
	arrange_peer(inst[in].peer[p], peer->inherits, peer->own, mode);
	inst[in].peer[p]->cap = peer->cap;
	inst[in].peer[p]->connection->status = peer->status;
	inst[in].dynamic[p] = CHECK_FLAG(peer->cap, DYNAMIC) == DYNAMIC;
	inst[in].valid_state[p] = peer->status == OpenSent || peer->status == OpenConfirm ||
				  peer->status == Established;
}

/*
 * A command of the restart time, given twice. in: the instance it is given
 * in, -1 outside. vrf_before: the time the instance of the VRF holds, whose
 * one peer restarts by the mode of its instance and has a session.
 */
static void restart_time_case(int in, const struct restart_command *command,
			      const struct restart_fixture *fixture, uint32_t process_before,
			      uint32_t vrf_before, const char *name, const char *start)
{
	const struct restart_peer vrf_peer = { true, PEER_GLOBAL_INHERIT, 0, Established };
	int call, p;

	fixture_take();
	bm->restart_time = process_before;
	arrange_instance(0, fixture->mode, ZEBRA_GR_DISABLE, false, INHERITS);
	for (p = 0; p < inst[0].n_peers; p++)
		arrange_restart_peer(0, p, &fixture->peer[p], fixture->mode);
	inst[0].bgp->restart_time = command->before;
	arrange_instance(1, GLOBAL_GR, ZEBRA_GR_DISABLE, false, INHERITS);
	arrange_restart_peer(1, 0, &vrf_peer, GLOBAL_GR);
	inst[1].bgp->restart_time = vrf_before;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		begin(call == 0);
		if (!give(in < 0 ? NULL : inst[in].enter, command->line,
			  model_restart_time(in, command->restart_time, command->action)))
			break;
	}
	fixture_put();
	probe_end_case(name, start);
}

/*
 * Graceful shutdown or its removal, given twice. in: the instance it is
 * given in, -1 outside. process and flags: whether the process and each
 * instance have graceful shutdown before the command. clear: what the
 * clear of a peer answers.
 *
 * told: the instance about which zebra was told that it restarts
 * gracefully while no peer of it does, -1 none. Every address family of a
 * clear of THAT instance, in both directions, then ends with a message to
 * zebra, as long as what zebra was told stays. answers: what the messages
 * answer. With S (success, nothing written down) and with F (failure) it
 * stays, so a message follows every text of the clears of that instance,
 * the last one included, and the command goes on and succeeds whatever
 * the message answered. With W the first message writes it down and no
 * further one is due. The cases with a message name the instance whose
 * clear comes last in the command, so the last text of the command is
 * compared at a call behind it.
 */
static void shutdown_case(int in, bool on, bool process, const bool *flags, int clear, int told,
			  const char *answers, const char *name, const char *start)
{
	int call, i;

	fixture_take();
	if (process)
		SET_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN);
	else
		UNSET_FLAG(bm->flags, BM_FLAG_GRACEFUL_SHUTDOWN);
	for (i = 0; i < n_inst; i++) {
		arrange_instance(i, GLOBAL_HELPER, i == told ? ZEBRA_GR_ENABLE : ZEBRA_GR_DISABLE,
				 false, INHERITS);
		if (flags[i])
			SET_FLAG(inst[i].bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
		else
			UNSET_FLAG(inst[i].bgp->flags, BGP_FLAG_GRACEFUL_SHUTDOWN);
	}
	z_answers = answers;
	clear_answer = clear;
	for (call = 0; call < 2; call++) {
		probe_call(calls[call]);
		begin(call == 0);
		if (!give(in < 0 ? NULL : inst[in].enter,
			  on ? "bgp graceful-shutdown" : "no bgp graceful-shutdown",
			  model_shutdown(in, on)))
			break;
	}
	clear_answer = 0;
	z_answers = "W";
	fixture_put();
	probe_end_case(name, start);
}

/* The peers of bgp in the order of its list, into the instance `in`. */
static void peers_of(int in)
{
	struct listnode *node;
	struct peer *peer;

	inst[in].n_peers = 0;
	for (ALL_LIST_ELEMENTS_RO(inst[in].bgp->peer, node, peer)) {
		assert(inst[in].n_peers < PEERS_MAX);
		assert(strlcpy(inst[in].host[inst[in].n_peers], peer->host,
			       sizeof(inst[in].host[0])) < sizeof(inst[in].host[0]));
		inst[in].peer[inst[in].n_peers++] = peer;
	}
}

static const enum zebra_gr_mode tolds[] = { ZEBRA_GR_DISABLE, ZEBRA_GR_ENABLE };
static const char *const told_says[] = { "zebra was told nothing",
					 "zebra was told to keep routes" };
static const char *const answer_says[] = { "W", "S", "F", "SF", "WF", "FW" };
static const char *const answer_names[] = {
	"the message is written down", "the message succeeds",
	"the message fails",	       "the first message succeeds and the next fails",
	"the second message fails",    "the first message fails",
};
static const char *const notify_says[] = { "a peer is not notified", "a peer is notified" };

/*
 * A command of the mode in the default instance from one mode, one state
 * of zebra and one arrangement of the second peer: with each answer of the
 * message and of the notification.
 */
static void gr_default_instance_cases(int form, int mode, int told, int second)
{
	char name[256];
	int answer, notify;

	for (answer = 0; answer < 4; answer++) {
		/* only the removal can send two messages */
		if (answer == 3 && form != GR_UNSET)
			continue;
		for (notify = 0; notify < 2; notify++) {
			snprintfrr(name, sizeof(name), "%s, mode %s, %s, %s, %s", form_line[form],
				   mode_says[mode], told_says[told], second_peer_says[second],
				   answer_names[answer]);
			gr_instance_case(0, form, mode, tolds[told], second, answer_says[answer],
					 notify, false, name, notify_says[notify]);
		}
	}
}

/* The same in the instance of the VRF, whose one peer takes its mode. */
static void gr_vrf_instance_cases(int form, int mode)
{
	char name[256];
	int told, answer, notify;

	for (told = 0; told < 2; told++)
		for (answer = 0; answer < 3; answer += 2)
			for (notify = 0; notify < 2; notify++) {
				snprintfrr(name, sizeof(name), "%s, vrf RED, mode %s, %s, %s",
					   form_line[form], mode_says[mode], told_says[told],
					   answer_names[answer]);
				gr_instance_case(1, form, mode, tolds[told], INHERITS,
						 answer_says[answer], notify, false, name,
						 notify_says[notify]);
			}
}

/* The cases of the mode in an instance. */
static void gr_instance_cases(void)
{
	char name[256];
	int form, mode, told, second;

	/* the default instance: every command from every mode */
	for (form = GR_SET; form <= DISABLE_UNSET; form++)
		for (mode = GLOBAL_HELPER; mode <= GLOBAL_INVALID; mode++)
			for (told = 0; told < 2; told++)
				for (second = OWN_HELPER; second <= INHERITS; second++)
					gr_default_instance_cases(form, mode, told, second);

	/* the mark of the deferral goes while the startup timer runs */
	for (form = GR_SET; form <= DISABLE_UNSET; form++)
		for (mode = GLOBAL_HELPER; mode <= GLOBAL_INVALID; mode++) {
			snprintfrr(name, sizeof(name), "%s, mode %s", form_line[form],
				   mode_says[mode]);
			gr_instance_case(0, form, mode, ZEBRA_GR_DISABLE, OWN_HELPER, "W", true,
					 true, name, "the startup timer runs");
		}

	for (form = GR_SET; form <= DISABLE_UNSET; form++)
		for (mode = GLOBAL_HELPER; mode <= GLOBAL_INVALID; mode++)
			gr_vrf_instance_cases(form, mode);
}

static const uint32_t process_flag_sets[] = { 0, BM_FLAG_GR_RESTARTER, BM_FLAG_GR_DISABLED };
/* The mode an instance has from the process. */
static const enum global_mode process_modes[] = { GLOBAL_HELPER, GLOBAL_GR, GLOBAL_DISABLE };
static const char *const process_says[] = {
	"the process has no mode",
	"the process restarts",
	"the process has it disabled",
};

/*
 * A command of the mode outside an instance, from one state of the process
 * and one mode of each instance: zebra was told to keep routes for one of
 * the two instances and nothing for the other, and each answer of the two
 * messages of a walk in which both instances have one.
 */
static void gr_process_walk_cases(int form, int flags, int mode0, int mode1)
{
	static const int walk_answers[] = { 0, 2, 4, 5 };
	char name[256];
	int told, a;

	for (told = 0; told < 2; told++)
		for (a = 0; a < 4; a++) {
			int answer = walk_answers[a];

			snprintfrr(name, sizeof(name),
				   "%s outside, %s, the default instance in mode %s, vrf RED in mode %s, %s",
				   form_line[form], process_says[flags], mode_says[mode0],
				   mode_says[mode1], answer_names[answer]);
			gr_process_case(form, process_flag_sets[flags], mode0, mode1, tolds[told],
					tolds[!told], answer_says[answer], true, name,
					told ? "zebra keeps the routes of the default instance"
					     : "zebra keeps the routes of vrf RED");
		}
}

/* The cases of the mode outside an instance. */
static void gr_process_cases(void)
{
	char name[256];
	int form, flags, mode0, mode1;

	for (form = GR_SET; form <= DISABLE_UNSET; form++)
		for (flags = 0; flags < 3; flags++)
			for (mode0 = GLOBAL_HELPER; mode0 <= GLOBAL_INVALID; mode0++)
				for (mode1 = GLOBAL_HELPER; mode1 <= GLOBAL_INVALID; mode1++)
					gr_process_walk_cases(form, flags, mode0, mode1);

	/* once more with peers that are not notified */
	for (form = GR_SET; form <= DISABLE_UNSET; form++)
		for (flags = 0; flags < 3; flags++) {
			snprintfrr(name, sizeof(name),
				   "%s outside, %s, both instances in the mode of the process",
				   form_line[form], process_says[flags]);
			gr_process_case(form, process_flag_sets[flags], process_modes[flags],
					process_modes[flags], ZEBRA_GR_DISABLE, ZEBRA_GR_ENABLE,
					"W", false, name, notify_says[0]);
		}
}

/* The cases of the restart time. */
static void restart_time_cases(void)
{
	char name[256];
	size_t c, f;

	for (c = 0; c < array_size(restart_commands); c++)
		for (f = 0; f < array_size(restart_fixtures); f++) {
			snprintfrr(name, sizeof(name), "%s from %u, %s", restart_commands[c].line,
				   restart_commands[c].before, restart_fixtures[f].says);
			restart_time_case(0, &restart_commands[c], &restart_fixtures[f], 120, 300,
					  name, "in the default instance");
			/* outside: the VRF has another time, or the one of the command */
			restart_time_case(-1, &restart_commands[c], &restart_fixtures[f], 300, 300,
					  name, "outside, vrf RED has another time");
			restart_time_case(-1, &restart_commands[c], &restart_fixtures[f],
					  restart_commands[c].restart_time,
					  restart_commands[c].restart_time, name,
					  "outside, vrf RED and the process have the time");
		}
	for (c = 0; c < array_size(restart_commands); c++) {
		snprintfrr(name, sizeof(name), "%s", restart_commands[c].line);
		restart_time_case(1, &restart_commands[c], &restart_fixtures[0], 120,
				  restart_commands[c].before, name, "in vrf RED");
	}
}

static const char *const shutdown_line[] = { "no bgp graceful-shutdown", "bgp graceful-shutdown" };
static const char *const clear_says[] = {
	"the clears succeed",
	"the clear of a peer cannot clear inbound",
};
static const int clear_answers[] = { 0, BGP_ERR_SOFT_RECONFIG_UNCONFIGURED };

/*
 * What zebra has to be told in a case of graceful shutdown: nothing, or
 * about the last instance that the command clears, with each answer of
 * the message.
 */
static const struct {
	const char *answers;
	const char *says;
} shutdown_zebra[] = {
	{ NULL, "nothing to tell zebra" },
	{ "S", "a message to zebra after each address family" },
	{ "F", "a message to zebra after each address family fails" },
	{ "W", "the first message to zebra is written down" },
};

/*
 * Graceful shutdown or its removal where it is not refused, with each
 * answer of the clear, and zebra told or not about the last instance the
 * command clears: the instance of the command, and outside the instance
 * of VRF RED, which is the last of the walk. in: the instance, -1 outside.
 * has: the instance, or outside the process, has it before the command.
 */
static void shutdown_accepted_cases(int in, int on, int has)
{
	bool flags[INSTANCES_MAX] = {};
	int last = in < 0 ? n_inst - 1 : in;
	char name[256];
	int clear;
	size_t zebra;

	for (clear = 0; clear < 2; clear++)
		for (zebra = 0; zebra < array_size(shutdown_zebra); zebra++) {
			if (in < 0) {
				snprintfrr(name, sizeof(name), "%s outside, %s, %s",
					   shutdown_line[on],
					   has ? "the process has it" : "the process has it not",
					   clear_says[clear]);
			} else {
				flags[in] = has;
				snprintfrr(name, sizeof(name), "%s%s, %s, %s", shutdown_line[on],
					   in ? ", vrf RED" : "",
					   has ? "the instance has it" : "the instance has it not",
					   clear_says[clear]);
			}
			shutdown_case(in, on, in < 0 && has, flags, clear_answers[clear],
				      shutdown_zebra[zebra].answers ? last : -1,
				      shutdown_zebra[zebra].answers ? shutdown_zebra[zebra].answers
								    : "S",
				      name, shutdown_zebra[zebra].says);
		}
}

/* The cases of graceful shutdown with the two instances of the program. */
static void shutdown_cases(void)
{
	bool flags[INSTANCES_MAX];
	char name[256];
	char start[128];
	int in, on, has, which;

	/* in an instance: the flag clear or set */
	for (in = 0; in < 2; in++)
		for (on = 0; on < 2; on++)
			for (has = 0; has < 2; has++)
				shutdown_accepted_cases(in, on, has);

	/* in an instance while the process has it: refused */
	for (in = 0; in < 2; in++)
		for (on = 0; on < 2; on++)
			for (has = 0; has < 2; has++) {
				memset(flags, 0, sizeof(flags));
				flags[in] = has;
				snprintfrr(name, sizeof(name), "%s%s, the process has it",
					   shutdown_line[on], in ? ", vrf RED" : "");
				shutdown_case(in, on, true, flags, 0, -1, "S", name,
					      has ? "the instance has it"
						  : "the instance has it not");
			}

	/* outside: the flag of the process clear or set */
	for (on = 0; on < 2; on++)
		for (has = 0; has < 2; has++)
			shutdown_accepted_cases(-1, on, has);

	/* outside while an instance has it: which one, and what the removal does */
	for (on = 0; on < 2; on++)
		for (which = 1; which < 4; which++) {
			memset(flags, 0, sizeof(flags));
			flags[0] = which & 1;
			flags[1] = which & 2;
			snprintfrr(start, sizeof(start), "%s%s%s has it",
				   flags[0] ? "the default instance" : "",
				   which == 3 ? " and " : "", flags[1] ? "vrf RED" : "");
			snprintfrr(name, sizeof(name), "%s outside, the process has it not",
				   shutdown_line[on]);
			shutdown_case(-1, on, false, flags, 0, -1, "S", name, start);
		}
}

/*
 * Graceful shutdown outside an instance while the process has four
 * instances: the two of the program, a VRF that carries the mark of an
 * instance that EVPN made, and a view behind it, each with a peer. The
 * walk hands every instance to the clear by its name. The lookup by name
 * does not return an instance with that mark, so for it the clear says per
 * address family and direction that it cannot find it, and clears nothing:
 * its peer gets no call. The view behind it shows that these lines are
 * there when the walk goes on.
 *
 * twin: the marked instance has the name of VRF RED. The lookup then
 * gives the instance of VRF RED, whose peer is cleared a second time
 * in the turn of the marked instance.
 *
 * nameless: the default instance has another type, so no instance is the
 * default one and the lookup without a name gives none. No command is
 * known to get the process there.
 *
 * Each of them also with zebra told that an instance restarts gracefully
 * while no peer of it does, so that a clear of that instance ends every
 * address family with a message. The instance is the view, the last of
 * the walk, whose clear puts a message behind the last text of the
 * command. Or it is the marked instance, and then NO message is due: the
 * message belongs to the instance that is cleared, which is the one the
 * lookup found (none, or VRF RED) and not the one the walk handed on, and
 * a lookup that finds none has no message of its own.
 */

/* The instances of the lookup cases behind the two of the program. */
#define MARKED 2
#define VIEW   3

static const struct {
	int told;
	const char *answers;
	/* NULL: the case has the name it had before these were added */
	const char *says;
} lookup_zebra[] = {
	{ -1, "S", NULL },
	{ VIEW, "S", "a message to zebra about the view after each address family" },
	{ VIEW, "F", "a message to zebra about the view after each address family fails" },
	{ MARKED, "S", "zebra was told about the instance that EVPN made" },
};

/* The cases of one arrangement of the lookup, outside an instance. */
static void shutdown_lookup_walk_cases(const char *says, const char *start, bool both_clears)
{
	bool flags[INSTANCES_MAX] = {};
	char name[256];
	int on, clear;
	size_t zebra;

	for (on = 1; on >= 0; on--)
		for (clear = 0; clear < 2; clear++) {
			if (clear == 0 && !both_clears)
				continue;
			for (zebra = 0; zebra < array_size(lookup_zebra); zebra++) {
				if (lookup_zebra[zebra].says)
					snprintfrr(name, sizeof(name), "%s outside, %s, %s, %s",
						   shutdown_line[on], says, clear_says[clear],
						   lookup_zebra[zebra].says);
				else if (both_clears)
					snprintfrr(name, sizeof(name), "%s outside, %s, %s",
						   shutdown_line[on], says, clear_says[clear]);
				else
					snprintfrr(name, sizeof(name), "%s outside, %s",
						   shutdown_line[on], says);
				shutdown_case(-1, on, !on, flags,
					      both_clears || lookup_zebra[zebra].says
						      ? clear_answers[clear]
						      : 0,
					      lookup_zebra[zebra].told,
					      lookup_zebra[zebra].answers, name, start);
			}
		}
}

static void shutdown_lookup_cases(void)
{
	static const char blue[] = "router bgp 65001 vrf BLUE";
	static const char green[] = "router bgp 65003 view GREEN";
	static const char not_blue[] = "Can't find BGP instance BLUE\n";
	static const char no_process[] = "No BGP process is configured\n";
	bool flags[INSTANCES_MAX] = {};
	enum bgp_instance_type kept_type = inst[0].bgp->inst_type;
	char *kept_name;
	int on;
	size_t zebra;
	char name[256];

	assert(probe_setup(NULL, blue) == CMD_SUCCESS);
	assert(probe_setup(blue, "neighbor 192.0.2.8 remote-as 65002") == CMD_SUCCESS);
	assert(probe_setup(NULL, green) == CMD_SUCCESS);
	assert(probe_setup(green, "neighbor 192.0.2.9 remote-as 65002") == CMD_SUCCESS);
	inst[MARKED] = (struct instance){ .bgp = bgp_lookup_by_name("BLUE"),
					  .label = "the instance that EVPN made",
					  .vrf_text = "BLUE",
					  .pretty = "VRF BLUE",
					  .shutdown_text = "BLUE",
					  .named = -1,
					  .not_found = not_blue };
	inst[VIEW] = (struct instance){ .bgp = bgp_lookup_by_name("GREEN"),
					.label = "the view",
					.enter = green,
					.vrf_text = "GREEN",
					.pretty = "VIEW GREEN",
					.shutdown_text = "GREEN",
					.named = VIEW };
	assert(inst[MARKED].bgp && inst[VIEW].bgp);
	n_inst = 4;
	peers_of(MARKED);
	peers_of(VIEW);
	assert(inst[MARKED].n_peers == 1 && inst[VIEW].n_peers == 1);
	kept_name = inst[MARKED].bgp->name;
	SET_FLAG(inst[MARKED].bgp->vrf_flags, BGP_VRF_AUTO);

	shutdown_lookup_walk_cases("an instance that EVPN made",
				   "the lookup by its name finds none", true);

	/* in the view, which the lookup finds by its name */
	for (on = 1; on >= 0; on--)
		for (zebra = 0; zebra < array_size(lookup_zebra); zebra++) {
			/* a command in the view clears no other instance */
			if (lookup_zebra[zebra].told == MARKED)
				continue;
			flags[VIEW] = !on;
			if (lookup_zebra[zebra].says)
				snprintfrr(name, sizeof(name), "%s in a view, %s",
					   shutdown_line[on], lookup_zebra[zebra].says);
			else
				snprintfrr(name, sizeof(name), "%s in a view", shutdown_line[on]);
			shutdown_case(VIEW, on, false, flags, clear_answers[1],
				      lookup_zebra[zebra].told, lookup_zebra[zebra].answers, name,
				      "the lookup by its name finds it");
		}
	flags[VIEW] = false;

	/* the marked instance has the name of VRF RED */
	inst[MARKED].bgp->name = inst[1].bgp->name;
	inst[MARKED].named = 1;
	shutdown_lookup_walk_cases("an instance that EVPN made",
				   "the lookup by its name finds vrf RED", true);
	inst[MARKED].bgp->name = kept_name;
	inst[MARKED].named = -1;

	/* no instance is the default one */
	inst[0].bgp->inst_type = BGP_INSTANCE_TYPE_VIEW;
	inst[0].named = -1;
	inst[0].not_found = no_process;
	shutdown_lookup_walk_cases("no instance is the default one",
				   "the lookup without a name finds none", false);
	inst[0].bgp->inst_type = kept_type;
	inst[0].named = 0;
	inst[0].not_found = NULL;

	UNSET_FLAG(inst[MARKED].bgp->vrf_flags, BGP_VRF_AUTO);
	n_inst = 2;
	assert(probe_setup(NULL, "no router bgp 65003 view GREEN") == CMD_SUCCESS);
	assert(probe_setup(NULL, "no router bgp 65001 vrf BLUE") == CMD_SUCCESS);
	assert(!bgp_lookup_by_name("BLUE") && !bgp_lookup_by_name("GREEN"));
}

void instance_cli_cases_graceful(struct bgp *bgp, struct bgp *red)
{
	inst[0] = (struct instance){ .bgp = bgp,
				     .label = "the default instance",
				     .enter = "router bgp 65001",
				     .vrf_text = "Default",
				     .pretty = "VRF default",
				     .shutdown_text = "default",
				     .named = 0 };
	inst[1] = (struct instance){ .bgp = red,
				     .label = "the instance of VRF RED",
				     .enter = "router bgp 65001 vrf RED",
				     .vrf_text = "RED",
				     .pretty = "VRF RED",
				     .shutdown_text = "RED",
				     .named = 1 };
	n_inst = 2;

	/* the VRF's instance gets one peer for these cases */
	assert(list_isempty(red->peer));
	assert(probe_setup(inst[1].enter, "neighbor 192.0.2.7 remote-as 65002") == CMD_SUCCESS);
	peers_of(0);
	peers_of(1);
	assert(inst[0].n_peers == 2 && inst[1].n_peers == 1);
	assert(inst[0].peer[0] == probe_peer(0) && inst[0].peer[1] == probe_peer(1));

	/* the instance that EVPN made comes first: its case decides the design */
	shutdown_lookup_cases();
	shutdown_cases();
	gr_instance_cases();
	gr_process_cases();
	restart_time_cases();

	assert(probe_setup(inst[1].enter, "no neighbor 192.0.2.7") == CMD_SUCCESS);
	assert(list_isempty(red->peer));
}
