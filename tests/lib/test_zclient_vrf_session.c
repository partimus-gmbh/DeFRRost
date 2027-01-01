// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A client's session and its VRF tables beside a zebra whose VRFs change,
 * with the client connected or away.
 *
 * The program is zebra: a table of up to three VRFs, each active or held
 * down, and what zebra tells of a change and in an inventory. The client is
 * lib's own reader and tables. The program keeps its own list of the pairs of
 * name and number this client was told and applied. A VRF add that agrees
 * with the list must be applied, by lib and by the daemon's handler, one that
 * contradicts it must end the process, or be dropped in the first inventory.
 * After every message the client's tables must be what the list says.
 *
 * It runs every history of three changes from four starts, then long ones drawn
 * from a fixed seed, then the ones a sound zebra does not produce.
 * _exit() is replaced here: the end of the process is a jump back. So is
 * alarm(): the process lives on, and the timer of its end would jump out of
 * whatever it does a second later. test_zclient_vrf_end has that timer.
 */

#include <zebra.h>

#include <setjmp.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>

#include "lib/frrevent.h"
#include "lib/log.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/vrf.h"
#include "lib/vrf_zapi.h"
#include "lib/zclient.h"

#include "tests/helpers/c/prng.h"

#define N_NAMES	  3
#define N_IDS	  4
#define FIRST_ID  10
#define MAX_STEPS 40

static const char *const names[N_NAMES] = { "RED", "GREEN", "BLUE" };

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* The end of the process. */
static jmp_buf end_jump;
static bool end_awaited;
static int end_status;

void _exit(int status)
{
	if (end_awaited) {
		end_status = status;
		longjmp(end_jump, 1);
	}
	syscall(SYS_exit_group, status);
	__builtin_unreachable();
}

unsigned int alarm(unsigned int seconds)
{
	return 0;
}

/* zebra's VRFs: the number of each name, 0 for none, and whether it is up. */
struct table {
	vrf_id_t id[N_NAMES];
	bool held[N_NAMES];
};

enum op_kind {
	OP_MAKE,      /* a device: name, number */
	OP_MAKE_HELD, /* the same, zebra holds it down and tells nobody */
	OP_RELEASE,   /* a held one comes up */
	OP_GONE,
	OP_RENAME, /* name to name2, zebra tells nobody */
	OP_AWAY,   /* the session closes */
	OP_BACK,   /* a connection with a whole inventory */
	OP_BREAK,  /* a connection that closes in the inventory */
	OP_KINDS,
};

struct op {
	enum op_kind kind;
	int name;
	int name2;
	vrf_id_t id;
};

struct history {
	struct op ops[MAX_STEPS];
	int n;
};

/* The change of zebra's table alone. False: the change is not possible. */
static bool table_change(struct table *table, bool *connected, const struct op *op)
{
	switch (op->kind) {
	case OP_MAKE:
	case OP_MAKE_HELD:
		for (int i = 0; i < N_NAMES; i++)
			if (table->id[i] == op->id)
				return false;
		if (table->id[op->name])
			return false;
		table->id[op->name] = op->id;
		table->held[op->name] = op->kind == OP_MAKE_HELD;
		return true;
	case OP_RELEASE:
		if (!table->held[op->name])
			return false;
		table->held[op->name] = false;
		return true;
	case OP_GONE:
		if (!table->id[op->name])
			return false;
		table->id[op->name] = 0;
		table->held[op->name] = false;
		return true;
	case OP_RENAME:
		if (!table->id[op->name] || table->id[op->name2])
			return false;
		table->id[op->name2] = table->id[op->name];
		table->held[op->name2] = table->held[op->name];
		table->id[op->name] = 0;
		table->held[op->name] = false;
		return true;
	case OP_AWAY:
		if (!*connected)
			return false;
		*connected = false;
		return true;
	case OP_BACK:
		if (*connected)
			return false;
		*connected = true;
		return true;
	case OP_BREAK:
		return !*connected;
	case OP_KINDS:
		break;
	}
	return false;
}

/* The client under test and what it was told. */
static struct event_loop *master;
static struct zclient *client;
static int listener;
static int peer = -1;

static vrf_id_t told[N_NAMES];
/* in this session */
static bool told_now[N_NAMES];
static bool configured[N_NAMES];
static bool first;
static bool ended;
static bool ok;
static unsigned int handled_adds, wanted_adds;
static unsigned long n_ends, n_adds, n_drops;

static int handle_vrf_add(ZAPI_CALLBACK_ARGS)
{
	handled_adds++;
	return 0;
}

static zclient_handler *const handlers[] = {
	[ZEBRA_VRF_ADD] = handle_vrf_add,
};

static void fail(const char *what)
{
	printf("  %s\n", what);
	ok = false;
}

/* One read event of the client. */
static void client_reads(void)
{
	struct event ev;

	if (!event_fetch(master, &ev)) {
		printf("no read event of the client\n");
		exit(1);
	}
	end_awaited = true;
	if (setjmp(end_jump) == 0)
		event_call(&ev);
	else {
		ended = true;
		/* the turn ended with the process */
		client->freed = NULL;
	}
	end_awaited = false;
}

static void check_tables(void)
{
	struct vrf *vrf;
	unsigned int n = 0;

	for (int i = 0; i < N_NAMES; i++) {
		vrf = vrf_lookup_by_name(names[i]);
		if (!told[i]) {
			if (vrf && (vrf->vrf_id != VRF_UNKNOWN || vrf_is_enabled(vrf)))
				fail("a VRF zebra did not tell of, or told the end of, has a number");
			if (!vrf && configured[i])
				fail("a configured VRF is gone");
			continue;
		}
		n++;
		if (!vrf || vrf->vrf_id != told[i] || !vrf_is_enabled(vrf) ||
		    vrf_lookup_by_id(told[i]) != vrf)
			fail("a VRF zebra told of is not in the tables as told");
	}
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		n -= vrf->vrf_id != VRF_DEFAULT;
	if (n != 0)
		fail("the number index has another VRF");
	if (handled_adds != wanted_adds)
		fail("the daemon's handler ran for an add lib did not apply, or did not run");
}

static void send_message(struct stream *s)
{
	stream_putw_at(s, 0, stream_get_endp(s));
	if (write(peer, STREAM_DATA(s), stream_get_endp(s)) != (ssize_t)stream_get_endp(s)) {
		printf("write: %s\n", safe_strerror(errno));
		exit(1);
	}
	stream_free(s);
	client_reads();
}

static void send_vrf_add(int name, vrf_id_t id)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	struct vrf_data data = {};
	char vrfname[VRF_NAMSIZ] = {};

	strlcpy(vrfname, names[name], sizeof(vrfname));
	zclient_create_header(s, ZEBRA_VRF_ADD, id);
	stream_put(s, &data, sizeof(data));
	stream_put(s, vrfname, VRF_NAMSIZ);
	send_message(s);
}

/* A VRF add, and what the client must have done with it. */
static void send_add(int name, vrf_id_t id)
{
	bool contradicts = false;

	/* a pair told before shares both or neither with this one */
	for (int i = 0; i < N_NAMES; i++)
		if (told[i] && (i == name) != (told[i] == id))
			contradicts = true;

	end_status = 0;
	if (!contradicts) {
		told[name] = id;
		told_now[name] = true;
		wanted_adds++;
		n_adds++;
	} else if (first) {
		n_drops++;
	} else {
		n_ends++;
	}
	send_vrf_add(name, id);

	if (ended != (contradicts && !first))
		fail(ended ? "the process ended at an add it can apply"
			   : "the process did not end at a contradicting add");
	if (ended && end_status != VRF_ZAPI_EXIT_STATUS)
		fail("another exit status");
	check_tables();
}

static void send_delete(vrf_id_t id)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	for (int i = 0; i < N_NAMES; i++)
		if (told[i] == id)
			told[i] = 0;
	zclient_create_header(s, ZEBRA_VRF_DELETE, id);
	send_message(s);
	if (ended)
		fail("the process ended at a delete");
	check_tables();
}

static void send_mark(void)
{
	struct stream *s = stream_new(ZEBRA_MAX_PACKET_SIZ);

	zclient_create_header(s, ZEBRA_VRF_INVENTORY_DONE, VRF_DEFAULT);
	send_message(s);
	first = false;
	/* what an earlier zebra told and this one has no more is over */
	for (int i = 0; i < N_NAMES; i++)
		if (!told_now[i])
			told[i] = 0;
	check_tables();
}

static void client_connects(void)
{
	memset(told_now, 0, sizeof(told_now));
	event_cancel(&client->t_connect);
	if (zclient_start(client) != 0) {
		printf("zclient_start failed\n");
		exit(1);
	}
	peer = accept(listener, NULL, NULL);
	if (peer < 0) {
		printf("accept: %s\n", safe_strerror(errno));
		exit(1);
	}
}

static void client_loses(void)
{
	close(peer);
	peer = -1;
	client_reads();
	event_cancel(&client->t_connect);
	first = false;
}

/* The adds of an inventory go by number. most: it breaks after so many. */
static void inventory(const struct table *table, int most)
{
	for (vrf_id_t id = FIRST_ID; id < FIRST_ID + N_IDS && !ended; id++)
		for (int i = 0; i < N_NAMES && !ended; i++)
			if (table->id[i] == id && most-- > 0)
				send_add(i, id);
}

static void client_starts(const struct zclient_options *options, int config)
{
	client = zclient_new(master, options, handlers, array_size(handlers));
	zclient_init(client, ZEBRA_ROUTE_BGP, 0, NULL);
	event_cancel(&client->t_connect);

	first = true;
	ended = false;
	handled_adds = wanted_adds = 0;
	for (int i = 0; i < N_NAMES; i++) {
		told[i] = 0;
		configured[i] = config & (1 << i);
		if (configured[i])
			SET_FLAG(vrf_get(VRF_UNKNOWN, names[i])->status, VRF_CONFIGURED);
	}
}

static void vrf_forget(struct vrf *vrf)
{
	if (vrf->vrf_id == VRF_DEFAULT)
		return;
	UNSET_FLAG(vrf->status, VRF_CONFIGURED);
	vrf_delete(vrf);
}

static void client_goes(void)
{
	zclient_stop(client);
	zclient_free(client);
	if (peer >= 0)
		close(peer);
	peer = -1;
	vrf_iterate(vrf_forget);
}

/*
 * A new process beside zebra's table as it is: it takes every VRF and stays,
 * also when its first inventory breaks and zebra goes away again.
 */
static void new_process_stays(const struct table *table, int config)
{
	client_goes();
	client_starts(&zclient_options_vrf_state, config);
	client_connects();
	inventory(table, 1);
	client_loses();
	for (int i = 0; i < 2; i++) {
		client_connects();
		inventory(table, N_NAMES);
		send_mark();
		for (int name = 0; name < N_NAMES; name++)
			if (told[name] != table->id[name])
				fail("a new process does not have zebra's VRFs");
		client_loses();
	}
	if (ended)
		fail("a new process ended as well");
}

/* One history from its start to its last step or the end of the process. */
static bool run(const struct history *history, int config)
{
	struct table table = {};
	bool connected = false;

	ok = true;
	client_starts(&zclient_options_vrf_state, config);
	for (int i = 0; i < history->n && !ended; i++) {
		const struct op *op = &history->ops[i];
		vrf_id_t id = table.id[op->name];
		bool held = table.held[op->name];

		if (!table_change(&table, &connected, op))
			continue;
		switch (op->kind) {
		case OP_MAKE:
			if (connected)
				send_add(op->name, op->id);
			break;
		case OP_RELEASE:
			if (connected)
				send_add(op->name, id);
			break;
		case OP_GONE:
			if (connected && !held)
				send_delete(id);
			break;
		case OP_MAKE_HELD:
		case OP_RENAME:
			break;
		case OP_AWAY:
			client_loses();
			break;
		case OP_BACK:
			client_connects();
			inventory(&table, N_NAMES);
			if (!ended)
				send_mark();
			break;
		case OP_BREAK:
			client_connects();
			inventory(&table, 1);
			if (!ended)
				client_loses();
			break;
		case OP_KINDS:
			break;
		}
	}
	if (ended)
		new_process_stays(&table, config);
	client_goes();

	if (!ok) {
		printf("  configured %d:", config);
		for (int i = 0; i < history->n; i++)
			printf(" %d(%s,%s,%u)", history->ops[i].kind, names[history->ops[i].name],
			       names[history->ops[i].name2], history->ops[i].id);
		printf("\n");
	}
	return ok;
}

static struct op all_ops[128];
static int n_ops;

static void add_op(enum op_kind kind, int name, int name2, vrf_id_t id)
{
	all_ops[n_ops++] = (struct op){ kind, name, name2, id };
}

static void list_ops(void)
{
	for (int name = 0; name < N_NAMES; name++) {
		for (vrf_id_t id = FIRST_ID; id < FIRST_ID + N_IDS; id++) {
			add_op(OP_MAKE, name, 0, id);
			add_op(OP_MAKE_HELD, name, 0, id);
		}
		add_op(OP_RELEASE, name, 0, 0);
		add_op(OP_GONE, name, 0, 0);
		for (int name2 = 0; name2 < N_NAMES; name2++)
			if (name2 != name)
				add_op(OP_RENAME, name, name2, 0);
	}
	add_op(OP_AWAY, 0, 0, 0);
	add_op(OP_BACK, 0, 0, 0);
	add_op(OP_BREAK, 0, 0, 0);
}

/* Every history of depth more changes, each run once at its full length. */
static bool every_history(struct history *history, struct table table, bool connected, int depth,
			  int config)
{
	bool good = true;

	if (depth == 0) {
		struct history whole = *history;

		/* what is left unsaid shows at the next inventory */
		if (connected)
			whole.ops[whole.n++] = (struct op){ .kind = OP_AWAY };
		whole.ops[whole.n++] = (struct op){ .kind = OP_BACK };
		return run(&whole, config);
	}

	for (int i = 0; i < n_ops; i++) {
		struct table next = table;
		bool next_connected = connected;

		if (!table_change(&next, &next_connected, &all_ops[i]))
			continue;
		history->ops[history->n++] = all_ops[i];
		good &= every_history(history, next, next_connected, depth - 1, config);
		history->n--;
	}
	return good;
}

static bool every_history_from(const struct op *start, int n, int depth, int config)
{
	struct history history = {};
	struct table table = {};
	bool connected = false;

	for (int i = 0; i < n; i++) {
		history.ops[history.n++] = start[i];
		if (!table_change(&table, &connected, &start[i]))
			return false;
	}
	return every_history(&history, table, connected, depth, config);
}

static bool long_histories(unsigned int count)
{
	struct prng *prng = prng_new(20261222);
	bool good = true;

	for (unsigned int i = 0; i < count; i++) {
		struct history history = { .n = MAX_STEPS };

		for (int step = 0; step < MAX_STEPS; step++)
			history.ops[step] = all_ops[prng_rand(prng) % n_ops];
		good &= run(&history, i % (1 << N_NAMES));
	}
	prng_free(prng);
	return good;
}

/*
 * An inventory that contradicts itself: nothing of the add is applied, and
 * the number stays the first one's, for the delete as for the next add.
 */
static bool first_inventory_contradicts(void)
{
	ok = true;
	client_starts(&zclient_options_vrf_state, 0);
	client_connects();
	send_add(0, 10);
	send_add(1, 10);
	send_add(0, 11);
	send_delete(10);
	send_add(1, 10);
	send_mark();
	if (ended || told[1] != 10 || told[0] != 0)
		fail("the first inventory did not leave GREEN as 10");
	/* the same later is the end */
	send_add(0, 10);
	if (!ended)
		fail("no end after the first inventory");
	client_goes();
	return ok;
}

/* A session without the rule applies as before, one that is not the main one nothing. */
static bool other_sessions(const struct zclient_options *options, bool applies)
{
	struct vrf *vrf;
	bool good;

	client_starts(options, 0);
	client_connects();
	send_vrf_add(0, 10);
	send_mark();
	send_vrf_add(1, 10);
	vrf = vrf_lookup_by_id(10);
	good = !ended && handled_adds == 2 && (vrf != NULL) == applies &&
	       (!vrf || strmatch(vrf->name, names[1]));
	client_goes();
	return good;
}

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/test_zclient_vrf_session.XXXXXX";
	const struct op away[] = {
		{ .kind = OP_MAKE, .name = 0, .id = 10 },
		{ .kind = OP_MAKE_HELD, .name = 1, .id = 11 },
		{ .kind = OP_BACK },
		{ .kind = OP_AWAY },
	};
	const struct op empty[] = { { .kind = OP_BREAK } };

	if (!mkdtemp(dir)) {
		printf("mkdtemp: %s\n", safe_strerror(errno));
		return 1;
	}
	snprintfrr(addr.sun_path, sizeof(addr.sun_path), "%s/zserv.api", dir);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(listener, 1) != 0) {
		printf("listen: %s\n", safe_strerror(errno));
		return 1;
	}
	memcpy(&zclient_addr, &addr, sizeof(addr));
	zclient_addr_len = sizeof(addr);

	master = event_master_create(NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	list_ops();

	result("every history of three changes from a connected client",
	       every_history_from(away, 3, 3, 0) && n_ends > 0 && n_adds > 0 && n_drops == 0);
	result("every history of three changes from a client that is away",
	       every_history_from(away, 4, 3, 0));
	result("every history of three changes from a client with every name configured",
	       every_history_from(away, 3, 3, (1 << N_NAMES) - 1));
	result("every history of three changes from a broken first inventory",
	       every_history_from(empty, 1, 3, 0));
	n_ends = 0;
	result("long histories", long_histories(3000) && n_ends > 0 && n_drops == 0);
	result("an add that contradicts the first inventory is dropped",
	       first_inventory_contradicts());
	result("a session without state per VRF goes on as told",
	       other_sessions(&zclient_options_default, true));
	result("an auxiliary session leaves the VRFs alone",
	       other_sessions(&zclient_options_auxiliary, false));

	close(listener);
	unlink(addr.sun_path);
	rmdir(dir);
	vrf_terminate();
	event_master_free(master);
	return all_ok ? 0 : 1;
}
