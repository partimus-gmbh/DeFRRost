// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra opaque message handler module
 * Copyright (c) 2020 Volta Networks, Inc.
 */


#include <zebra.h>
#include "lib/debug.h"
#include "lib/frr_pthread.h"
#include "lib/stream.h"
#include "zebra/debug.h"
#include "zebra/zserv.h"
#include "zebra/zebra_opaque.h"
#include "zebra/rib.h"

/* Mem type */
DEFINE_MTYPE_STATIC(ZEBRA, OPQ, "ZAPI Opaque Information");

/* Hash to hold message registration info from zapi clients */
PREDECL_HASH(opq_regh);

/* Registered client info */
struct opq_client_reg {
	/* the session that registered it last */
	struct zebra_sayer by;

	/* the session that gets the messages, by its name */
	int proto;
	int instance;
	uint32_t session_id;
	/* it is the one that registered, and no other one of that name */
	bool for_itself;
	/* the number of the last one that was found by it, 0 while there was none */
	uint32_t receiver;

	int flags;

	struct opq_client_reg *next;
	struct opq_client_reg *prev;
};

/* Registration is for receiving or for notifications */
#define OPQ_CLIENT_FLAG_RECV   0x01
#define OPQ_CLIENT_FLAG_NOTIFY 0x02

/* Opaque message registration info */
struct opq_msg_reg {
	struct opq_regh_item item;

	/* Message type */
	uint32_t type;

	struct opq_client_reg *clients;
};

/* Registration helper prototypes */
static uint32_t registration_hash(const struct opq_msg_reg *reg);
static int registration_compare(const struct opq_msg_reg *reg1,
				const struct opq_msg_reg *reg2);

DECLARE_HASH(opq_regh, struct opq_msg_reg, item, registration_compare,
	     registration_hash);

static struct opq_regh_head opq_reg_hash;

PREDECL_DLIST(opq_work);

/* The session that sent messages. */
struct opq_sender {
	struct zebra_sayer by;
	uint32_t session_id;
};

/* What a session sent, or its end behind all that it sent. */
struct opq_work {
	struct opq_work_item item;

	struct opq_sender from;
	struct stream_fifo msgs;

	bool ended;
	struct zebra_client_end end;
};

DECLARE_DLIST(opq_work, struct opq_work, item);

/*
 * Globals
 */
static struct zebra_opaque_globals {

	/* Sentinel for run or start of shutdown */
	_Atomic uint32_t run;

	/* Limit number of pending, unprocessed updates */
	_Atomic uint32_t max_queued_updates;

	/* Limit number of new messages dequeued at once, to pace an
	 * incoming burst.
	 */
	uint32_t msgs_per_cycle;

	/* Stats: counters of incoming messages, errors, and yields (when
	 * the limit has been reached.)
	 */
	_Atomic uint32_t msgs_in;
	_Atomic uint32_t msg_errors;
	_Atomic uint32_t yields;

	/* pthread */
	struct frr_pthread *pthread;

	/* Event-delivery context 'master' for the module */
	struct event_loop *master;

	/* Event/'thread' pointer for queued zapi messages */
	struct event *t_msgs;

	/* Input queue to the module, and lock to protect it. */
	pthread_mutex_t mutex;
	struct opq_work_head in_queue;

} zo_info;

/* Name string for debugs/logs */
static const char LOG_NAME[] = "Zebra Opaque";

/* Prototypes */

/* Main event loop, processing incoming message queue */
static void process_messages(struct event *event);
static void opq_work_free(struct opq_work *work);
static void opq_session_ended(const struct zebra_client_end *end);
static int handle_opq_registration(const struct opq_sender *from, struct stream *msg);
static int handle_opq_unregistration(const struct opq_sender *from, struct stream *msg);
static int handle_opq_notif_req(const struct opq_sender *from, struct stream *msg);
static int handle_opq_notif_unreg(const struct opq_sender *from,
				  const struct zapi_opaque_notif_info *info);
static int dispatch_opq_messages(const struct opq_sender *from, struct stream_fifo *msg_fifo);
static struct opq_msg_reg *opq_reg_lookup(uint32_t type);
static bool opq_client_match(const struct opq_client_reg *client,
			     const struct zapi_opaque_reg_info *info);
static bool opq_client_notif_match(const struct opq_client_reg *client,
				   const struct zapi_opaque_notif_info *info);
static struct opq_msg_reg *opq_reg_alloc(uint32_t type);
static void opq_reg_free(struct opq_msg_reg **reg);
static struct opq_client_reg *opq_client_alloc(const struct opq_sender *from, uint8_t proto,
					       uint16_t instance, uint32_t session_id);
static void opq_client_free(struct opq_client_reg **client);
static const char *opq_client2str(char *buf, size_t buflen,
				  const struct opq_client_reg *client);

/*
 * Initialize the module at startup
 */
void zebra_opaque_init(void)
{
	memset(&zo_info, 0, sizeof(zo_info));

	pthread_mutex_init(&zo_info.mutex, NULL);
	opq_work_init(&zo_info.in_queue);

	zo_info.msgs_per_cycle = ZEBRA_OPAQUE_MSG_LIMIT;
}

/*
 * Start the module pthread. This step is run later than the
 * 'init' step, in case zebra has fork-ed.
 */
void zebra_opaque_start(void)
{
	struct frr_pthread_attr pattr = {
		.start = frr_pthread_attr_default.start,
		.stop = frr_pthread_attr_default.stop
	};

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s module starting", LOG_NAME);

	/* Start pthread */
	zo_info.pthread = frr_pthread_new(&pattr, "Zebra Opaque thread",
					  "zebra_opaque");

	/* Associate event 'master' */
	zo_info.master = zo_info.pthread->master;

	atomic_store_explicit(&zo_info.run, 1, memory_order_relaxed);

	/* Enqueue an initial event for the pthread */
	event_add_event(zo_info.master, process_messages, NULL, 0,
			&zo_info.t_msgs);

	/* And start the pthread */
	frr_pthread_run(zo_info.pthread, NULL);
}

/*
 * Module stop, halting the dedicated pthread; called from the main pthread.
 */
void zebra_opaque_stop(void)
{
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s module stop", LOG_NAME);

	atomic_store_explicit(&zo_info.run, 0, memory_order_relaxed);

	frr_pthread_stop(zo_info.pthread, NULL);

	frr_pthread_destroy(zo_info.pthread);

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s module stop complete", LOG_NAME);
}

/*
 * Module final cleanup, called from the zebra main pthread.
 */
void zebra_opaque_finish(void)
{
	struct opq_msg_reg *reg;
	struct opq_client_reg *client;
	struct opq_work *work;
	uint32_t idx = 0;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("%s module shutdown", LOG_NAME);

	/* Clear out registration info */
	while ((reg = opq_regh_pop_all(&opq_reg_hash, &idx)) != NULL) {
		client = reg->clients;
		while (client) {
			reg->clients = client->next;
			opq_client_free(&client);
			client = reg->clients;
		}

		opq_reg_free(&reg);
	}

	opq_regh_fini(&opq_reg_hash);

	pthread_mutex_destroy(&zo_info.mutex);
	while ((work = opq_work_pop(&zo_info.in_queue)))
		opq_work_free(work);
	opq_work_fini(&zo_info.in_queue);
}

/*
 * Does this module handle (intercept) the specified zapi message type?
 */
bool zebra_opaque_handles_msgid(uint16_t id)
{
	bool ret = false;

	switch (id) {
	case ZEBRA_OPAQUE_MESSAGE:
	case ZEBRA_OPAQUE_REGISTER:
	case ZEBRA_OPAQUE_UNREGISTER:
	case ZEBRA_OPAQUE_NOTIFY:
		ret = true;
		break;
	default:
		break;
	}

	return ret;
}

/* Hand work to the module's pthread. */
static void opq_work_enqueue(struct opq_work *work)
{
	frr_with_mutex (&zo_info.mutex) {
		opq_work_add_tail(&zo_info.in_queue, work);
	}
	event_add_event(zo_info.master, process_messages, NULL, 0, &zo_info.t_msgs);
}

/*
 * Enqueue a batch of messages of the client for processing - this is the
 * public api used from the zapi processing.
 */
uint32_t zebra_opaque_enqueue_batch(const struct zserv *client, struct stream_fifo *batch)
{
	uint32_t counter = 0;
	struct opq_work *work;
	struct stream *msg;

	if (!stream_fifo_head(batch))
		return 0;

	work = XCALLOC(MTYPE_OPQ, sizeof(*work));
	work->from.by = zserv_sayer(client, opaque_registrations);
	work->from.session_id = client->session_id;
	stream_fifo_init(&work->msgs);
	while ((msg = stream_fifo_pop(batch))) {
		stream_fifo_push(&work->msgs, msg);
		counter++;
	}

	if (IS_ZEBRA_DEBUG_RECV && IS_ZEBRA_DEBUG_DETAIL)
		zlog_debug("%s: received %u messages", __func__, counter);
	opq_work_enqueue(work);

	return counter;
}

/*
 * The registrations are the module's pthread's, which takes them behind the messages
 * of the session that wait for it. So how many there are is not known here.
 */
unsigned long zebra_client_end_opaque_registrations(struct zserv *client,
						    const struct zebra_client_end *end)
{
	struct opq_work *work;

	if (atomic_load_explicit(&zo_info.run, memory_order_relaxed) == 0)
		return 0;

	work = XCALLOC(MTYPE_OPQ, sizeof(*work));
	stream_fifo_init(&work->msgs);
	work->ended = true;
	work->end = *end;
	opq_work_enqueue(work);
	return 0;
}

static void opq_work_free(struct opq_work *work)
{
	stream_fifo_deinit(&work->msgs);
	XFREE(MTYPE_OPQ, work);
}

/* The first n messages of work, as work of their own. */
static struct opq_work *opq_work_split(struct opq_work *work, size_t n)
{
	struct opq_work *first = XCALLOC(MTYPE_OPQ, sizeof(*first));

	first->from = work->from;
	stream_fifo_init(&first->msgs);
	while (n--)
		stream_fifo_push(&first->msgs, stream_fifo_pop(&work->msgs));
	return first;
}

/*
 * Pthread event loop, process the incoming message queue.
 */
static void process_messages(struct event *event)
{
	struct opq_work_head todo;
	struct opq_work *work;
	uint32_t i = 0;
	bool need_resched = false;

	/* Check for zebra shutdown */
	if (atomic_load_explicit(&zo_info.run, memory_order_relaxed) == 0)
		return;

	opq_work_init(&todo);

	/*
	 * Dequeue what the sessions sent, until there are enough messages for
	 * one turn, and the ends of sessions between them.
	 */
	frr_with_mutex (&zo_info.mutex) {
		while (i < zo_info.msgs_per_cycle && (work = opq_work_first(&zo_info.in_queue))) {
			size_t left = zo_info.msgs_per_cycle - i;

			if (stream_fifo_count_safe(&work->msgs) > left) {
				/* the rest of it keeps its place */
				work = opq_work_split(work, left);
				i += left;
			} else {
				opq_work_del(&zo_info.in_queue, work);
				i += stream_fifo_count_safe(&work->msgs);
			}
			opq_work_add_tail(&todo, work);
		}

		/*
		 * We may need to reschedule, if there are still
		 * queued messages
		 */
		need_resched = opq_work_first(&zo_info.in_queue);
	}

	/* Update stats */
	atomic_fetch_add_explicit(&zo_info.msgs_in, i, memory_order_relaxed);

	if (IS_ZEBRA_DEBUG_RECV && IS_ZEBRA_DEBUG_DETAIL)
		zlog_debug("%s: processing %u messages", __func__, i);

	/*
	 * Process the messages of each session together, so that we can take
	 * advantage of batching internally. Note that registration/deregistration
	 * messages are handled here also.
	 */
	while ((work = opq_work_pop(&todo))) {
		/* The leftover ones are freed, in the shutdown case */
		if (atomic_load_explicit(&zo_info.run, memory_order_relaxed) == 0)
			need_resched = false;
		else if (work->ended)
			opq_session_ended(&work->end);
		else
			dispatch_opq_messages(&work->from, &work->msgs);
		opq_work_free(work);
	}
	opq_work_fini(&todo);

	if (need_resched) {
		atomic_fetch_add_explicit(&zo_info.yields, 1,
					  memory_order_relaxed);
		event_add_event(zo_info.master, process_messages, NULL, 0,
				&zo_info.t_msgs);
	}
}

/*
 * Helper to acquire/lock the client session that is registered and send the message
 * in 's'. One that registered for itself is the receiver and no later one of its name,
 * which says for itself what it wants to get.
 * Note that 's' is enqueued for an io pthread, so don't free it
 * or touch it if this returns 'true'.
 */
static bool opq_send_message(const struct opq_client_reg *reg, struct stream *s)
{
	bool ret = false;
	struct zserv *zclient;

	/*
	 * TODO -- this isn't ideal: we're going through an
	 * acquire/release cycle for each client for each
	 * message. Replace this with a batching version.
	 */
	zclient = reg->for_itself
			  ? zserv_acquire_client_of_number(reg->by.number)
			  : zserv_acquire_client(reg->proto, reg->instance, reg->session_id);
	if (zclient) {
		/*
		 * Sending a message actually means enqueuing
		 * it for a zapi io pthread to send - so we
		 * don't touch the message after this call.
		 */
		zserv_send_message(zclient, s);

		zserv_release_client(zclient);
		ret = true;
	}

	return ret;
}

/*
 * Process (dispatch) or drop opaque messages.
 */
static int dispatch_opq_messages(const struct opq_sender *from, struct stream_fifo *msg_fifo)
{
	struct stream *msg, *dup;
	struct zmsghdr hdr;
	struct zapi_opaque_msg info;
	struct opq_msg_reg *reg;
	int ret;
	struct opq_client_reg *client;
	char buf[50];

	while ((msg = stream_fifo_pop(msg_fifo)) != NULL) {
		zapi_parse_header(msg, &hdr);
		hdr.length -= ZEBRA_HEADER_SIZE;

		/* Handle client registration messages */
		if (hdr.command == ZEBRA_OPAQUE_REGISTER) {
			handle_opq_registration(from, msg);
			continue;
		} else if (hdr.command == ZEBRA_OPAQUE_UNREGISTER) {
			handle_opq_unregistration(from, msg);
			continue;
		} else if (hdr.command == ZEBRA_OPAQUE_NOTIFY) {
			handle_opq_notif_req(from, msg);
			continue;
		}

		/* We only process OPAQUE messages - drop anything else */
		if (hdr.command != ZEBRA_OPAQUE_MESSAGE)
			goto drop_it;

		/* Dispatch to any registered ZAPI client(s) */

		/* Extract subtype and flags */
		ret = zclient_opaque_decode(msg, &info);
		if (ret != 0)
			goto drop_it;

		/* Look up registered ZAPI client(s) */
		reg = opq_reg_lookup(info.type);
		if (reg == NULL) {
			if (IS_ZEBRA_DEBUG_RECV && IS_ZEBRA_DEBUG_DETAIL)
				zlog_debug("%s: no registrations for opaque type %u, flags %#x",
					   __func__, info.type, info.flags);
			goto drop_it;
		}

		/* Reset read pointer, since we'll be re-sending message */
		stream_set_getp(msg, 0);

		/* Send a copy of the message to all registered clients */
		for (client = reg->clients; client; client = client->next) {
			/* Only clients registered to receive opaque messages should get them */
			if (!CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV))
				continue;

			dup = NULL;

			if (CHECK_FLAG(info.flags, ZAPI_OPAQUE_FLAG_UNICAST)) {

				if (client->proto != info.dest_proto ||
				    client->instance != info.dest_instance ||
				    client->session_id != info.dest_session_id)
					continue;

				if (IS_ZEBRA_DEBUG_RECV &&
				    IS_ZEBRA_DEBUG_DETAIL)
					zlog_debug("%s: found matching unicast client %s",
						   __func__,
						   opq_client2str(buf,
								  sizeof(buf),
								  client));

			} else {
				/* Copy message if more clients */
				if (client->next)
					dup = stream_dup(msg);
			}

			if (IS_ZEBRA_DEBUG_SEND && IS_ZEBRA_DEBUG_DETAIL)
				zlog_debug("%s: sending %s to client %s",
					   __func__, (dup ? "dup" : "msg"),
					   opq_client2str(buf, sizeof(buf),
							  client));

			/*
			 * TODO -- this isn't ideal: we're going through an
			 * acquire/release cycle for each client for each
			 * message. Replace this with a batching version.
			 */
			if (opq_send_message(client, dup ? dup : msg)) {
				/* Message is gone - don't touch it */
				if (dup)
					dup = NULL;
				else
					msg = NULL;
			} else {
				if (IS_ZEBRA_DEBUG_RECV &&
				    IS_ZEBRA_DEBUG_DETAIL)
					zlog_debug("%s: type %u: no zclient for %s",
						   __func__, info.type,
						   opq_client2str(buf,
								  sizeof(buf),
								  client));
				/* Registered but gone? */
				if (dup)
					stream_free(dup);
			}

			/* If unicast, we're done */
			if (CHECK_FLAG(info.flags, ZAPI_OPAQUE_FLAG_UNICAST))
				break;
		}

drop_it:

		if (msg)
			stream_free(msg);
	}

	return 0;
}

/* Enqueue registration client object */
static void opq_enqueue_client(struct opq_msg_reg *reg,
			       struct opq_client_reg *client)
{
	client->next = reg->clients;
	if (reg->clients)
		reg->clients->prev = client;
	reg->clients = client;
}

/* Dequeue registration client object */
static void opq_dequeue_client(struct opq_msg_reg *reg,
			       struct opq_client_reg *client)
{
	if (client->prev)
		client->prev->next = client->next;
	if (client->next)
		client->next->prev = client->prev;
	if (reg->clients == client)
		reg->clients = client->next;
}

/* The notification about 'server' as below. NULL if it can not be encoded. */
static struct stream *opq_notification(const struct opq_msg_reg *reg,
				       const struct opq_client_reg *server)
{
	struct stream *msg = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	int ret;

	if (server)
		ret = zclient_opaque_notif_encode(msg, reg->type, true, server->proto,
						  server->instance, server->session_id);
	else
		ret = zclient_opaque_notif_encode(msg, reg->type, false, 0, 0, 0);

	if (ret < 0) {
		stream_free(msg);
		return NULL;
	}
	return msg;
}

/*
 * Tell every client in 'reg' that asked about 'server', which receives the
 * messages of 'reg', or that none does any more: then 'server' is NULL.
 */
static void opq_send_notifications(const struct opq_msg_reg *reg,
				   const struct opq_client_reg *server)
{
	const struct opq_client_reg *client;
	struct stream *msg;

	for (client = reg->clients; client; client = client->next) {
		if (!CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_NOTIFY))
			continue;
		msg = opq_notification(reg, server);
		if (msg && !opq_send_message(client, msg))
			stream_free(msg);
	}
}

/*
 * A session asks, for itself or in the name of another: it alone is told, of one
 * that receives the messages if there is any.
 */
static void opq_answer_notif_req(const struct opq_msg_reg *reg, const struct opq_sender *from)
{
	const struct opq_client_reg *server;
	struct zserv *zclient;
	struct stream *msg;

	for (server = reg->clients; server; server = server->next)
		if (CHECK_FLAG(server->flags, OPQ_CLIENT_FLAG_RECV))
			break;
	if (!server)
		return;
	zclient = zserv_acquire_client_of_number(from->by.number);
	if (!zclient)
		return;
	msg = opq_notification(reg, server);
	if (msg)
		zserv_send_message(zclient, msg);
	zserv_release_client(zclient);
}

/* The session says, or says again, that the client is registered: it holds that now. */
static void opq_client_said(struct opq_client_reg *client, const struct opq_sender *from)
{
	client->by = from->by;
	client->for_itself = client->proto == from->by.proto &&
			     client->instance == from->by.instance &&
			     client->session_id == from->session_id;
}

/*
 * Whether another session gets the messages than the one that was told last. Who
 * registered it does not matter: one session can do that in the name of another.
 */
static bool opq_receiver_is_new(struct opq_client_reg *client)
{
	struct zserv *zclient;
	uint32_t now = 0;

	if (client->for_itself) {
		now = client->by.number;
	} else {
		zclient = zserv_acquire_client(client->proto, client->instance, client->session_id);
		if (zclient) {
			now = zserv_client_number(zclient);
			zserv_release_client(zclient);
		}
	}
	if (!now || now == client->receiver)
		return false;
	client->receiver = now;
	return true;
}

/*
 * Whether the session can take the registration back: it holds that, or it is a later
 * one of the daemon whose session does. One whose registration another session has
 * said since has none to take back.
 */
static bool opq_can_take_back(const struct opq_client_reg *client, const struct opq_sender *from)
{
	return client->by.number == from->by.number ||
	       (zebra_sayer_same_daemon(&client->by, &from->by) &&
		client->by.number < from->by.number);
}

/*
 * The client is no longer registered. Those who asked are told if it was the last
 * one that receives the message. reg goes with its last client.
 */
static void opq_registration_ends(struct opq_msg_reg *reg, struct opq_client_reg *client)
{
	bool received = CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV);

	opq_dequeue_client(reg, client);
	opq_client_free(&client);

	if (reg->clients == NULL) {
		opq_regh_del(&opq_reg_hash, reg);
		opq_reg_free(&reg);
		return;
	}
	if (!received)
		return;
	for (client = reg->clients; client; client = client->next)
		if (CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV))
			return;
	opq_send_notifications(reg, NULL);
}

/* A session ended, and its registrations with it. */
static void opq_session_ended(const struct zebra_client_end *end)
{
	struct opq_client_reg *client, *next;
	struct opq_msg_reg *reg;

	frr_each_safe (opq_regh, &opq_reg_hash, reg) {
		for (client = reg->clients; client; client = next) {
			/* without a next one reg is gone behind this */
			next = client->next;
			if (zebra_client_end_takes(end, &client->by))
				opq_registration_ends(reg, client);
		}
	}
}

/*
 * Process a register/unregister message
 */
static int handle_opq_registration(const struct opq_sender *from, struct stream *msg)
{
	int ret = 0;
	struct zapi_opaque_reg_info info;
	struct opq_client_reg *client;
	struct opq_msg_reg key, *reg;
	char buf[50];

	memset(&info, 0, sizeof(info));

	if (zapi_opaque_reg_decode(msg, &info) < 0) {
		ret = -1;
		goto done;
	}

	memset(&key, 0, sizeof(key));

	key.type = info.type;

	reg = opq_regh_find(&opq_reg_hash, &key);
	if (reg) {
		/* Look for dup client */
		for (client = reg->clients; client != NULL;
		     client = client->next) {
			if (opq_client_match(client, &info))
				break;
		}

		if (client) {
			/*
			 * The next session of the daemon says it, it is that one's now:
			 * news for who asked, as it knows nothing of what the one before
			 * was asked for.
			 */
			opq_client_said(client, from);
			if (opq_receiver_is_new(client))
				opq_send_notifications(reg, client);
			/* Oops - duplicate registration? */
			else if (IS_ZEBRA_DEBUG_RECV)
				zlog_debug("%s: duplicate opq reg for client %s",
					   __func__,
					   opq_client2str(buf, sizeof(buf),
							  client));
			goto done;
		}

		client = opq_client_alloc(from, info.proto, info.instance, info.session_id);
		SET_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV);

		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s registers for %u",
				   __func__,
				   opq_client2str(buf, sizeof(buf), client),
				   info.type);

		/* Link client into registration */
		opq_enqueue_client(reg, client);

		/* Send notifications to any clients who want them */
		opq_send_notifications(reg, client);

	} else {
		/*
		 * No existing registrations - create one, add the
		 * client, and add registration to hash.
		 */
		reg = opq_reg_alloc(info.type);
		client = opq_client_alloc(from, info.proto, info.instance, info.session_id);
		SET_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV);

		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s registers for new reg %u",
				   __func__,
				   opq_client2str(buf, sizeof(buf), client),
				   info.type);

		reg->clients = client;

		opq_regh_add(&opq_reg_hash, reg);
	}

done:

	stream_free(msg);
	return ret;
}

/*
 * Process a register/unregister message
 */
static int handle_opq_unregistration(const struct opq_sender *from, struct stream *msg)
{
	int ret = 0;
	struct zapi_opaque_reg_info info;
	struct opq_client_reg *client;
	struct opq_msg_reg key, *reg;
	char buf[50];

	memset(&info, 0, sizeof(info));

	if (zapi_opaque_reg_decode(msg, &info) < 0) {
		ret = -1;
		goto done;
	}

	memset(&key, 0, sizeof(key));

	key.type = info.type;

	reg = opq_regh_find(&opq_reg_hash, &key);
	if (reg == NULL) {
		/* Weird: unregister for unknown message? */
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: unknown client %s/%u/%u unregisters for unknown type %u",
				   __func__,
				   zebra_route_string(info.proto),
				   info.instance, info.session_id, info.type);
		goto done;
	}

	/* Look for client info */
	for (client = reg->clients; client != NULL; client = client->next)
		if (opq_client_match(client, &info))
			break;

	if (client == NULL) {
		/* Oops - unregister for unknown client? */
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: unknown client %s/%u/%u unregisters for %u",
				   __func__, zebra_route_string(info.proto),
				   info.instance, info.session_id, info.type);
		goto done;
	}

	if (!opq_can_take_back(client, from)) {
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s for %u is registered by another session by now",
				   __func__, opq_client2str(buf, sizeof(buf), client), info.type);
		goto done;
	}

	if (IS_ZEBRA_DEBUG_RECV)
		zlog_debug("%s: client %s unregisters for %u",
			   __func__, opq_client2str(buf, sizeof(buf), client),
			   info.type);

	opq_registration_ends(reg, client);

done:

	stream_free(msg);
	return ret;
}

/*
 * Handle requests about opaque notifications.
 */
static int handle_opq_notif_req(const struct opq_sender *from, struct stream *msg)
{
	int ret;
	struct zapi_opaque_notif_info info = {};
	struct opq_client_reg *client;
	struct opq_msg_reg key, *reg;
	char buf[50];
	bool another;

	ret = zclient_opaque_notif_decode(msg, &info);
	if (ret < 0)
		goto done;

	/* Handle deregistration */
	if (!info.reg) {
		ret = handle_opq_notif_unreg(from, &info);
		goto done;
	}

	memset(&key, 0, sizeof(key));

	key.type = info.msg_type;

	reg = opq_regh_find(&opq_reg_hash, &key);
	if (reg) {
		/* Look for dup client */
		for (client = reg->clients; client != NULL;
		     client = client->next) {
			if (opq_client_notif_match(client, &info))
				break;
		}

		if (client) {
			/* another session that asks was told nothing yet */
			another = client->by.number != from->by.number;
			opq_client_said(client, from);
			if (another)
				opq_answer_notif_req(reg, from);
			/* Oops - duplicate ? */
			else if (IS_ZEBRA_DEBUG_RECV)
				zlog_debug("%s: duplicate opq notif reg client %s",
					   __func__, opq_client2str(buf,
								    sizeof(buf),
								    client));
			goto done;
		}

		client = opq_client_alloc(from, info.proto, info.instance, info.session_id);
		SET_FLAG(client->flags, OPQ_CLIENT_FLAG_NOTIFY);

		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s registers for notif %u",
				   __func__,
				   opq_client2str(buf, sizeof(buf), client),
				   info.msg_type);

		/* Link client into registration */
		opq_enqueue_client(reg, client);

		opq_answer_notif_req(reg, from);

	} else if (info.reg) {
		/*
		 * No existing registrations - create one, add the
		 * client, and add registration to hash.
		 */
		reg = opq_reg_alloc(info.msg_type);
		client = opq_client_alloc(from, info.proto, info.instance, info.session_id);
		SET_FLAG(client->flags, OPQ_CLIENT_FLAG_NOTIFY);

		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s registers for new notif %u",
				   __func__,
				   opq_client2str(buf, sizeof(buf), client),
				   info.msg_type);

		reg->clients = client;

		opq_regh_add(&opq_reg_hash, reg);
	}

done:
	stream_free(msg);
	return ret;
}

/*
 * Unregister notification
 */
static int handle_opq_notif_unreg(const struct opq_sender *from,
				  const struct zapi_opaque_notif_info *info)
{
	int ret = 0;
	struct opq_client_reg *client;
	struct opq_msg_reg key, *reg;
	char buf[50];

	memset(&key, 0, sizeof(key));

	key.type = info->msg_type;

	reg = opq_regh_find(&opq_reg_hash, &key);
	if (reg == NULL) {
		/* Weird: unregister for unknown message? */
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: unknown client %s/%u/%u unregisters notif for unknown type %u",
				   __func__, zebra_route_string(info->proto),
				   info->instance, info->session_id,
				   info->msg_type);
		goto done;
	}

	/* Look for client */
	for (client = reg->clients; client != NULL; client = client->next) {
		if (opq_client_notif_match(client, info))
			break;
	}

	if (client == NULL) {
		/* Oops - unregister for unknown client? */
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: unknown client %s/%u/%u unregisters notif for %u",
				   __func__, zebra_route_string(info->proto),
				   info->instance, info->session_id,
				   info->msg_type);
		goto done;
	}

	if (!opq_can_take_back(client, from)) {
		if (IS_ZEBRA_DEBUG_RECV)
			zlog_debug("%s: client %s for notif %u is registered by another session by now",
				   __func__, opq_client2str(buf, sizeof(buf), client),
				   info->msg_type);
		goto done;
	}

	if (IS_ZEBRA_DEBUG_RECV)
		zlog_debug("%s: client %s unregisters notif for %u", __func__,
			   opq_client2str(buf, sizeof(buf), client),
			   info->msg_type);

	opq_registration_ends(reg, client);

done:

	return ret;
}

/* Compare utility for registered clients */
static bool opq_client_match(const struct opq_client_reg *client,
			     const struct zapi_opaque_reg_info *info)
{
	/* look for matching client, skip notifications */
	if (client->proto == info->proto && client->instance == info->instance &&
	    client->session_id == info->session_id &&
	    CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_RECV))
		return true;
	else
		return false;
}

/* Compare helper for clients registered for notifications */
static bool opq_client_notif_match(const struct opq_client_reg *client,
				   const struct zapi_opaque_notif_info *info)
{
	/* look for matching client, only for notifications */
	if (client->proto == info->proto && client->instance == info->instance &&
	    client->session_id == info->session_id &&
	    CHECK_FLAG(client->flags, OPQ_CLIENT_FLAG_NOTIFY))
		return true;
	else
		return false;
}

static struct opq_msg_reg *opq_reg_lookup(uint32_t type)
{
	struct opq_msg_reg key, *reg;

	memset(&key, 0, sizeof(key));

	key.type = type;

	reg = opq_regh_find(&opq_reg_hash, &key);

	return reg;
}

static struct opq_msg_reg *opq_reg_alloc(uint32_t type)
{
	struct opq_msg_reg *reg;

	reg = XCALLOC(MTYPE_OPQ, sizeof(struct opq_msg_reg));

	reg->type = type;
	INIT_HASH(&reg->item);

	return reg;
}

static void opq_reg_free(struct opq_msg_reg **reg)
{
	XFREE(MTYPE_OPQ, (*reg));
}

static struct opq_client_reg *opq_client_alloc(const struct opq_sender *from, uint8_t proto,
					       uint16_t instance, uint32_t session_id)
{
	struct opq_client_reg *client;

	client = XCALLOC(MTYPE_OPQ, sizeof(struct opq_client_reg));

	client->proto = proto;
	client->instance = instance;
	client->session_id = session_id;
	opq_client_said(client, from);
	/* whoever it is, a new registration is told */
	opq_receiver_is_new(client);

	return client;
}

static void opq_client_free(struct opq_client_reg **client)
{
	XFREE(MTYPE_OPQ, (*client));
}

static const char *opq_client2str(char *buf, size_t buflen,
				  const struct opq_client_reg *client)
{
	char sbuf[20];

	snprintf(buf, buflen, "%s/%u", zebra_route_string(client->proto),
		 client->instance);
	if (client->session_id > 0) {
		snprintf(sbuf, sizeof(sbuf), "/%u", client->session_id);
		strlcat(buf, sbuf, buflen);
	}

	return buf;
}

/* Hash function for clients registered for messages */
static uint32_t registration_hash(const struct opq_msg_reg *reg)
{
	return reg->type;
}

/* Comparison function for client registrations */
static int registration_compare(const struct opq_msg_reg *reg1,
				const struct opq_msg_reg *reg2)
{
	if (reg1->type == reg2->type)
		return 0;
	else
		return -1;
}
