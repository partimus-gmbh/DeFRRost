// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's own tc filters and the kernel this program runs on: what zebra writes
 * is taken, and a look tells it as right. It needs the right to make a network
 * namespace, and has no device outside of it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <sched.h>

#include "lib/darr.h"
#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/monotime.h"
#include "lib/netlink_parser.h"
#include "lib/privs.h"

#include "zebra/kernel_netlink.h"
#include "zebra/rt.h"
#include "zebra/tc_netlink.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc_ident.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

#define INGRESS TC_FILTER_PARENT_CLSACT_INGRESS
#define EGRESS	TC_FILTER_PARENT_CLSACT_EGRESS

static int failed;
static ifindex_t port;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A device, on is IFINDEX_INTERNAL: one that takes any filter, else its VLAN vid. */
static ifindex_t link_make(const char *name, ifindex_t on, vlanid_t vid)
{
	const char *kind = on ? "vlan" : "dummy";
	struct {
		struct nlmsghdr n;
		struct ifinfomsg i;
		char buf[256];
	} req = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(req.i)),
		.n.nlmsg_type = RTM_NEWLINK,
		.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
		.i.ifi_flags = IFF_UP,
		.i.ifi_change = IFF_UP,
	};
	struct zebra_ns *zns = zebra_ns_get();
	struct rtattr *info, *data;
	int err = 0;

	nl_attr_put(&req.n, sizeof(req), IFLA_IFNAME, name, strlen(name) + 1);
	if (on)
		nl_attr_put32(&req.n, sizeof(req), IFLA_LINK, on);
	info = nl_attr_nest(&req.n, sizeof(req), IFLA_LINKINFO);
	nl_attr_put(&req.n, sizeof(req), IFLA_INFO_KIND, kind, strlen(kind) + 1);
	if (on) {
		data = nl_attr_nest(&req.n, sizeof(req), IFLA_INFO_DATA);
		nl_attr_put16(&req.n, sizeof(req), IFLA_VLAN_ID, vid);
		nl_attr_nest_end(&req.n, data);
	}
	nl_attr_nest_end(&req.n, info);
	netlink_talk(netlink_talk_filter, &req.n, NETLINK_EXPECT_ONE, &zns->netlink_cmd, zns,
		     false, NULL, &err);
	assert(!err);
	return if_nametoindex(name);
}

static int64_t now(void)
{
	struct timeval tv;

	monotime(&tv);
	return tv.tv_sec * INT64_C(1000000) + tv.tv_usec;
}

static int ask(enum dplane_tc_own_ask what, const struct zebra_tc_own *own)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_tc_ctx(what, port, own, 1, 1);
	int error;

	kernel_tc_own(ctx);
	error = dplane_ctx_get_tc_own(ctx)->error;
	dplane_ctx_fini(&ctx);
	return error;
}

/* The caller frees what the look holds. */
static struct zebra_tc_look look_now(void)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_tc_ctx(DPLANE_TC_OWN_LOOK, port, NULL, 1, 1);
	struct dplane_tc_own *own = dplane_ctx_get_tc_own(ctx);
	struct zebra_tc_look look;

	kernel_tc_own(ctx);
	look = own->look;
	memset(&own->look, 0, sizeof(own->look));
	dplane_ctx_fini(&ctx);
	return look;
}

/* The look is good and shows no filter but zebra's. */
static bool look_whole(const struct zebra_tc_look *look)
{
	bool whole = !look->error && look->place == ZEBRA_TC_PLACE_CLSACT && !look->others_count;

	if (!whole)
		printf("  a look: error %d, place %d, %u filters of others\n", look->error,
		       look->place, look->others_count);
	return whole;
}

/* What the kernel says to a write is what it has to. */
static bool answers(enum dplane_tc_own_ask what, const struct zebra_tc_own *own, int want)
{
	int error = ask(what, own);

	if (error != want)
		printf("  write %d at hook %d chain %u preference %u handle %#x: error %d, not %d\n",
		       what, own->key.parent, own->key.chain, own->key.pref, own->key.handle,
		       error, want);
	return error == want;
}

static bool look_has(const struct zebra_tc_look *look, const struct zebra_tc_own *own)
{
	const struct zebra_tc_seen *seen;

	enum zebra_tc_fit fit = ZEBRA_TC_FIT_OTHER;

	darr_foreach_p (look->own, seen)
		if (seen->key.parent == own->key.parent && seen->key.chain == own->key.chain &&
		    seen->key.pref == own->key.pref && seen->key.handle == own->key.handle)
			fit = zebra_tc_fits(own, seen);
	if (fit != ZEBRA_TC_FIT_RIGHT)
		printf("  a look: hook %d chain %u preference %u handle %#x fits as %d\n",
		       own->key.parent, own->key.chain, own->key.pref, own->key.handle, fit);
	return fit == ZEBRA_TC_FIT_RIGHT;
}

static bool look_empty(void)
{
	struct zebra_tc_look look = look_now();
	bool ok = look_whole(&look) && !darr_len(look.own) && !look.vlans;

	zebra_tc_look_fini(&look);
	return ok;
}

static struct zebra_tc_own *make(struct zebra_tc_own *all, enum zebra_tc_row row, uint8_t index,
				 const struct ipaddr *vtep)
{
	struct zebra_tc_own own;

	for (enum tc_filter_parent hook = INGRESS; hook <= EGRESS; hook++)
		if (zebra_tc_own_make(&own, row, hook, index, vtep))
			*darr_append(all) = own;
	return all;
}

/* The filters that are one of their kind, by the device that has them. */
static const struct {
	enum zebra_tc_row plain[6];
	/* with the first and the last index */
	enum zebra_tc_row indexed;
} kinds[] = {
	/* a VXLAN device, a port, a bridge, a member of a port */
	{ { ZEBRA_TC_ROW_MARKER }, ZEBRA_TC_ROW_PEER_MARKER },
	{ { ZEBRA_TC_ROW_JUMP, ZEBRA_TC_ROW_JUMP_MISS, ZEBRA_TC_ROW_OVERLAY_TAGGED_DROP,
	    ZEBRA_TC_ROW_NON_DF_DROP, ZEBRA_TC_ROW_TAGGED_DROP, ZEBRA_TC_ROW_ALL_DROP },
	  ZEBRA_TC_ROW_BIAS_DROP },
	{ { ZEBRA_TC_ROW_CLEAR }, ZEBRA_TC_ROW_NONE },
	{ { ZEBRA_TC_ROW_LACP_OUT_OF_SYNC, ZEBRA_TC_ROW_LACP_SHORT_TIMEOUT }, ZEBRA_TC_ROW_NONE },
};

/* All of a kind on the port, seen there, refused a second time, and deleted. */
static void single_of_kind(size_t kind, bool *taken, bool *again)
{
	static const uint8_t indexes[] = { 1, ZEBRA_TC_INDEX_MAX };
	struct zebra_tc_own *all = NULL, *own;
	struct zebra_tc_look look;
	struct ipaddr v4, v6;

	for (size_t i = 0; i < array_size(kinds[kind].plain); i++)
		all = make(all, kinds[kind].plain[i], 0, NULL);
	str2ipaddr("192.0.2.1", &v4);
	str2ipaddr("2001:db8::1", &v6);
	for (size_t i = 0; i < array_size(indexes); i++) {
		if (kinds[kind].indexed == ZEBRA_TC_ROW_PEER_MARKER) {
			all = make(all, ZEBRA_TC_ROW_PEER_MARKER, indexes[i], &v4);
			all = make(all, ZEBRA_TC_ROW_PEER_MARKER, indexes[i], &v6);
		} else
			all = make(all, kinds[kind].indexed, indexes[i], NULL);
		v4.ipaddr_v4.s_addr += htonl(1);
		v6.ipaddr_v6.s6_addr[15]++;
	}
	darr_foreach_p (all, own)
		*taken &= answers(DPLANE_TC_OWN_PUT, own, 0);
	look = look_now();
	*taken &= look_whole(&look) && darr_len(look.own) == darr_len(all) && !look.vlans;
	darr_foreach_p (all, own)
		*taken &= look_has(&look, own);
	zebra_tc_look_fini(&look);

	darr_foreach_p (all, own)
		*again &= answers(DPLANE_TC_OWN_PUT, own, EEXIST);
	darr_foreach_p (all, own)
		*again &= answers(DPLANE_TC_OWN_DELETE, own, 0) &&
			  answers(DPLANE_TC_OWN_DELETE, own, ENOENT);
	*again &= look_empty();
	darr_free(all);
}

static void test_single(void)
{
	bool taken = true, again = true;

	for (size_t i = 0; i < array_size(kinds); i++)
		single_of_kind(i, &taken, &again);
	check("each single filter is taken and read back as right", taken);
	check("each single filter is refused a second time, and goes by its key", again);
}

/* the accepts, at each place they have */
static const struct {
	enum zebra_tc_row row;
	enum tc_filter_parent hook;
} accepts[ZEBRA_TC_VLANS_PLACES] = {
	[ZEBRA_TC_VLANS_IN] = { ZEBRA_TC_ROW_ACCEPT, INGRESS },
	[ZEBRA_TC_VLANS_OUT] = { ZEBRA_TC_ROW_ACCEPT, EGRESS },
	[ZEBRA_TC_VLANS_CHAIN] = { ZEBRA_TC_ROW_OVERLAY_ACCEPT, EGRESS },
};

static struct zebra_tc_own accept_of(int place, vlanid_t vid)
{
	struct zebra_tc_own own;

	assert(zebra_tc_own_make_vlan(&own, accepts[place].row, accepts[place].hook, vid));
	return own;
}

static void test_vlans(void)
{
	int64_t began = now(), written, read;
	struct zebra_tc_look look;
	struct zebra_tc_own own;
	bool ok = true;

	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (vlanid_t vid = 0; vid < VLANID_MAX; vid++) {
			own = accept_of(p, vid);
			ok &= answers(DPLANE_TC_OWN_PUT, &own, 0);
		}
	written = now();
	look = look_now();
	read = now();
	ok &= look_whole(&look) && !darr_len(look.own) && look.vlans;
	for (int p = 0; look.vlans && p < ZEBRA_TC_VLANS_PLACES; p++) {
		unsigned int right = 0;

		for (vlanid_t vid = 0; vid < VLANID_MAX; vid++)
			right += zebra_tc_vlans_has(&look.vlans[p].right, vid);
		if (right == VLANID_MAX && zebra_tc_vlans_none(&look.vlans[p].other) &&
		    !look.vlans[p].unknown)
			continue;
		printf("  a look: place %d has %u right, others %d, unknown attribute %d\n", p,
		       right, !zebra_tc_vlans_none(&look.vlans[p].other), look.vlans[p].unknown);
		ok = false;
	}
	zebra_tc_look_fini(&look);
	check("the accept of every VLAN is taken at each place and read back as right", ok);
	printf("%d accepts, one by one: written in %" PRId64 " us, read in %" PRId64 " us\n",
	       ZEBRA_TC_VLANS_PLACES * VLANID_MAX, written - began, read - written);

	ok = true;
	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		own = accept_of(p, 100);
		ok &= answers(DPLANE_TC_OWN_DELETE, &own, 0);
		own.content.act = ZEBRA_TC_ACT_DROP;
		ok &= answers(DPLANE_TC_OWN_PUT, &own, 0);
		own = accept_of(p, 4094);
		ok &= answers(DPLANE_TC_OWN_DELETE, &own, 0);
	}
	look = look_now();
	ok &= look_whole(&look) && look.vlans;
	for (int p = 0; ok && p < ZEBRA_TC_VLANS_PLACES; p++)
		ok &= zebra_tc_vlans_has(&look.vlans[p].other, 100) &&
		      !zebra_tc_vlans_has(&look.vlans[p].right, 100) &&
		      !zebra_tc_vlans_has(&look.vlans[p].right, 4094) &&
		      zebra_tc_vlans_has(&look.vlans[p].right, 4093);
	zebra_tc_look_fini(&look);
	check("an accept that went is gone, one with another content is told apart", ok);

	ok = true;
	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		for (vlanid_t vid = 0; vid < VLANID_MAX; vid++) {
			own = accept_of(p, vid);
			ok &= answers(DPLANE_TC_OWN_DELETE, &own, vid == 4094 ? ENOENT : 0);
		}
	check("each accept goes by its key", ok && look_empty());
}

/* The accepts of one request, and what the kernel says to them. */
static struct zebra_tc_vlans_result ask_vlans(const struct zebra_tc_vlans_write vlans[], int *error)
{
	struct zebra_dplane_ctx *ctx = dplane_tagged_tc_vlans_ctx(port, vlans, 1, 1);
	struct zebra_tc_vlans_result result;

	kernel_tc_own(ctx);
	result = dplane_ctx_get_tc_own(ctx)->result;
	*error = dplane_ctx_get_tc_own(ctx)->error;
	dplane_ctx_fini(&ctx);
	return result;
}

static bool vlans_answered(const char *what, const struct zebra_tc_vlans_write vlans[],
			   unsigned int taken, unsigned int refused, int refused_error,
			   vlanid_t refused_vid)
{
	struct zebra_tc_vlans_result r;
	int error;

	r = ask_vlans(vlans, &error);
	if (r.taken == taken && r.refused == refused && r.refused_error == refused_error &&
	    (!refused || r.refused_row.vid == refused_vid) && !r.lost && !r.unsent &&
	    error == refused_error)
		return true;
	printf("  %s: %u taken, %u refused (%d, VLAN %u), %u lost (%d), %u not sent, error %d\n",
	       what, r.taken, r.refused, r.refused_error, r.refused_row.vid, r.lost, r.lost_error,
	       r.unsent, error);
	return false;
}

/* The look shows these accepts as right at each place and nothing else. */
static bool look_shows(const struct zebra_tc_vlans_write vlans[])
{
	struct zebra_tc_look look = look_now();
	bool ok = look_whole(&look) && !darr_len(look.own) &&
		  (look.vlans || !zebra_tc_vlans_count(vlans));

	for (int p = 0; look.vlans && p < ZEBRA_TC_VLANS_PLACES; p++)
		ok &= !memcmp(&look.vlans[p].right, &vlans[p].put, sizeof(vlans[p].put)) &&
		      zebra_tc_vlans_none(&look.vlans[p].other);
	zebra_tc_look_fini(&look);
	return ok;
}

static void test_vlans_together(void)
{
	static const unsigned int counts[] = { 1, 99, 100, 101, 200, DPLANE_TC_OWN_ACCEPTS };
	struct zebra_tc_vlans_write w[ZEBRA_TC_VLANS_PLACES] = {}, rest[ZEBRA_TC_VLANS_PLACES],
				    del[ZEBRA_TC_VLANS_PLACES] = {}, all[ZEBRA_TC_VLANS_PLACES];
	struct zebra_ns *zns = zebra_ns_get();
	size_t len = zns->netlink_dplane_out.buflen;
	struct zebra_tc_vlans_result r;
	int64_t began, written;
	bool ok = true;
	int error;

	for (size_t i = 0; i < array_size(counts); i++) {
		memset(rest, 0xff, sizeof(rest));
		for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
			memset(&rest[p].del, 0, sizeof(rest[p].del));
			zebra_tc_vlans_unset(&rest[p].put, VLANID_MAX);
		}
		zebra_tc_vlans_take(w, rest, counts[i]);
		ok &= zebra_tc_vlans_count(w) == counts[i];
		ok &= vlans_answered("puts", w, counts[i], 0, 0, 0) && look_shows(w);
		/* the kernel has them all: not one is taken */
		ok &= vlans_answered("puts again", w, 0, counts[i], EEXIST, 0) && look_shows(w);
		for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
			del[p].del = w[p].put;
		ok &= vlans_answered("deletes", del, counts[i], 0, 0, 0) && look_empty();
	}
	check("accepts are written together, up to a full request", ok);

	/* the first, one in the middle and the last of a call */
	ok = true;
	memset(w, 0, sizeof(w));
	memset(del, 0, sizeof(del));
	for (vlanid_t vid = 1; vid <= 250; vid++) {
		zebra_tc_vlans_set(&w[ZEBRA_TC_VLANS_OUT].put, vid);
		if (vid == 1 || vid == 50 || vid == 100 || vid == 250)
			zebra_tc_vlans_set(&del[ZEBRA_TC_VLANS_OUT].put, vid);
	}
	ok &= vlans_answered("some", del, 4, 0, 0, 0);
	ok &= vlans_answered("all, some are there", w, 246, 4, EEXIST, 1) && look_shows(w);
	/* one goes and one comes in the same request, what closes is first */
	memset(del, 0, sizeof(del));
	zebra_tc_vlans_set(&del[ZEBRA_TC_VLANS_OUT].del, 50);
	zebra_tc_vlans_set(&del[ZEBRA_TC_VLANS_OUT].del, 300);
	zebra_tc_vlans_set(&del[ZEBRA_TC_VLANS_OUT].put, 50);
	ok &= vlans_answered("out and in", del, 2, 1, ENOENT, 300) && look_shows(w);
	check("a refused accept is told with its VLAN and stops no other", ok);

	/* an answer that cannot be read whole: what is behind that call is not sent */
	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		del[p].del = w[p].put;
		memset(&del[p].put, 0, sizeof(del[p].put));
	}
	zns->netlink_dplane_out.buflen = 8;
	r = ask_vlans(del, &error);
	zns->netlink_dplane_out.buflen = len;
	ok = r.lost == 100 && r.unsent == 150 && !r.taken && !r.refused &&
	     r.lost_error == EMSGSIZE && error == EMSGSIZE;
	if (!ok)
		printf("  %u lost (%d), %u not sent, %u taken\n", r.lost, r.lost_error, r.unsent,
		       r.taken);
	/* they arrived all the same: only a look can tell */
	ok &= vlans_answered("the rest", del, 150, 100, ENOENT, 1) && look_empty();
	check("a call without its answer ends the request", ok);

	memset(all, 0xff, sizeof(all));
	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++)
		memset(&all[p].del, 0, sizeof(all[p].del));
	zebra_tc_vlans_take(w, all, DPLANE_TC_OWN_ACCEPTS);
	began = now();
	ask_vlans(w, &error);
	written = now();
	for (int p = 0; p < ZEBRA_TC_VLANS_PLACES; p++) {
		del[p].del = w[p].put;
		memset(&del[p].put, 0, sizeof(del[p].put));
	}
	ask_vlans(del, &error);
	printf("%d accepts in one request: written in %" PRId64 " us, deleted in %" PRId64 " us\n",
	       DPLANE_TC_OWN_ACCEPTS, written - began, now() - written);
}

/* a type of its own, for frames of no other program */
#define ETH_TEST 0x88b5

/*
 * A frame that is sent through out leaves the port and arrives at whoever
 * listens behind it.
 */
static bool frame_passes(int out, int behind)
{
	static uint8_t number;
	uint8_t frame[64] = { 0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2 }, got[2048];
	bool passes = false;
	ssize_t len;

	*(uint16_t *)&frame[2 * ETH_ALEN] = htons(ETH_TEST);
	memset(&frame[ETH_HLEN], ++number, sizeof(frame) - ETH_HLEN);
	/* the device takes it within the call, and so does a filter that drops it */
	assert(send(out, frame, sizeof(frame), 0) == sizeof(frame) || errno == ENOBUFS);
	while ((len = recv(behind, got, sizeof(got), MSG_DONTWAIT)) > 0)
		passes |= len >= (ssize_t)sizeof(frame) && !memcmp(got, frame, 2 * ETH_ALEN) &&
			  got[len - 1] == number;
	return passes;
}

static int socket_at(ifindex_t ifindex)
{
	const struct sockaddr_ll at = { .sll_family = AF_PACKET,
					.sll_protocol = htons(ETH_P_ALL),
					.sll_ifindex = ifindex };
	int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

	assert(s >= 0 && !bind(s, (const struct sockaddr *)&at, sizeof(at)));
	return s;
}

/* tc(8) shows the filters of the port's egress with the line. */
static bool tc_tells(const char *line)
{
	char got[256];
	bool told = false;
	FILE *tc = popen("tc -d filter show dev port0 egress", "r");

	assert(tc);
	while (fgets(got, sizeof(got), tc)) {
		got[strcspn(got, "\n")] = '\0';
		told |= strmatch(got + strspn(got, " "), line);
	}
	pclose(tc);
	return told;
}

/*
 * The accept of a VLAN lets the frames with its tag pass and no other: not the
 * one whose number has the two bytes of the ID the other way round.
 */
static void test_frames(void)
{
	static const vlanid_t opened[] = { 1, 256, 100, 4094 };
	static const int tags[] = { -1, 0, 1, 256, 100, 1024, 4094, 3599, 2 };
	struct zebra_tc_own drops[2];
	int out[array_size(tags)], behind = socket_at(port);
	char name[16];
	bool ok = true, told = true;

	assert(zebra_tc_own_make(&drops[0], ZEBRA_TC_ROW_TAGGED_DROP, EGRESS, 0, NULL) &&
	       zebra_tc_own_make(&drops[1], ZEBRA_TC_ROW_ALL_DROP, EGRESS, 0, NULL));
	/* the tag comes from a VLAN device on the port, as from a bridge */
	for (size_t t = 0; t < array_size(tags); t++) {
		snprintfrr(name, sizeof(name), "vlan%d", tags[t]);
		out[t] = socket_at(tags[t] < 0 ? port : link_make(name, port, tags[t]));
	}
	for (size_t t = 0; t < array_size(tags); t++)
		ok &= frame_passes(out[t], behind);
	check("without a filter each frame leaves", ok);
	ok = !ask(DPLANE_TC_OWN_PUT, &drops[0]) && frame_passes(out[0], behind) &&
	     !ask(DPLANE_TC_OWN_PUT, &drops[1]);
	for (size_t t = 0; t < array_size(tags); t++)
		ok &= !frame_passes(out[t], behind);
	check("the drop of what is tagged and the drop of all stop theirs", ok);

	ok = true;
	for (size_t i = 0; i < array_size(opened); i++) {
		struct zebra_tc_own own = accept_of(ZEBRA_TC_VLANS_OUT, opened[i]);
		char line[32];

		snprintfrr(line, sizeof(line), "vlan_id %u", opened[i]);
		ok &= answers(DPLANE_TC_OWN_PUT, &own, 0);
		told &= tc_tells(line);
		for (size_t t = 0; t < array_size(tags); t++)
			if (frame_passes(out[t], behind) != (tags[t] == opened[i])) {
				printf("  accept of %u: tag %d %s\n", opened[i], tags[t],
				       tags[t] == opened[i] ? "is stopped" : "passes");
				ok = false;
			}
		ok &= answers(DPLANE_TC_OWN_DELETE, &own, 0);
	}
	check("an accept lets the frames of its VLAN pass and of no other", ok);
	check("tc tells the VLAN ID that zebra wrote", told);
	ok = !ask(DPLANE_TC_OWN_DELETE, &drops[0]) && !ask(DPLANE_TC_OWN_DELETE, &drops[1]);
	check("the drops go by their keys", ok && look_empty());
	for (size_t t = 0; t < array_size(tags); t++)
		close(out[t]);
	close(behind);
}

int main(void)
{
	struct zebra_ns *zns = zebra_ns_get();

	if (unshare(CLONE_NEWNET)) {
		printf("no network namespace: %s\n", strerror(errno));
		return 1;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	zprivs_preinit(&zserv_privs);
	zprivs_init(&zserv_privs);
	frr_pthread_init();
	zrouter.master = event_master_create("test");
	kernel_router_init();
	kernel_init(zns);
	port = link_make("port0", IFINDEX_INTERNAL, 0);
	check("the device gets its clsact", !ask(DPLANE_TC_OWN_CLSACT, NULL) && look_empty());
	test_single();
	test_vlans();
	test_vlans_together();
	test_frames();
	fflush(stdout);
	_exit(failed);
}
