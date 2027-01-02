// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM-DM State Refresh prune indicator.
 *
 * RFC 3973 4.7.10: a State Refresh sent on an interface whose (S,G) state
 * is Pruned carries the Prune Indicator (P) bit, whether originated (4.5.2)
 * or forwarded (4.5.1). Which interfaces are Pruned, and that a State Refresh
 * holds the Prune there in force, is the record of the flow: test_pim_dm_flow.
 *
 * The rows run pim_staterefresh_originate(), or pim_staterefresh_recv() with
 * a flow that hands each State Refresh on, for an upstream interface and one
 * dense-mode downstream interface with one neighbor. pim_msg_send() is
 * stubbed to capture what would go on the wire, and the P bit is read from
 * the trailing State Refresh header.
 *
 * Each case runs in a child process so that a sanitizer abort fails only
 * that case.
 *
 * Copyright (C) 2026 Dave Seddon
 */
#include <zebra.h>

#include <sys/wait.h>

#include "printfrr.h"

#include "pimd/pim_state_refresh.c"

#include "tests/helpers/c/fork_alone.h"

/* pimd globals not linked into this test */
static struct pim_router test_router;
struct pim_router *router = &test_router;
const pim_addr qpim_all_pim_routers_addr;

/* Test topology, set up in main() */
static struct pim_instance test_pim;
static struct pim_upstream test_up;
static struct interface *up_ifp, *down_ifp;
static bool test_pruned;
static bool test_lost_assert;
static struct pim_ifchannel test_ch;

/* A State Refresh that the flow heard of */
static int heard_count;
static bool heard_p;

/* Messages "sent" on the downstream interface */
static int sent_count;
static uint8_t sent_msg[1000];
static int sent_size;

/* Stubs for pimd functions pim_state_refresh.c references */
void pim_dm_recv_refresh(struct interface *ifp, pim_addr from, pim_sgaddr *sg,
			 bool prune_indicator, const struct pim_staterefresh *arrived)
{
	struct pim_interface *pim_up = up_ifp->info;

	assert(ifp == up_ifp);
	assert(!pim_addr_cmp(from, pim_up->primary_address));
	assert(!pim_sgaddr_cmp(*sg, test_up.sg));
	heard_count++;
	heard_p = prune_indicator;
	pim_staterefresh_send(&test_up, arrived);
}

bool pim_dm_flow_pruned(const struct pim_upstream *up, int vif)
{
	return vif == 2 && test_pruned;
}

void pim_ifchannel_find(struct interface *ifp, pim_sgaddr *sg, struct pim_ifchannel **ch,
			struct pim_ifchannel **chrpt)
{
	*ch = ifp == down_ifp ? &test_ch : NULL;
	*chrpt = NULL;
}

int pim_macro_ch_lost_assert(const struct pim_ifchannel *ch)
{
	return test_lost_assert;
}

bool pim_is_group_filtered(struct pim_interface *pim_ifp, pim_addr *grp, pim_addr *src)
{
	return false;
}

int pim_msg_send(int fd, pim_addr src, pim_addr dst, uint8_t *pim_msg, int pim_msg_size,
		 struct interface *ifp)
{
	assert(ifp == down_ifp);
	assert(!pim_addr_cmp(dst, qpim_all_pim_routers_addr));
	assert(pim_msg_size > 0 && (size_t)pim_msg_size <= sizeof(sent_msg));
	memcpy(sent_msg, pim_msg, pim_msg_size);
	sent_size = pim_msg_size;
	sent_count++;
	return 0;
}

/* Test table */
enum kind { POSITIVE, NEGATIVE, BOUNDARY, CORNER };
static const char *const kind2str[] = { "positive", "negative", "boundary", "corner" };

enum path {
	SEND, /* pim_staterefresh_originate() */
	RECV, /* pim_staterefresh_recv(): forward */
};

/* Child exit codes, distinct from the sanitizers' error exit code (1). */
#define EXIT_MATCH    10
#define EXIT_MISMATCH 11

struct tcase {
	const char *description;
	enum kind kind;
	enum path path;
	bool pruned;	  /* a Prune is in force downstream */
	bool lost_assert; /* another router won the Assert downstream */
	uint8_t ttl;	  /* RECV: TTL of the received State Refresh */
	bool p_heard;	  /* RECV: its Prune Indicator */
	/* expected */
	bool sent; /* a State Refresh went out downstream */
	bool p;	   /* its Prune Indicator */
};

static const struct tcase tcases[] = {
	{ "originate: pruned interface sets P", POSITIVE, SEND, true, false, 0, false, true, true },
	{ "originate: forwarding interface clears P", NEGATIVE, SEND, false, false, 0, false, true,
	  false },
	{ "originate: interface that lost the assert is skipped", CORNER, SEND, true, true, 0,
	  false, false, false },
	{ "forward: pruned interface sets P", POSITIVE, RECV, true, false, 64, false, true, true },
	{ "forward: forwarding interface clears P", NEGATIVE, RECV, false, false, 64, true, true,
	  false },
	{ "forward: TTL 2 is forwarded with the prune state", BOUNDARY, RECV, true, false, 2, true,
	  true, true },
	{ "forward: TTL 1 is heard and not forwarded", BOUNDARY, RECV, true, false, 1, true, false,
	  false },
	{ "forward: TTL 0 is heard and not forwarded", CORNER, RECV, true, false, 0, true, false,
	  false },
	{ "forward: interface that lost the assert is skipped", CORNER, RECV, true, true, 64,
	  false, false, false },
};

/* The route to the source, and what the first router said. */
#define ROUTE_LEN      24
#define FIRST_ROUTER   "10.9.9.9"
#define FIRST_INTERVAL 30

/* header 4, group 8, source 6, and the family and type of the originator 2 */
#define ORIGINATOR_AT 20

/* RFC 3973 4.5.1: the originator and the interval go on, the mask is an own one */
static bool fields_right(const struct tcase *tc, const struct pim_staterefresh_header *hdr)
{
	struct pim_interface *pim_down = down_ifp->info;
	pim_addr originator = pim_down->primary_address;

	if (tc->path == RECV)
		inet_pton(AF_INET, FIRST_ROUTER, &originator);
	return !memcmp(sent_msg + ORIGINATOR_AT, &originator, sizeof(originator)) &&
	       hdr->masklen == ROUTE_LEN &&
	       hdr->Interval == (tc->path == RECV ? FIRST_INTERVAL : test_pim.staterefresh_time);
}

static int run_case(const struct tcase *tc)
{
	struct pim_staterefresh_header *hdr;
	int rc = EXIT_MATCH;

	test_pruned = tc->pruned;
	test_lost_assert = tc->lost_assert;

	if (tc->path == SEND) {
		pim_staterefresh_originate(&test_up);
	} else {
		/* The State Refresh as the upstream neighbor sends it */
		struct pim_interface *pim_up = up_ifp->info;
		uint8_t msg[1000];
		pim_addr first;
		int len;

		inet_pton(AF_INET, FIRST_ROUTER, &first);
		len = pim_staterefresh_build_msg(msg, sizeof(msg), up_ifp, test_up.sg.grp,
						 test_up.sg.src, first, 0, 0, 0, IPV4_MAX_BITLEN,
						 tc->ttl, tc->p_heard, false, true, 0,
						 FIRST_INTERVAL);
		pim_staterefresh_recv(up_ifp, pim_up->primary_address, msg + PIM_MSG_HEADER_LEN,
				      len - PIM_MSG_HEADER_LEN);
		if (heard_count != 1 || heard_p != tc->p_heard)
			rc = EXIT_MISMATCH;
	}

	if (sent_count) {
		/* The State Refresh header is the last 4 bytes */
		hdr = (struct pim_staterefresh_header *)(sent_msg + sent_size - sizeof(*hdr));
		printf("    sent %d, P %u, TTL %u\n", sent_count, hdr->p, hdr->ttl);
		if (!tc->sent || sent_count != 1 || hdr->p != tc->p)
			rc = EXIT_MISMATCH;
		if (tc->path == RECV && hdr->ttl != tc->ttl - 1)
			rc = EXIT_MISMATCH;
		if (!fields_right(tc, hdr)) {
			printf("    another originator, mask %u or interval %u\n", hdr->masklen,
			       hdr->Interval);
			rc = EXIT_MISMATCH;
		}
	} else {
		printf("    not sent\n");
		if (tc->sent)
			rc = EXIT_MISMATCH;
	}

	return rc;
}

static struct interface *test_if(const char *name, ifindex_t ifindex, const char *addr)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct pim_interface *pim_ifp = XCALLOC(MTYPE_TMP, sizeof(*pim_ifp));
	struct pim_neighbor *neighs = XCALLOC(MTYPE_TMP, 2 * sizeof(*neighs));

	if_set_index(ifp, ifindex);
	pim_ifp->pim = &test_pim;
	pim_ifp->pim_enable = true;
	pim_ifp->pim_mode = PIM_MODE_DENSE;
	pim_ifp->mroute_vif_index = ifindex;
	inet_pton(AF_INET, addr, &pim_ifp->primary_address);
	pim_ifp->pim_neighbor_list = list_new();
	listnode_add(pim_ifp->pim_neighbor_list, &neighs[0]);
	listnode_add(pim_ifp->pim_neighbor_list, &neighs[1]);
	ifp->info = pim_ifp;
	return ifp;
}

int main(int argc, char **argv)
{
	int failures = 0;

	vrf_init(NULL, NULL, NULL, NULL);

	up_ifp = test_if("up0", 1, "10.0.1.1");
	down_ifp = test_if("down0", 2, "10.0.2.1");

	test_pim.staterefresh_time = 60;
	test_pim.vrf = up_ifp->vrf;
	test_up.pim = &test_pim;
	inet_pton(AF_INET, "232.1.1.1", &test_up.sg.grp);
	inet_pton(AF_INET, "10.0.0.1", &test_up.sg.src);
	test_up.rpf.source_nexthop.interface = up_ifp;
	test_up.rpf.source_nexthop.mrib_prefix_len = ROUTE_LEN;

	printf("PIM-DM State Refresh prune indicator tests\n\n");

	for (size_t i = 0; i < array_size(tcases); i++) {
		const struct tcase *tc = &tcases[i];
		char why[96] = "";
		int status;
		pid_t pid;

		fflush(stdout);
		pid = fork_alone();
		if (pid == 0) {
			int rc = run_case(tc);

			fflush(stdout);
			_exit(rc);
		}

		waitpid(pid, &status, 0);
		if (WIFSIGNALED(status))
			snprintfrr(why, sizeof(why), " (crashed: signal %d)", WTERMSIG(status));
		else if (WEXITSTATUS(status) == EXIT_MISMATCH)
			snprintfrr(why, sizeof(why), " (expected %s%s)",
				   tc->sent ? "sent" : "not sent",
				   tc->sent ? (tc->p ? " with P" : " without P") : "");
		else if (WEXITSTATUS(status) != EXIT_MATCH)
			snprintfrr(why, sizeof(why), " (abnormal exit %d)", WEXITSTATUS(status));

		printf("[%-8s] %s ... %s%s\n", kind2str[tc->kind], tc->description,
		       why[0] ? "failed" : "OK", why);
		if (why[0])
			failures++;
	}

	printf("\n%d of %zu cases failed\n", failures, array_size(tcases));
	return failures ? 1 : 0;
}
