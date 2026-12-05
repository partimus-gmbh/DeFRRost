// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the l2vpn evpn node of an instance of bgpd's
 * configuration API (bgp_evpn_cfg.h), called with facts only: no BGP
 * instance exists in this program. Every refusal of every rule with its
 * result and its exact text, the order of two refusals where a rule has
 * more than one, and an accepted case.
 */

#include <zebra.h>

#include "memory.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn_cfg.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define DAD	      "This command is only supported under the EVPN VRF\n"
#define INSTANCE      "This command is only supported under EVPN VRF\n"
#define UNDERLAY      "% Please configure MAC-VRF SoO in the EVPN underlay: VRF default\n"
#define FAMILY	      "% Only ipv4 or ipv6 address families are supported\n"
#define SUB_FAMILY    "% Only unicast and vpn SAFIs are supported\n"
#define GATEWAY_IP    "% gateway-ip overlay index is only supported for unicast SAFI\n"
#define SKIP_IMPORTED "% skip-evpn-imported is only supported for unicast SAFI\n"
#define PIP_VRF	      "This command is supported under L3VNI BGP EVPN VRF\n"
#define PIP_IP	      "% BGP EVPN PIP IP does not match\n"
#define PIP_MAC	      "% BGP EVPN PIP MAC does not match\n"

static int failed;
static struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

/* The rule gave the result want and exactly text. Ends the output. */
static void said(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
		 const char *text)
{
	const struct bgp_cfg_out_chunk *chunk;
	char got_text[1024] = "";
	bool ok;

	for (chunk = out.first; chunk; chunk = chunk->next)
		strlcat(got_text, chunk->text, sizeof(got_text));
	bgp_cfg_out_fini(&out);

	ok = got == want && !strcmp(got_text, text);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("result %d and '%s' where result %d and '%s' were due\n", got, got_text,
		       want, text);
		failed = 1;
	}
}

int main(int argc, char **argv)
{
	/* dup-addr-detection: EVPN on */
	said("dad: evpn off", bgp_evpn_dad_rule(false, &out), BGP_CFG_WARNED, DAD);
	said("dad: accepted", bgp_evpn_dad_rule(true, &out), BGP_CFG_OK, "");

	/* enable-resolve-overlay-index, ead-es-route-target: the EVPN instance */
	said("instance: not the evpn instance", bgp_evpn_instance_rule(false, &out),
	     BGP_CFG_WARNED, INSTANCE);
	said("instance: accepted", bgp_evpn_instance_rule(true, &out), BGP_CFG_OK, "");

	/* mac-vrf soo */
	said("soo set: no evpn instance",
	     bgp_evpn_macvrf_soo_set_rule(false, false, "VRF default", &out), BGP_CFG_WARNED, "");
	said("soo set: another instance",
	     bgp_evpn_macvrf_soo_set_rule(true, false, "VRF default", &out), BGP_CFG_REFUSED,
	     UNDERLAY);
	said("soo set: accepted", bgp_evpn_macvrf_soo_set_rule(true, true, "VRF default", &out),
	     BGP_CFG_OK, "");
	said("soo unset: no evpn instance", bgp_evpn_macvrf_soo_unset_rule(false, &out),
	     BGP_CFG_WARNED, "");
	said("soo unset: accepted", bgp_evpn_macvrf_soo_unset_rule(true, &out), BGP_CFG_OK, "");

	/* advertise <afi> <safi> */
	said("type5 set: afi before safi",
	     bgp_evpn_advertise_type5_set_rule(AFI_L2VPN, SAFI_MULTICAST, true, true, &out),
	     BGP_CFG_WARNED, FAMILY);
	said("type5 set: safi",
	     bgp_evpn_advertise_type5_set_rule(AFI_IP, SAFI_MULTICAST, true, true, &out),
	     BGP_CFG_WARNED, SUB_FAMILY);
	said("type5 set: gateway-ip before skip-evpn-imported with vpn",
	     bgp_evpn_advertise_type5_set_rule(AFI_IP, SAFI_MPLS_VPN, true, true, &out),
	     BGP_CFG_WARNED, GATEWAY_IP);
	said("type5 set: skip-evpn-imported with vpn",
	     bgp_evpn_advertise_type5_set_rule(AFI_IP6, SAFI_MPLS_VPN, false, true, &out),
	     BGP_CFG_WARNED, SKIP_IMPORTED);
	said("type5 set: vpn accepted",
	     bgp_evpn_advertise_type5_set_rule(AFI_IP, SAFI_MPLS_VPN, false, false, &out),
	     BGP_CFG_OK, "");
	said("type5 set: unicast with both accepted",
	     bgp_evpn_advertise_type5_set_rule(AFI_IP6, SAFI_UNICAST, true, true, &out),
	     BGP_CFG_OK, "");
	said("type5 unset: afi before safi",
	     bgp_evpn_advertise_type5_unset_rule(AFI_L2VPN, SAFI_MULTICAST, true, true, &out),
	     BGP_CFG_WARNED, FAMILY);
	said("type5 unset: safi",
	     bgp_evpn_advertise_type5_unset_rule(AFI_IP6, SAFI_MULTICAST, false, false, &out),
	     BGP_CFG_WARNED, SUB_FAMILY);
	said("type5 unset: skip-evpn-imported before gateway-ip with vpn",
	     bgp_evpn_advertise_type5_unset_rule(AFI_IP, SAFI_MPLS_VPN, true, true, &out),
	     BGP_CFG_WARNED, SKIP_IMPORTED);
	said("type5 unset: gateway-ip with vpn",
	     bgp_evpn_advertise_type5_unset_rule(AFI_IP, SAFI_MPLS_VPN, true, false, &out),
	     BGP_CFG_WARNED, GATEWAY_IP);
	said("type5 unset: unicast with both accepted",
	     bgp_evpn_advertise_type5_unset_rule(AFI_IP, SAFI_UNICAST, true, true, &out),
	     BGP_CFG_OK, "");

	/* advertise-pip */
	said("pip: not an l3vni vrf", bgp_evpn_advertise_pip_rule(false, &out), BGP_CFG_REFUSED,
	     PIP_VRF);
	said("pip: accepted", bgp_evpn_advertise_pip_rule(true, &out), BGP_CFG_OK, "");
	said("pip unset: ip before mac", bgp_evpn_advertise_pip_ip_unset_rule(true, true, &out),
	     BGP_CFG_REFUSED, PIP_IP);
	said("pip unset: mac", bgp_evpn_advertise_pip_ip_unset_rule(false, true, &out),
	     BGP_CFG_REFUSED, PIP_MAC);
	said("pip unset: accepted", bgp_evpn_advertise_pip_ip_unset_rule(false, false, &out),
	     BGP_CFG_OK, "");

	return failed;
}
