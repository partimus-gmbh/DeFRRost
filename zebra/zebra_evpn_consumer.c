// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The device of a tenant without an L3VNI, see zebra_evpn_consumer.h. */

#include <zebra.h>

#include "zebra/zebra_evpn_consumer.h"

static enum zevpn_word word_of(const struct zevpn_consumer_facts *f,
			       const struct zevpn_consumer_device *device)
{
	if (device->link_other_ns)
		return ZEVPN_PLACE_LINK_OTHER_NAMESPACE;
	return zevpn_endpoint_word(&f->endpoint, device->source_fact, &device->source,
				   device->udp_port_fact, device->udp_port);
}

/* The one device that fits. Else NULL, and word says why there is none */
static const struct zevpn_consumer_device *device_of(const struct zevpn_consumer_facts *f,
						     enum zevpn_word *word)
{
	const struct zevpn_consumer_device *one = NULL;

	for (unsigned int i = 0; i < f->n_devices; i++) {
		if (word_of(f, &f->devices[i]) != ZEVPN_PLACE_UP)
			continue;
		if (one) {
			/* also if only one of them is up: the other one can come up */
			*word = ZEVPN_PLACE_AMBIGUOUS;
			return NULL;
		}
		one = &f->devices[i];
	}
	if (!one)
		*word = f->n_devices == 1 ? word_of(f, f->devices) : ZEVPN_PLACE_NO_VXLAN_DEVICE;
	return one;
}

struct zevpn_consumer_stand zevpn_consumer_decide(const struct zevpn_consumer_facts *f)
{
	struct zevpn_consumer_stand now = { .vrf_id = f->vrf_id };
	const struct zevpn_consumer_device *device;

	if (!f->evpn)
		now.word = ZEVPN_PLACE_EVPN_DISABLED;
	else if (!f->transport)
		now.word = ZEVPN_PLACE_TRANSPORT_DISABLED;
	else if (f->vrf_id == VRF_UNKNOWN)
		now.word = ZEVPN_PLACE_NO_VRF;
	if (now.word != ZEVPN_PLACE_UP)
		return now;

	device = device_of(f, &now.word);
	if (!device)
		return now;
	if (!device->up) {
		now.word = ZEVPN_PLACE_VXLAN_DEVICE_DOWN;
		return now;
	}
	now.device = device->id;
	now.device_vrf = device->vrf_id;
	if (device->source_fact == ZEVPN_FACT_VALUE)
		now.source = device->source;
	now.mac = device->mac;
	return now;
}

struct zevpn_consumer_moves zevpn_consumer_moves(const struct zevpn_consumer_stand *held,
						 const struct zevpn_consumer_stand *now)
{
	const bool was = held->word == ZEVPN_PLACE_UP, is = now->word == ZEVPN_PLACE_UP;
	const bool device = held->device.ifindex != now->device.ifindex ||
			    held->device.incarnation != now->device.incarnation;
	const bool vrf = held->vrf_id != now->vrf_id;
	struct zevpn_consumer_moves m = {};

	m.release = was && (device || vrf);
	m.forget = vrf && held->vrf_id != VRF_UNKNOWN;
	m.settle = vrf && now->vrf_id != VRF_UNKNOWN;
	m.hold = is && (device || vrf);
	m.write = is && !m.hold && memcmp(&held->mac, &now->mac, ETH_ALEN);
	/* a word is a reason in a show, but for that the routes are the same */
	m.look = vrf || device || held->device_vrf != now->device_vrf ||
		 !ipaddr_is_same(&held->source, &now->source);
	return m;
}
