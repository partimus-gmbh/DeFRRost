// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The configuration of RPKI in bgpd's rpki module: one setter per setting,
 * called by the classic commands and by the model (bgpd/bgp_rpki_model.c).
 * The RPKI of a VRF (struct rpki_vrf) is found by the name of its VRF,
 * NULL for the default VRF.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_RPKI_CFG_H
#define _FRR_BGP_RPKI_CFG_H

struct rpki_vrf;

/* The RPKI of the VRF vrfname (NULL: the default VRF), NULL where it has none. */
extern struct rpki_vrf *rpki_vrf_lookup(const char *vrfname);
/* The same, made where the VRF has none (the command rpki). */
extern struct rpki_vrf *rpki_vrf_get(const char *vrfname);
/* Every RPKI of a VRF, the first with at NULL. */
extern struct rpki_vrf *rpki_vrf_next(struct rpki_vrf *at);
/* The name of the VRF of rpki_vrf, NULL for the default VRF. */
extern const char *rpki_vrf_name(const struct rpki_vrf *rpki_vrf);

/* Stop the connection, delete every cache, the timers to their defaults (no rpki). */
extern void rpki_vrf_unset(struct rpki_vrf *rpki_vrf);

/* Whether the connection of rpki_vrf runs. */
extern bool rpki_vrf_running(const struct rpki_vrf *rpki_vrf);
/*
 * Start the connection, stopped first where it runs (rpki reset). false:
 * it does not run after (no cache, the VRF is not active, rtrlib failed).
 */
extern bool rpki_vrf_restart(struct rpki_vrf *rpki_vrf);

/*
 * The timers. A change is taken by the next start of the connection, a
 * connection that runs keeps the values it started with.
 */
#define RPKI_POLLING_PERIOD_DEFAULT  3600
#define RPKI_EXPIRE_INTERVAL_DEFAULT 7200
#define RPKI_RETRY_INTERVAL_DEFAULT  600

extern unsigned int rpki_polling_period_get(const struct rpki_vrf *rpki_vrf);
extern unsigned int rpki_expire_interval_get(const struct rpki_vrf *rpki_vrf);
extern unsigned int rpki_retry_interval_get(const struct rpki_vrf *rpki_vrf);
extern void rpki_polling_period_set(struct rpki_vrf *rpki_vrf, unsigned int seconds);
extern void rpki_retry_interval_set(struct rpki_vrf *rpki_vrf, unsigned int seconds);
/* false: refused, the expire interval is shorter than the polling period. */
extern bool rpki_expire_interval_set(struct rpki_vrf *rpki_vrf, unsigned int seconds);

/* A cache server: TCP where user is NULL, SSH otherwise. */
struct rpki_cache_cfg {
	uint8_t preference;
	const char *host;
	/* the TCP port as the command takes it, a number or a service */
	const char *port;
	/* source address, NULL: chosen by the kernel */
	const char *source;
	/* SSH: the user, the private key, the known hosts (NULL: not checked) */
	const char *user;
	const char *private_key;
	const char *known_hosts;
};

enum rpki_cache_result {
	RPKI_CACHE_OK,
	/* a cache of this preference exists */
	RPKI_CACHE_EXISTS,
	/* no cache of this preference */
	RPKI_CACHE_NOT_FOUND,
	/* SSH and rtrlib was built without it */
	RPKI_CACHE_NO_SSH,
	/* rtrlib refused */
	RPKI_CACHE_FAILED,
};

/*
 * Add the cache cfg: a connection that runs takes it at once, the first
 * cache of a VRF starts the connection.
 */
extern enum rpki_cache_result rpki_cache_add(struct rpki_vrf *rpki_vrf,
					     const struct rpki_cache_cfg *cfg);
/* Delete the cache of preference: the last one stops the connection. */
extern enum rpki_cache_result rpki_cache_del(struct rpki_vrf *rpki_vrf, uint8_t preference);
/* Whether rpki_vrf has the cache cfg, with all its settings. */
extern bool rpki_cache_same(const struct rpki_vrf *rpki_vrf, const struct rpki_cache_cfg *cfg);
/* Delete every cache whose preference keep does not keep. */
extern void rpki_cache_sweep(struct rpki_vrf *rpki_vrf,
			     bool (*keep)(uint8_t preference, void *arg), void *arg);

/* The model of RPKI (bgpd/bgp_rpki_model.c): registers its apply. */
extern void rpki_model_init(void);

#endif /* _FRR_BGP_RPKI_CFG_H */
