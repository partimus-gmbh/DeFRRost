// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra table Manager for routing table identifier management
 * Copyright (C) 2018 6WIND
 */

#ifndef _TABLE_MANAGER_H
#define _TABLE_MANAGER_H

#include <stdint.h>

#include "lib/linklist.h"
#include "frrevent.h"

#include "zebra/zserv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* routing table identifiers
 *
 */
/* Linux Systems
 */
#define RT_TABLE_ID_LOCAL   255
#define RT_TABLE_ID_MAIN    254
#define RT_TABLE_ID_DEFAULT 253
#define RT_TABLE_ID_COMPAT  252
#define RT_TABLE_ID_UNSPEC  0

/*
 * Table chunk struct
 * It belongs to the session that asked for it and goes back with the end of that, or
 * when the next session of the daemon with the same session id connects to the table
 * manager.
 */
struct table_manager_chunk {
	vrf_id_t vrf_id;
	/* the session that has it, NO_PROTO: nobody */
	struct zebra_sayer by;
	uint32_t session_id;
	uint32_t start; /* First table RT ID of the chunk */
	uint32_t end;   /* Last table RT ID of the chunk */
};

/*
 * Main table manager struct
 * Holds a linked list of table chunks.
 */
struct table_manager {
	struct list *lc_list;
	uint32_t start;
	uint32_t end;
};

void table_manager_enable(struct zebra_vrf *zvrf);
/* The client connects: what the sessions before it had is free, as if they had ended. */
void table_manager_connect(const struct zserv *client);
struct table_manager_chunk *assign_table_chunk(const struct zserv *client, uint32_t size,
					       struct zebra_vrf *zvrf);
int release_table_chunk(uint8_t proto, uint16_t instance, uint32_t start, uint32_t end,
			struct zebra_vrf *zvrf);
void table_manager_disable(struct zebra_vrf *zvrf);
void table_manager_range(bool add, struct zebra_vrf *zvrf, uint32_t start,
			 uint32_t end);

#ifdef __cplusplus
}
#endif

#endif /* _TABLE_MANAGER_H */
