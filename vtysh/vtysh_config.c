// SPDX-License-Identifier: GPL-2.0-or-later
/* Configuration generator.
 * Copyright (C) 2000 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <sys/wait.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "model_driven.h"
#include "typesafe.h"

#include "vtysh/vtysh.h"
#include "vtysh/vtysh_deliver.h"
#include "vtysh/vtysh_load.h"
#include "vtysh/vtysh_user.h"
#include "config_load.h"

DEFINE_MGROUP(MVTYSH, "vtysh");
DEFINE_MTYPE_STATIC(MVTYSH, VTYSH_CONFIG, "Vtysh configuration");
DEFINE_MTYPE_STATIC(MVTYSH, VTYSH_CONFIG_LINE, "Vtysh configuration line");

vector configvec;

PREDECL_LIST(config_master);
PREDECL_HASH(config_master_hash);

struct config {
	/* Configuration node name. */
	char *name;

	/* Configuration string line. */
	struct list *line;

	/* Configuration can be nested. */
	struct config *parent;
	vector nested;

	/* Exit command. */
	char *exit;

	/* Index of this config. */
	uint32_t index;

	/* Node entry for the typed Red-black tree */
	struct config_master_item rbt_item;
	struct config_master_hash_item hash_item;
};

struct list *config_top;

static int line_cmp(char *c1, char *c2)
{
	return strcmp(c1, c2);
}

static void line_del(char *line)
{
	XFREE(MTYPE_VTYSH_CONFIG_LINE, line);
}

static struct config *config_new(void)
{
	struct config *config;
	config = XCALLOC(MTYPE_VTYSH_CONFIG, sizeof(struct config));
	return config;
}

static void config_del(struct config *config)
{
	vector_free(config->nested);
	list_delete(&config->line);
	if (config->exit)
		XFREE(MTYPE_VTYSH_CONFIG_LINE, config->exit);
	XFREE(MTYPE_VTYSH_CONFIG_LINE, config->name);
	XFREE(MTYPE_VTYSH_CONFIG, config);
}

static int config_cmp(const struct config *c1, const struct config *c2)
{
	return strcmp(c1->name, c2->name);
}

static uint32_t config_hash(const struct config *c)
{
	return string_hash_make(c->name);
}

DECLARE_LIST(config_master, struct config, rbt_item);
DECLARE_HASH(config_master_hash, struct config, hash_item, config_cmp,
	     config_hash);

/*
 * The config_master_head is a list for order of receipt
 * The hash is for quick lookup under this NODE
 */
struct configuration {
	struct config_master_head master;
	struct config_master_hash_head hash_master;
};

static struct config *config_get_vec(vector vec, int index, const char *line)
{
	struct config *config, *config_loop;
	struct configuration *configuration;
	struct config lookup;

	config = config_loop = NULL;

	configuration = vector_lookup_ensure(vec, index);

	if (!configuration) {
		configuration = XMALLOC(MTYPE_VTYSH_CONFIG,
					sizeof(struct configuration));
		config_master_init(&configuration->master);
		config_master_hash_init(&configuration->hash_master);
		vector_set_index(vec, index, configuration);
	}

	lookup.name = (char *)line;
	config = config_master_hash_find(&configuration->hash_master, &lookup);

	if (!config) {
		config = config_new();
		config->line = list_new();
		config->line->del = (void (*)(void *))line_del;
		config->line->cmp = (int (*)(void *, void *))line_cmp;
		config->name = XSTRDUP(MTYPE_VTYSH_CONFIG_LINE, line);
		config->exit = NULL;
		config->index = index;
		config->nested = vector_init(1);
		config_master_add_tail(&configuration->master, config);
		config_master_hash_add(&configuration->hash_master, config);
	}
	return config;
}

static struct config *config_get(int index, const char *line)
{
	return config_get_vec(configvec, index, line);
}

void config_add_line(struct list *config, const char *line)
{
	listnode_add(config, XSTRDUP(MTYPE_VTYSH_CONFIG_LINE, line));
}

static void config_add_line_uniq(struct list *config, const char *line)
{
	struct listnode *node, *nnode;
	char *pnt;

	for (ALL_LIST_ELEMENTS(config, node, nnode, pnt)) {
		if (strcmp(pnt, line) == 0)
			return;
	}
	listnode_add_sort(config, XSTRDUP(MTYPE_VTYSH_CONFIG_LINE, line));
}

/*
 * Add a line that should only be shown once, and always show at the end of the
 * config block.
 *
 * If the line already exists, it will be moved to the end of the block. If it
 * does not exist, it will be added at the end of the block.
 *
 * Note that this only makes sense when there is just one such line that should
 * show up at the very end of a config block. Furthermore, if the same block
 * can show up from multiple daemons, all of them must make sure to print the
 * line at the end of their config, otherwise the line will show at the end of
 * the config for the last daemon that printed it.
 *
 * Here is a motivating example with the 'exit-vrf' command. Suppose we receive
 * a config from Zebra like so:
 *
 * vrf BLUE
 *    ip route A
 *    ip route B
 *    exit-vrf
 *
 * Then suppose we later receive this config from PIM:
 *
 * vrf BLUE
 *    ip msdp mesh-group MyGroup member 1.2.3.4
 *    exit-vrf
 *
 * Then we will combine them into one config block like so:
 *
 * vrf BLUE
 *    ip route A
 *    ip route B
 *    ip msdp mesh-group MyGroup member 1.2.3.4
 *    exit-vrf
 *
 * Because PIM also sent us an 'exit-vrf', we noticed that we already had one
 * under the 'vrf BLUE' config block and so we moved it to the end of the
 * config block again. If PIM had neglected to send us 'exit-vrf', the result
 * would be this:
 *
 * vrf BLUE
 *    ip route A
 *    ip route B
 *    exit-vrf
 *    ip msdp mesh-group MyGroup member 1.2.3.4
 *
 * Therefore, daemons that share config blocks must take care to consistently
 * print the same block terminators.
 *
 * Ideally this would be solved by adding a string to struct config that is
 * always printed at the end when dumping a config. However, this would only
 * work when the user is using integrated config. In the non-integrated config
 * case, daemons are responsible for writing their own config files, and so the
 * must be able to print these blocks correctly independently of vtysh, which
 * means they are the ones that need to handle printing the block terminators
 * and VTYSH needs to be smart enough to combine them properly.
 *
 * ---
 *
 * config
 *    The config to add the line to
 *
 * line
 *    The line to add to the end of the config
 */
static void config_add_line_uniq_end(struct list *config, const char *line)
{
	struct listnode *node;
	char *pnt;

	for (ALL_LIST_ELEMENTS_RO(config, node, pnt)) {
		if (strcmp(pnt, line) == 0)
			break;
	}

	if (!node)
		config_add_line(config, line);
	else
		listnode_move_to_tail(config, node);
}

static void config_add_line_head(struct list *config, const char *line)
{
	listnode_add_head(config, XSTRDUP(MTYPE_VTYSH_CONFIG_LINE, line));
}

/* The YANG section a daemon (mgmtd) wrote after its text configuration. */
static bool yang_section_capture;
static char *yang_section;
static size_t yang_section_len;

static void yang_section_add(const char *line)
{
	size_t len = strlen(line);

	yang_section = XREALLOC(MTYPE_VTYSH_CONFIG_LINE, yang_section, yang_section_len + len + 2);
	memcpy(yang_section + yang_section_len, line, len);
	yang_section_len += len;
	yang_section[yang_section_len++] = '\n';
	yang_section[yang_section_len] = '\0';
}

void vtysh_config_yang_section_done(void)
{
	yang_section_capture = false;
}

void vtysh_config_dump_yang_section(void)
{
	if (!yang_section)
		return;
	vty_out(gvty, "%s\n%s", YANG_CONFIG_SECTION_DIVIDER, yang_section);
	XFREE(MTYPE_VTYSH_CONFIG_LINE, yang_section);
	yang_section_len = 0;
}

/* Drop what the daemons gave without writing it anywhere. */
void vtysh_config_discard(void)
{
	FILE *of = gvty->of, *of_saved = gvty->of_saved;

	gvty->of = NULL;
	gvty->of_saved = NULL;
	vtysh_config_dump();
	vtysh_config_dump_yang_section();
	gvty->of = of;
	gvty->of_saved = of_saved;
}

void vtysh_config_parse_line(void *arg, const char *line)
{
	char c;
	static struct config *config = NULL;

	if (!line)
		return;

	if (yang_section_capture) {
		yang_section_add(line);
		return;
	}
	if (yang_config_section_is_divider(line, NULL)) {
		XFREE(MTYPE_VTYSH_CONFIG_LINE, yang_section);
		yang_section_len = 0;
		yang_section_capture = true;
		return;
	}

	c = line[0];

	if (c == '\0')
		return;

	switch (c) {
	/* Suppress exclamation points ! and commented lines. The !s are
	 * generated
	 * dynamically in vtysh_config_dump() */
	case '!':
	case '#':
		break;
	case ' ':
		/* Store line to current configuration. */
		if (config) {
			if (strncmp(line, " link-params", strlen(" link-params")) == 0) {
				config_add_line(config->line, line);
				config->index = LINK_PARAMS_NODE;
			} else if (strncmp(line, " ip multicast boundary",
					   strlen(" ip multicast boundary")) == 0) {
				config_add_line_uniq_end(config->line, line);
			} else if (strncmp(line, " ip igmp query-interval",
					   strlen(" ip igmp query-interval")) == 0) {
				config_add_line_uniq_end(config->line, line);
			} else if (config->index == LINK_PARAMS_NODE &&
				   strncmp(line, " exit-link-params", strlen(" exit")) == 0) {
				config_add_line(config->line, line);
				config->index = INTERFACE_NODE;
			} else if (!strncmp(line, " vrrp", strlen(" vrrp")) ||
				   !strncmp(line, " no vrrp", strlen(" no vrrp"))) {
				config_add_line(config->line, line);
			} else if (!strncmp(line, " ip mroute", strlen(" ip mroute"))) {
				config_add_line_uniq_end(config->line, line);
			} else if (config->index == INTERFACE_NODE || config->index == VTY_NODE)
				config_add_line_uniq(config->line, line);
			else if (config->index == NH_GROUP_NODE) {
				if (strncmp(line, " resilient",
					    strlen(" resilient")) == 0)
					config_add_line_head(config->line,
							     line);
				else
					config_add_line_uniq_end(config->line,
								 line);
			} else
				config_add_line(config->line, line);
		} else
			config_add_line(config_top, line);
		break;
	default:
		if (strncmp(line, "exit", strlen("exit")) == 0) {
			if (config) {
				if (config->exit)
					XFREE(MTYPE_VTYSH_CONFIG_LINE,
					      config->exit);
				config->exit =
					XSTRDUP(MTYPE_VTYSH_CONFIG_LINE, line);
			}
		} else if (strncmp(line, "interface", strlen("interface")) == 0)
			config = config_get(INTERFACE_NODE, line);
		else if (strncmp(line, "vrf", strlen("vrf")) == 0)
			config = config_get(VRF_NODE, line);
		else if (strncmp(line, "nexthop-group", strlen("nexthop-group"))
			 == 0)
			config = config_get(NH_GROUP_NODE, line);
		else if (strncmp(line, "router-id", strlen("router-id")) == 0)
			config = config_get(ZEBRA_NODE, line);
		else if (strncmp(line, "router ospf", strlen("router ospf"))
			 == 0)
			config = config_get(OSPF_NODE, line);
		else if (strncmp(line, "router ospf6", strlen("router ospf6"))
			 == 0)
			config = config_get(OSPF6_NODE, line);
		else if (strncmp(line, "mpls ldp", strlen("mpls ldp")) == 0)
			config = config_get(LDP_NODE, line);
		else if (strncmp(line, "l2vpn", strlen("l2vpn")) == 0)
			config = config_get(LDP_L2VPN_NODE, line);
		else if (strncmp(line, "router isis", strlen("router isis"))
			 == 0)
			config = config_get(ISIS_NODE, line);
		else if (strncmp(line, "router openfabric", strlen("router openfabric"))
			 == 0)
			config = config_get(OPENFABRIC_NODE, line);
		else if (strncmp(line, "affinity-map",
				 strlen("affinity-map")) == 0)
			config = config_get(AFFMAP_NODE, line);
		else if (strncmp(line, "pbr-map", strlen("pbr-map")) == 0)
			config = config_get(PBRMAP_NODE, line);
		else if (strncmp(line, "ip route", strlen("ip route")) == 0)
			config = config_get(IP_NODE, line);
		else if (strncmp(line, "ipv6 route", strlen("ipv6 route")) == 0)
			config = config_get(IP_NODE, line);
		else if (strncmp(line, "line", strlen("line")) == 0)
			config = config_get(VTY_NODE, line);
		else if (strncmp(line, "debug vrf", strlen("debug vrf")) == 0)
			config = config_get(VRF_DEBUG_NODE, line);
		else if (strncmp(line, "debug route-map",
				 strlen("debug route-map"))
			 == 0)
			config = config_get(RMAP_DEBUG_NODE, line);
		else if (strncmp(line, "debug resolver",
				 strlen("debug resolver")) == 0)
			config = config_get(RESOLVER_DEBUG_NODE, line);
		else if (strncmp(line, "debug", strlen("debug")) == 0)
			config = config_get(DEBUG_NODE, line);
		else if (strncmp(line, "password", strlen("password")) == 0
			 || strncmp(line, "enable password",
				    strlen("enable password"))
				    == 0)
			config = config_get(AAA_NODE, line);
		else if (strncmp(line, "ip protocol", strlen("ip protocol"))
			 == 0)
			config = config_get(PROTOCOL_NODE, line);
		else if (strncmp(line, "ipv6 protocol", strlen("ipv6 protocol"))
			 == 0)
			config = config_get(PROTOCOL_NODE, line);
		else if (strncmp(line, "ip nht", strlen("ip nht")) == 0)
			config = config_get(PROTOCOL_NODE, line);
		else if (strncmp(line, "ipv6 nht", strlen("ipv6 nht")) == 0)
			config = config_get(PROTOCOL_NODE, line);
		else if (strncmp(line, "mpls", strlen("mpls")) == 0)
			config = config_get(MPLS_NODE, line);
		else if (strncmp(line, "segment-routing",
				 strlen("segment-routing"))
			 == 0)
			config = config_get(SEGMENT_ROUTING_NODE, line);
		else if (strncmp(line, "router pim", strlen("router pim")) == 0)
			config = config_get(PIM_NODE, line);
		else if (strncmp(line, "router pim6", strlen("router pim6")) ==
			 0)
			config = config_get(PIM6_NODE, line);
		else {
			if (strncmp(line, "log", strlen("log")) == 0 ||
			    strncmp(line, "allow-reserved-ranges",
				    strlen("allow-reserved-ranges")) == 0 ||
			    strncmp(line, "agentx", strlen("agentx")) == 0 ||
			    strncmp(line, "no log", strlen("no log")) == 0 ||
			    strncmp(line, "service ", strlen("service ")) == 0 ||
			    strncmp(line, "no service ", strlen("no service ")) == 0)
				config_add_line_uniq(config_top, line);
			else
				config_add_line(config_top, line);
			config = NULL;
		}
		break;
	}
}

/* Macro to check delimiter is needed between each configuration line
 * or not. */
#define NO_DELIMITER(I)                                                                           \
	((I) == AFFMAP_NODE || (I) == IP_NODE || (I) == DEBUG_NODE || (I) == AAA_NODE ||          \
	 (I) == VRF_DEBUG_NODE || (I) == RMAP_DEBUG_NODE || (I) == RESOLVER_DEBUG_NODE ||         \
	 (I) == MPLS_NODE)

static void configvec_dump(vector vec, bool nested)
{
	struct listnode *mnode, *mnnode;
	struct config *config;
	struct configuration *configuration;
	char *line;
	unsigned int i;

	for (i = 0; i < vector_active(vec); i++)
		if ((configuration = vector_slot(vec, i)) != NULL) {
			while ((config = config_master_pop(
					&configuration->master))) {
				config_master_hash_del(
					&configuration->hash_master, config);
				/* Don't print empty sections for interface.
				 * Route maps on the
				 * other hand could have a legitimate empty
				 * section at the end.
				 * VRF is handled in the backend, we could have
				 * "configured" VRFs with static routes which
				 * are not under the VRF node.
				 */
				if (config->index == INTERFACE_NODE
				    && list_isempty(config->line)) {
					config_del(config);
					continue;
				}

				vty_out(gvty, "%s\n", config->name);

				for (ALL_LIST_ELEMENTS(config->line, mnode,
						       mnnode, line))
					vty_out(gvty, "%s\n", line);

				configvec_dump(config->nested, true);

				if (config->exit)
					vty_out(gvty, "%s\n", config->exit);

				if (!NO_DELIMITER(i))
					vty_out(gvty, "!\n");

				config_del(config);
			}
			config_master_fini(&configuration->master);
			config_master_hash_fini(&configuration->hash_master);
			XFREE(MTYPE_VTYSH_CONFIG, configuration);
			vector_slot(vec, i) = NULL;
			if (!nested && NO_DELIMITER(i))
				vty_out(gvty, "!\n");
		}
}

void vtysh_config_dump(void)
{
	struct listnode *node, *nnode;
	char *line;

	for (ALL_LIST_ELEMENTS(config_top, node, nnode, line))
		vty_out(gvty, "%s\n", line);

	list_delete_all_node(config_top);

	vty_out(gvty, "!\n");

	configvec_dump(configvec, false);
}

/*
 * A strict JSON (RFC 8259) syntax check: no comments, no single quotes, no
 * trailing commas, which json-c accepts. Each json_*() takes p at the start
 * of its token and returns the position after it, NULL on a syntax error.
 */
#define JSON_MAX_DEPTH 512

static const char *json_value(const char *p, int depth);

static const char *json_ws(const char *p)
{
	while (yang_config_json_ws(*p))
		p++;
	return p;
}

/* The length of the UTF-8 sequence at p, 0 when it is none (RFC 3629) */
static size_t utf8_len(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	unsigned int cp;
	size_t len;

	if (p[0] < 0x80)
		return 1;
	if (p[0] >= 0xc2 && p[0] <= 0xdf)
		len = 2, cp = p[0] & 0x1f;
	else if (p[0] >= 0xe0 && p[0] <= 0xef)
		len = 3, cp = p[0] & 0x0f;
	else if (p[0] >= 0xf0 && p[0] <= 0xf4)
		len = 4, cp = p[0] & 0x07;
	else
		return 0;
	for (size_t i = 1; i < len; i++) {
		if ((p[i] & 0xc0) != 0x80)
			return 0;
		cp = (cp << 6) | (p[i] & 0x3f);
	}
	if ((len == 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) ||
	    (len == 4 && (cp < 0x10000 || cp > 0x10ffff)))
		return 0;
	return len;
}

static const char *json_string(const char *p)
{
	size_t len;

	if (*p++ != '"')
		return NULL;
	for (; *p != '"'; p++) {
		if ((unsigned char)*p < 0x20)
			return NULL;
		if ((unsigned char)*p >= 0x80) {
			len = utf8_len(p);
			if (!len)
				return NULL;
			p += len - 1;
			continue;
		}
		if (*p != '\\')
			continue;
		p++;
		if (*p == 'u') {
			for (int i = 1; i <= 4; i++)
				if (!isxdigit((unsigned char)p[i]))
					return NULL;
			p += 4;
		} else if (!*p || !strchr("\"\\/bfnrt", *p)) {
			return NULL;
		}
	}
	return p + 1;
}

static const char *json_number(const char *p)
{
	if (*p == '-')
		p++;
	if (*p == '0')
		p++;
	else if (isdigit((unsigned char)*p))
		while (isdigit((unsigned char)*p))
			p++;
	else
		return NULL;
	if (*p == '.') {
		if (!isdigit((unsigned char)*++p))
			return NULL;
		while (isdigit((unsigned char)*p))
			p++;
	}
	if (*p == 'e' || *p == 'E') {
		p++;
		if (*p == '+' || *p == '-')
			p++;
		if (!isdigit((unsigned char)*p))
			return NULL;
		while (isdigit((unsigned char)*p))
			p++;
	}
	return p;
}

/* an object ('{') or an array ('['): members separated by commas */
static const char *json_container(const char *p, int depth)
{
	char close = *p == '{' ? '}' : ']';
	bool object = *p == '{';

	if (depth > JSON_MAX_DEPTH)
		return NULL;
	p = json_ws(p + 1);
	if (*p == close)
		return p + 1;
	for (;;) {
		if (object) {
			p = json_string(p);
			if (!p)
				return NULL;
			p = json_ws(p);
			if (*p++ != ':')
				return NULL;
		}
		p = json_value(p, depth + 1);
		if (!p)
			return NULL;
		if (*p == close)
			return p + 1;
		if (*p != ',')
			return NULL;
		p = json_ws(p + 1);
	}
}

/* a value with the whitespace around it */
static const char *json_value(const char *p, int depth)
{
	p = json_ws(p);
	if (*p == '{' || *p == '[')
		p = json_container(p, depth);
	else if (*p == '"')
		p = json_string(p);
	else if (!strncmp(p, "true", 4))
		p += 4;
	else if (!strncmp(p, "false", 5))
		p += 5;
	else if (!strncmp(p, "null", 4))
		p += 4;
	else
		p = json_number(p);
	return p ? json_ws(p) : NULL;
}

/* A dry run checks that the YANG section is one JSON object in strict JSON
 * syntax and nothing after it, or empty. Whether it fits the schema and
 * validates against the text part only mgmtd can tell.
 */
static int vtysh_yang_section_check(FILE *confp)
{
	char *data;
	const char *p;
	size_t len;
	int ret = CMD_SUCCESS;

	data = yang_config_read(confp, &len);
	if (!data) {
		fprintf(stderr, "%% Could not read the YANG section: %s\n", safe_strerror(errno));
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* every byte counts: a NUL would end the section early for a C string */
	p = json_ws(data);
	if (memchr(data, '\0', len) || (*p && (*p != '{' || !(p = json_value(p, 0)) || *p))) {
		fprintf(stderr, "%% The YANG section is not one JSON object\n");
		ret = CMD_WARNING_CONFIG_FAILED;
	}
	XFREE(MTYPE_TMP, data);
	return ret;
}

/*
 * Whether this vtysh delivers the YANG section of a file it loads: the vtysh
 * that talks to mgmtd for the load, mgmtd is not left out of it.
 */
static bool yang_section_owner(void)
{
	return !((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD);
}

void vtysh_config_scope(const char *daemon)
{
	/* the other daemons are another vtysh's, or not this one's to reach */
	if (!daemon)
		return;
	for (unsigned int i = 0; i < vtysh_client_count; i++)
		if (strcmp(vtysh_client[i].name, daemon))
			vtysh_deliver_unreachable |= vtysh_client[i].flag;
}

/* Read up configuration file from file_name. replace_section: the startup
 * load (vtysh -b). Its YANG section replaces the model-driven configuration
 * even when its divider does not ask for that, and the file is the complete
 * configuration: once all of it applied, the load says so to mgmtd.
 */
/*
 * The input of a load, read once before vtysh forks: every vtysh reads
 * the same bytes, also from a pipe, and nothing is sent of a file that
 * could not be read whole.
 */
struct vtysh_input {
	char *data;
	size_t len;
};

/*
 * The YANG section into the capture of mgmtd's share: its divider is line
 * section of the input, confp the input's stream at the section's start.
 */
static void vtysh_read_capture_section(struct vtysh_load_capture *capture,
				       const struct vtysh_input *in, FILE *confp, int section,
				       const char *divider)
{
	long off = ftell(confp);

	if (off < 0 || (size_t)off > in->len) {
		vtysh_load_capture_incomplete(capture);
		return;
	}
	vtysh_load_capture_file_section(capture, section, divider, in->data + off, in->len - off);
}

/*
 * The load of a file in lvty, between vtysh_load_begin() and
 * vtysh_load_finish(). A load that stopped returns early: nothing more of
 * it goes out, neither the end marker (it asks for the commit) nor end.
 */
static int vtysh_read_load(struct vty *lvty, const struct vtysh_input *in, FILE *confp,
			   struct vtysh_load_capture *capture, bool dry_run, const char *path,
			   bool replace_section)
{
	int ret, saved_ret = CMD_SUCCESS;
	int section;
	bool replace;
	bool text_committed = true;
	unsigned int tries = 0;

	vtysh_execute_no_pager("enable");
	/*
	 * A daemon that waits for its first configuration from mgmtd gets it
	 * before the lock below: under the lock mgmtd could not send it, and the
	 * lines of the load for that daemon would wait for it (lib/vty.c).
	 */
	if (!dry_run)
		vtysh_execute_no_pager("XFRR_await_configuration");
	/*
	 * When reading the config, we need to wait until the lock is acquired,
	 * at most VTYSH_LOAD_BUSY_BOUND times: mgmtd names the holder. If we
	 * ignore the failure and continue without the lock, the config will be
	 * fully ignored. A configure that failed otherwise, or lost a daemon,
	 * entered nobody: nothing of the file is sent.
	 */
	for (;;) {
		ret = vtysh_load_stopped() ? CMD_WARNING_CONFIG_FAILED
					   : vtysh_execute_no_pager("conf term file-lock");
		if (ret == CMD_SUCCESS ||
		    !vtysh_configure_again(ret, vtysh_load_stopped(), ++tries))
			break;
		usleep(VTYSH_LOAD_BUSY_RETRY_MS * 1000);
	}
	if (ret != CMD_SUCCESS || vtysh_load_stopped()) {
		fprintf(stderr,
			"%% The configuration of %s did not begin, nothing of it is sent\n", path);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (!dry_run)
		vtysh_execute_no_pager("XFRR_start_configuration");

	/* Execute configuration file. */
	ret = vtysh_config_from_file(lvty, confp, capture, &section, &replace);
	if (ret != CMD_SUCCESS)
		saved_ret = ret;
	if (vtysh_load_stopped())
		return CMD_WARNING_CONFIG_FAILED;
	if (capture && section)
		vtysh_read_capture_section(capture, in, confp, section, lvty->buf);

	/*
	 * The end marker commits what waits of the text part, and fails when
	 * a commit of it failed, this one or an earlier batch of the load. A
	 * line that failed on its own (an unknown command, a line a daemon
	 * refused at once) does not fail the commit.
	 */
	if (!dry_run) {
		ret = vtysh_execute_no_pager("XFRR_end_configuration");
		if (ret != CMD_SUCCESS) {
			saved_ret = ret;
			text_committed = false;
		}
	}
	if (vtysh_load_stopped())
		return CMD_WARNING_CONFIG_FAILED;

	/*
	 * The YANG section is a commit of its own after the text part, so a
	 * section mgmtd refuses leaves the text part in place. It goes before
	 * "end", under the lock the file took: released between the two parts,
	 * running could be taken by another writer, such as the initial
	 * configuration of a backend that registered meanwhile, and the
	 * section would be refused. A text part whose commit failed ends the
	 * load: its section is not sent, half a file would take effect. It is
	 * saved next to the file as a refused one.
	 */
	if (section) {
		ret = CMD_SUCCESS;
		if (dry_run)
			ret = vtysh_yang_section_check(confp);
		else if (yang_section_owner() && !text_committed)
			ret = vtysh_yang_section_withhold(confp, path, replace);
		else if (yang_section_owner())
			ret = vtysh_yang_section_load(confp, path, replace,
						      replace || replace_section);
		if (ret != CMD_SUCCESS)
			saved_ret = ret;
	}
	if (vtysh_load_stopped())
		return CMD_WARNING_CONFIG_FAILED;

	/*
	 * Only this word makes mgmtd's running whole (mgmtd/mgmt_startup.h): a
	 * file vtysh failed on, also on its own side (a line it does not know,
	 * a read error, a read that stopped early), never sends it. Under the
	 * lock of the load, right before "end": mgmtd takes it only from the
	 * command before the end of the session.
	 */
	if (!dry_run && replace_section && yang_section_owner() && saved_ret == CMD_SUCCESS)
		saved_ret = vtysh_load_complete();

	/* the end of the configuration fails the load when a daemon is lost at it */
	ret = vtysh_execute_no_pager("end");
	if (ret != CMD_SUCCESS && saved_ret == CMD_SUCCESS)
		saved_ret = ret;
	if (vtysh_load_stopped())
		return CMD_WARNING_CONFIG_FAILED;
	vtysh_execute_no_pager("disable");
	return saved_ret;
}

/*
 * Whether this vtysh captures mgmtd's share of the load: it has mgmtd in
 * its load (the one without a fork, or mgmtd's forked child), mgmtd is
 * connected, and it is no dry run.
 */
static bool vtysh_read_captures(bool dry_run)
{
	if (dry_run || !yang_section_owner())
		return false;
	for (unsigned int i = 0; i < vtysh_client_count; i++)
		if (vtysh_client[i].flag == VTYSH_MGMTD)
			return vtysh_client[i].fd >= 0;
	return false;
}

static int vtysh_read_file(const struct vtysh_input *in, FILE *confp, bool dry_run,
			   const char *path, bool replace_section)
{
	struct vty *lvty;
	int ret;
	bool captures = vtysh_read_captures(dry_run);
	struct vtysh_load_capture capture;

	/*
	 * mgmtd's share of the file is captured into the payload of a load
	 * request (vtysh/vtysh_load.h). The request is not sent: mgmtd takes
	 * its lines as they are delivered.
	 */
	vtysh_load_capture_init(&capture);

	lvty = vty_new();
	lvty->wfd = STDERR_FILENO;
	lvty->type = VTY_TERM;
	lvty->node = CONFIG_NODE;

	vtysh_load_begin();
	ret = vtysh_read_load(lvty, in, confp, captures ? &capture : NULL, dry_run, path,
			      replace_section);
	/*
	 * a load that stopped fails, leaves no daemon holding state of it and
	 * no capture that looks complete
	 */
	if (vtysh_load_stopped()) {
		ret = CMD_WARNING_CONFIG_FAILED;
		vtysh_load_capture_incomplete(&capture);
	}
	vtysh_load_finish();

	vty_close(lvty);
	vtysh_load_capture_free(&capture);

	return ret;
}

/* CMD_SUCCESS, CMD_ERR_NO_FILE when the file does not open, else CMD_WARNING_CONFIG_FAILED */
static int vtysh_input_read(const char *path, struct vtysh_input *in)
{
	size_t cap = 4096, n;
	FILE *fp;

	in->len = 0;
	fp = fopen(path, "r");
	if (fp == NULL) {
		fprintf(stderr, "%% Can't open configuration file %s due to '%s'.\n", path,
			safe_strerror(errno));
		return CMD_ERR_NO_FILE;
	}
	in->data = XMALLOC(MTYPE_TMP, cap);
	while ((n = fread(in->data + in->len, 1, cap - in->len, fp)) > 0) {
		in->len += n;
		if (in->len == cap) {
			cap *= 2;
			in->data = XREALLOC(MTYPE_TMP, in->data, cap);
		}
	}
	if (ferror(fp)) {
		fprintf(stderr, "%% Could not read the configuration file %s: %s\n", path,
			safe_strerror(errno));
		fclose(fp);
		XFREE(MTYPE_TMP, in->data);
		return CMD_WARNING_CONFIG_FAILED;
	}
	fclose(fp);
	return CMD_SUCCESS;
}

/* A stream over the input; an empty one has no bytes to give fmemopen(). */
static FILE *vtysh_input_open(const struct vtysh_input *in)
{
	if (!in->len)
		return fopen("/dev/null", "r");
	return fmemopen(in->data, in->len, "r");
}

/*
 * mgmtd does not run: a file with a YANG section fails, the section is
 * saved next to the file (vtysh_yang_section_load()).
 */
static int vtysh_yang_section_undeliverable(const char *path, const struct vtysh_input *in)
{
	char buf[VTY_BUFSIZ];
	int ret = CMD_SUCCESS;
	bool found = false;
	bool replace;
	FILE *fp;

	fp = vtysh_input_open(in);
	if (!fp)
		return CMD_SUCCESS;
	while (!found && fgets(buf, sizeof(buf), fp))
		found = yang_config_section_is_divider(buf, &replace);
	if (found) {
		ret = vtysh_yang_section_load(fp, path, replace, replace);
	} else if (ferror(fp)) {
		/* the part that could not be read may hold the section */
		fprintf(stderr,
			"%% Could not read the configuration file %s to find its YANG section: %s\n",
			path, safe_strerror(errno));
		ret = CMD_WARNING_CONFIG_FAILED;
	}
	fclose(fp);
	return ret;
}

/*
 * Read configuration file and send it to all connected daemons
 */
static int vtysh_read_config(const char *config_file_path, const struct vtysh_input *in,
			     bool dry_run, bool replace_section)
{
	FILE *confp = NULL;
	bool save;
	int ret;

	confp = vtysh_input_open(in);
	if (confp == NULL) {
		fprintf(stderr, "%% Can't read configuration file %s due to '%s'.\n",
			config_file_path, safe_strerror(errno));
		return CMD_WARNING_CONFIG_FAILED;
	}

	save = vtysh_add_timestamp;
	vtysh_add_timestamp = false;

	ret = vtysh_read_file(in, confp, dry_run, config_file_path, replace_section);
	fclose(confp);

	vtysh_add_timestamp = save;

	return ret;
}

/*
 * mgmtd's share of the input, captured by a parse that sends nothing: no
 * daemon is reachable while it runs. false: the capture is refused.
 */
static bool vtysh_capture_share(const struct vtysh_input *in, struct vtysh_load_capture *capture)
{
	unsigned int unreachable = vtysh_deliver_unreachable;
	bool save = vtysh_add_timestamp;
	struct vty *lvty;
	FILE *confp;
	int section;
	bool replace;

	confp = vtysh_input_open(in);
	if (!confp) {
		vtysh_load_capture_incomplete(capture);
		return false;
	}
	lvty = vty_new();
	lvty->wfd = STDERR_FILENO;
	lvty->type = VTY_TERM;
	lvty->node = CONFIG_NODE;

	vtysh_deliver_unreachable = VTYSH_REALLYALL;
	vtysh_add_timestamp = false;
	vtysh_config_from_file(lvty, confp, capture, &section, &replace);
	if (section)
		vtysh_read_capture_section(capture, in, confp, section, lvty->buf);
	vtysh_add_timestamp = save;
	vtysh_deliver_unreachable = unreachable;

	vty_close(lvty);
	fclose(confp);
	return !capture->refused;
}

/*
 * The other daemons' lines of the input. Forked: one vtysh per daemon,
 * the parent returns the first status that failed.
 */
static int vtysh_apply_lines(const char *config_file_path, struct vtysh_input *in, bool dry_run,
			     bool do_fork, bool replace_section)
{
	/*
	 * We need to apply the whole config file to all daemons. Instead of
	 * having one client talk to N daemons, we fork N times and let each
	 * child handle one daemon.
	 */
	pid_t fork_pid = getpid();
	int status = 0;
	int ret;
	int my_client_type = 0;
	char my_client[64];

	if (do_fork) {
		/* what is buffered would be written again by every child */
		fflush(stdout);
		for (unsigned int i = 0; i < vtysh_client_count; i++) {
			/* a daemon left out of the load has no vtysh */
			if (vtysh_deliver_excluded & vtysh_client[i].flag)
				continue;
			/* Store name of client this fork will handle */
			strlcpy(my_client, vtysh_client[i].name,
				sizeof(my_client));
			my_client_type = vtysh_client[i].flag;
			fork_pid = fork();

			/* If child, break */
			if (fork_pid == 0)
				break;
		}

		/* parent, wait for children */
		if (fork_pid != 0) {
			int keep_status = 0;

			fprintf(stdout,
				"Waiting for children to finish applying config...\n");
			while (wait(&status) > 0) {
				if (!keep_status && WEXITSTATUS(status))
					keep_status = WEXITSTATUS(status);
			}

			/*
			 * This will return the first status received
			 * that failed( if that happens ).  This is
			 * good enough for the moment
			 */
			return keep_status;
		}

		/*
		 * children, grow up to be cowboys
		 */
		for (unsigned int i = 0; i < vtysh_client_count; i++) {
			if (my_client_type != vtysh_client[i].flag) {
				struct vtysh_client *cl;

				/*
				 * If this is a client we aren't responsible
				 * for, disconnect
				 */
				for (cl = &vtysh_client[i]; cl; cl = cl->next) {
					if (cl->fd >= 0)
						close(cl->fd);
					cl->fd = -1;
				}
			} else if (vtysh_client[i].fd == -1 &&
				   vtysh_client[i].next == NULL) {
				/*
				 * If this is the client we are responsible
				 * for, but we aren't already connected to that
				 * client, that means the client isn't up in
				 * the first place and we can exit early. A
				 * YANG section has no one to take it then.
				 */
				if (!dry_run && !strcmp(my_client, "mgmtd"))
					exit(vtysh_yang_section_undeliverable(config_file_path,
									      in));
				exit(0);
			}
		}
		vtysh_config_scope(my_client);

		fprintf(stdout, "[%d|%s] sending configuration\n", getpid(),
			my_client);
	}

	ret = vtysh_read_config(config_file_path, in, dry_run, replace_section);

	if (ret) {
		if (do_fork)
			fprintf(stderr, "[%d|%s] Configuration file[%s] processing failure: %d\n",
				getpid(), my_client, config_file_path, ret);
		else
			fprintf(stderr, "Configuration file[%s] processing failure: %d\n",
				config_file_path, ret);
	} else if (do_fork) {
		fprintf(stderr, "[%d|%s] done\n", getpid(), my_client);
	}
	/* a daemon's vtysh ends here, its status is its parent's to read */
	if (do_fork)
		exit(ret);

	return ret;
}

/* What became of the request, at one place: mgmtd's answer as its line */
static void vtysh_load_tell(const char *path, const struct vtysh_load_run *run, const char *answer)
{
	struct config_load_answer a;
	char line[CONFIG_LOAD_ANSWER_MAX];

	switch (run->result) {
	case VTYSH_LOAD_COMMITTED:
	case VTYSH_LOAD_WITH_PROBLEMS:
	case VTYSH_LOAD_REFUSED:
	case VTYSH_LOAD_BUSY:
		if (config_load_answer_decode(answer, &a) && config_load_answer_encode(&a, line)) {
			fprintf(stdout, "%s\n", line);
			return;
		}
		break;
	case VTYSH_LOAD_NOT_SUBMITTED:
		fprintf(stderr, "%% mgmtd's share of %s was not submitted\n", path);
		return;
	case VTYSH_LOAD_UNKNOWN:
	case VTYSH_LOAD_RESULT_COUNT:
		break;
	}
	if (answer[0])
		fprintf(stderr, "%% mgmtd's answer to the load of %s is not understood: %s\n",
			path, answer);
	else
		fprintf(stderr,
			"%% mgmtd did not answer the load of %s: whether it was committed is unknown\n",
			path);
}

/* The first busy answer: whom the load waits for, up to its bound */
static void vtysh_load_waits(const char *path, const char *answer)
{
	struct config_load_answer a;

	if (config_load_answer_decode(answer, &a) && a.kind == CONFIG_LOAD_ANSWER_BUSY)
		fprintf(stderr, "%% the load of %s waits: mgmtd is held by %s\n", path, a.holder);
}

/* The frame of the action into frame */
static void vtysh_load_frame_of(enum vtysh_load_action act, const struct vtysh_load_run *run,
				const struct vtysh_load_capture *capture, enum vtysh_apply entry,
				char *frame)
{
	const uint8_t *payload = (const uint8_t *)capture->buf;
	size_t off = run->sent * CONFIG_LOAD_CHUNK_MAX;

	if (act == VTYSH_LOAD_DO_BEGIN)
		config_load_frame_begin(frame,
					entry == VTYSH_APPLY_MERGE ? CONFIG_LOAD_MERGE
								   : CONFIG_LOAD_REPLACE,
					entry == VTYSH_APPLY_MGMTD_REPLACE
						? CONFIG_LOAD_DIRECT_SKIP
						: CONFIG_LOAD_DIRECT_RUN);
	else if (act == VTYSH_LOAD_DO_CHUNK)
		config_load_frame_chunk(frame, run->sent, payload + off,
					MIN(capture->len - off, (size_t)CONFIG_LOAD_CHUNK_MAX));
	else
		config_load_frame_submit(frame, payload, capture->len);
}

int vtysh_apply_config(const char *config_file_path, bool dry_run, bool do_fork,
		       enum vtysh_apply entry)
{
	unsigned int excluded = vtysh_deliver_excluded;
	bool request = !dry_run &&
		       !((vtysh_deliver_excluded | vtysh_deliver_unreachable) & VTYSH_MGMTD);
	struct vtysh_load_capture capture;
	struct vtysh_load_run run;
	struct vtysh_load_ev ev;
	enum vtysh_load_action act;
	char frame[CONFIG_LOAD_FRAME_MAX], answer[CONFIG_LOAD_ANSWER_MAX] = "";
	struct vtysh_input in = {};
	bool other = entry != VTYSH_APPLY_MGMTD_REPLACE;
	bool told = false;
	int ret;

	/*
	 * An input not read loads nothing. With a request, the run ends it at
	 * mgmtd and exits with the read's status when there is another half.
	 */
	ret = vtysh_input_read(config_file_path, &in);
	if (ret != CMD_SUCCESS && other && !request)
		return ret;

	vtysh_load_capture_init(&capture);
	act = vtysh_load_run_init(&run, request, other);
	while (act != VTYSH_LOAD_DO_EXIT) {
		memset(&ev, 0, sizeof(ev));
		switch (act) {
		case VTYSH_LOAD_DO_CAPTURE:
			ev.kind = ret == CMD_SUCCESS && vtysh_capture_share(&in, &capture)
					  ? VTYSH_LOAD_EV_CAPTURED
					  : VTYSH_LOAD_EV_CAPTURE_REFUSED;
			ev.len = capture.len;
			ev.status = ret;
			break;
		case VTYSH_LOAD_DO_CONNECT:
			ev.kind = vtysh_load_hold(true) ? VTYSH_LOAD_EV_CONNECTED
							: VTYSH_LOAD_EV_UNSENT;
			break;
		case VTYSH_LOAD_DO_BEGIN:
		case VTYSH_LOAD_DO_CHUNK:
		case VTYSH_LOAD_DO_SUBMIT:
			vtysh_load_frame_of(act, &run, &capture, entry, frame);
			ev.kind = vtysh_load_frame(frame, answer);
			if (ev.kind == VTYSH_LOAD_EV_ANSWER)
				ev.result = vtysh_load_result(true, answer);
			break;
		case VTYSH_LOAD_DO_WAIT:
			if (run.tell)
				vtysh_load_waits(config_file_path, answer);
			usleep(VTYSH_LOAD_BUSY_RETRY_MS * 1000);
			ev.kind = VTYSH_LOAD_EV_WAITED;
			break;
		case VTYSH_LOAD_DO_DROP:
			vtysh_load_drop();
			ev.kind = VTYSH_LOAD_EV_CLOSED;
			break;
		case VTYSH_LOAD_DO_LINES:
			/* mgmtd took its share as the request: no line of it goes to mgmtd */
			if (request)
				vtysh_deliver_excluded |= VTYSH_MGMTD;
			ev.kind = VTYSH_LOAD_EV_DELIVERED;
			ev.status = vtysh_apply_lines(config_file_path, &in, dry_run, do_fork,
						      entry == VTYSH_APPLY_BOOT);
			vtysh_deliver_excluded = excluded;
			break;
		case VTYSH_LOAD_DO_NONE:
		case VTYSH_LOAD_DO_EXIT:
		case VTYSH_LOAD_DO_COUNT:
			/* every event above is one the run waits for */
			assert(!"an action the run does not give");
		}
		act = vtysh_load_step(&run, &ev);
		if (request && !told && (act == VTYSH_LOAD_DO_LINES || act == VTYSH_LOAD_DO_EXIT)) {
			told = true;
			vtysh_load_hold(false);
			vtysh_load_tell(config_file_path, &run, answer);
		}
	}
	vtysh_load_capture_free(&capture);
	XFREE(MTYPE_TMP, in.data);
	return run.exit;
}

/* We don't write vtysh specific into file from vtysh. vtysh.conf should
 * be edited by hand. So, we handle only "write terminal" case here and
 * integrate vtysh specific conf with conf from daemons.
 */
void vtysh_config_write(void)
{
	char line[512];
	uint32_t ival;

	if (vtysh_write_integrated == WRITE_INTEGRATED_NO)
		vtysh_config_parse_line(NULL,
					"no service integrated-vtysh-config");
	if (vtysh_write_integrated == WRITE_INTEGRATED_YES)
		vtysh_config_parse_line(NULL,
					"service integrated-vtysh-config");

	ival = vtysh_get_exec_timeout();
	if (ival > 0) {
		snprintf(line, sizeof(line), "exec-timeout %u", ival);
		vtysh_config_parse_line(NULL, line);
	}

	user_config_write();
}

void vtysh_config_init(void)
{
	config_top = list_new();
	config_top->del = (void (*)(void *))line_del;
	configvec = vector_init(1);
}
