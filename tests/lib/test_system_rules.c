// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system's and frr-key-chain's schemas and their rules as mgmtd checks
 * them, on trees of the real modules:
 * - each refusal of the schema comes with libyang's text, the trees that
 *   set every node are accepted;
 * - one model at a time, per area: the host settings of frr-system beside
 *   those of frr-host, the logging of frr-system beside frr-logging, the
 *   chains of frr-key-chain beside those of ietf-key-chain are refused,
 *   naming both, for every node that counts and from either side of a
 *   change. A switch from one model to the other in one change passes.
 *   Leaves at their implicit default do not count, a leaf set to its
 *   default does;
 * - a lifetime that ends before it starts is refused.
 *
 * The rules run as a commit runs them (nb_candidate_validate_modules() on
 * the changes from running to the candidate), so a case also shows that a
 * change of only one side runs them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "keychain.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "system_model.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_system_nb_info,
	&frr_key_chain_nb_info,
	&ietf_key_chain_cli_info,
	&ietf_key_chain_deviation_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * json as a validated tree with implicit defaults into dnode. False where
 * libyang refuses it, its text in errmsg.
 */
static bool parsed(const char *json, struct lyd_node **dnode, char *errmsg, size_t size)
{
	*dnode = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, dnode)) {
		const char *why = ly_errmsg(ly_native_ctx);

		snprintfrr(errmsg, size, "%s", why && *why ? why : ly_last_errmsg());
		lyd_free_all(*dnode);
		*dnode = NULL;
		return false;
	}
	return true;
}

/*
 * The rules of the modules as a commit from running to candidate runs
 * them: the result, the text in errmsg. A tree libyang refuses fails its
 * own case.
 */
static int rules_on(const char *running, const char *candidate, char *errmsg, size_t size)
{
	struct lyd_node *rdnode, *cdnode;
	struct nb_config *rconfig, *cconfig;
	struct nb_config_cbs changes;
	int ret;

	errmsg[0] = '\0';
	if (!parsed(running, &rdnode, errmsg, size))
		return NB_ERR;
	if (!parsed(candidate, &cdnode, errmsg, size)) {
		lyd_free_all(rdnode);
		return NB_ERR;
	}
	rconfig = nb_config_new(rdnode);
	cconfig = nb_config_new(cdnode);
	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(rconfig, cconfig, &changes);
	ret = nb_candidate_validate_modules(NULL, cconfig, &changes, errmsg, size);
	nb_config_diff_del_changes(&changes);
	nb_config_free(rconfig);
	nb_config_free(cconfig);
	return ret;
}

/* The rules take the change from running to candidate. */
static void accepted(const char *name, const char *running, const char *candidate)
{
	char errmsg[1024];
	int ret = rules_on(running, candidate, errmsg, sizeof(errmsg));

	if (ret != NB_OK)
		printf("got %d '%s' where the change was to pass\n", ret, errmsg);
	check(name, ret == NB_OK);
}

/* The rules refuse the change with a text that holds each of parts. */
static void refused(const char *name, const char *running, const char *candidate,
		    const char *const *parts)
{
	char errmsg[1024];
	int ret = rules_on(running, candidate, errmsg, sizeof(errmsg));
	bool ok = ret == NB_ERR_VALIDATION;

	if (!ok)
		printf("got %d '%s' where a refusal was due\n", ret, errmsg);
	for (; ok && *parts; parts++)
		if (!strstr(errmsg, *parts)) {
			printf("got '%s' without '%s'\n", errmsg, *parts);
			ok = false;
		}
	check(name, ok);
}

/* libyang takes the tree of json. */
static void schema_ok(const char *name, const char *json)
{
	char errmsg[1024];
	struct lyd_node *dnode;
	bool ok = parsed(json, &dnode, errmsg, sizeof(errmsg));

	if (!ok)
		printf("libyang: %s\n", errmsg);
	lyd_free_all(dnode);
	check(name, ok);
}

/* libyang refuses the tree of json with a text that holds want. */
static void schema_refused(const char *name, const char *json, const char *want)
{
	char errmsg[1024];
	struct lyd_node *dnode;
	bool taken = parsed(json, &dnode, errmsg, sizeof(errmsg));
	bool ok = !taken && strstr(errmsg, want);

	if (taken)
		printf("taken where '%s' was due\n", want);
	else if (!ok)
		printf("got '%s' without '%s'\n", errmsg, want);
	lyd_free_all(dnode);
	check(name, ok);
}

#define SYS(body)	  "\"frr-system:system\": {" body "}"
#define LOGGING(body)	  SYS("\"logging\": {" body "}")
#define CHAIN(name, keys) "{\"name\": \"" name "\", \"key\": [" keys "]}"
#define KEY(id, more)	  "{\"id\": " id ", \"algorithm\": \"md5\", \"key-string\": \"k\"" more "}"
#define CHAINS(chains)	  "\"frr-key-chain:key-chains\": {\"key-chain\": [" chains "]}"

/* a tree that sets every node of both modules */
#define SYS_FULL                                                                                  \
	SYS("\"name\": \"r1\", \"domain-name\": \"lab.example.net\", "                            \
	    "\"allow-reserved-ranges\": true, \"logging\": {"                                     \
	    "\"stdout\": {\"severity\": \"notice\"}, "                                            \
	    "\"syslog\": {\"severity\": \"info\", \"facility\": \"ietf-syslog-types:local0\"}, "  \
	    "\"file\": {\"path\": \"/var/log/frr/frr.log\", \"severity\": \"warning\"}, "         \
	    "\"filtered-file\": {\"path\": \"/var/log/frr/bgp.log\", \"severity\": \"error\", "   \
	    "\"debug-text\": [\"BGP\", \"10.0.0.1\"]}, "                                          \
	    "\"timestamp-precision\": 6, \"record-priority\": true, \"record-severity\": true, "  \
	    "\"error-category\": false, \"unique-id\": false, \"immediate\": true, "              \
	    "\"commands\": true, \"backtrace\": [{\"message-id\": \"SH01T-A4ZN0\"}]}")
#define CHAINS_FULL                                                                               \
	CHAINS("{\"name\": \"kc1\", \"description\": \"BFD and IS-IS\", \"key\": ["               \
	       "{\"id\": 1, \"algorithm\": \"hmac-sha-256\", \"key-string\": \"firstkey\"}, "     \
	       "{\"id\": 2, \"algorithm\": \"md5\", \"key-string\": \"secondkey\", "              \
	       "\"send-lifetime\": {\"start\": \"2035-01-01T00:00:00Z\", "                        \
	       "\"end-time\": \"2035-06-30T23:59:59Z\"}, "                                        \
	       "\"accept-lifetime\": {\"start\": \"2035-01-01T00:00:00Z\", "                      \
	       "\"duration\": 63072000}}]}, " CHAIN("ospf.area-0", KEY("255", "")) ", " CHAIN(    \
		       "kc0", "{\"id\": 0, \"algorithm\": \"cleartext\", \"key-string\": \"s\"}"))

static void schema_cases(void)
{
	char long_name[80], long_text[100], json[1024];
	char *texts = XCALLOC(MTYPE_TMP, 2048);
	size_t len = 0;

	schema_ok("schema: a tree that sets every node", "{" SYS_FULL ", " CHAINS_FULL "}");
	schema_ok("schema: empty trees", "{}");
	schema_ok("schema: a lifetime with an end and no start, one with a start and no end",
		  "{" CHAINS(CHAIN("kc1",
				   KEY("1",
				       ", \"send-lifetime\": {"
				       "\"end-time\": \"2035-01-01T00:00:00Z\"}, \"accept-lifetime\": {"
				       "\"start\": \"2035-01-01T00:00:00Z\"}"))) "}");

	memset(long_name, 'r', 64);
	long_name[64] = '\0';
	snprintfrr(json, sizeof(json), "{" SYS("\"name\": \"%s\"") "}", long_name);
	schema_refused("schema: a name of 64 characters", json, "Unsatisfied length");
	schema_refused("schema: a name that starts with a dash", "{" SYS("\"name\": \"-r1\"") "}",
		       "Unsatisfied pattern");
	schema_refused("schema: a name with a space", "{" SYS("\"name\": \"r 1\"") "}",
		       "Unsatisfied pattern");
	schema_refused("schema: a domain name with two dots in a row",
		       "{" SYS("\"domain-name\": \"a..b\"") "}", "Unsatisfied pattern");
	schema_refused("schema: a relative log file",
		       "{" LOGGING("\"file\": {\"path\": \"frr.log\"}") "}", "Unsatisfied pattern");
	schema_refused("schema: a log file without path", "{" LOGGING("\"file\": {}") "}",
		       "Mandatory node \"path\"");
	schema_refused("schema: the filtered file is the log file",
		       "{" LOGGING("\"file\": {\"path\": \"/tmp/a.log\"}, \"filtered-file\": {"
				   "\"path\": \"/tmp/a.log\", \"debug-text\": [\"x\"]}") "}",
		       "The filtered file must be another file than the log file.");
	schema_refused("schema: a filtered file without text",
		       "{" LOGGING("\"filtered-file\": {\"path\": \"/tmp/f.log\"}") "}",
		       "Too few \"debug-text\" instances");
	memset(long_text, 'x', 81);
	long_text[81] = '\0';
	snprintfrr(json, sizeof(json),
		   "{" LOGGING(
			   "\"filtered-file\": {\"path\": \"/tmp/f.log\", \"debug-text\": [\"%s\"]}") "}",
		   long_text);
	schema_refused("schema: a filter text of 81 characters", json, "Unsatisfied length");
	for (int i = 0; i < 101; i++)
		len += snprintfrr(texts + len, 2048 - len, "%s\"t%d\"", i ? ", " : "", i);
	snprintfrr(json, sizeof(json),
		   "{" LOGGING(
			   "\"filtered-file\": {\"path\": \"/tmp/f.log\", \"debug-text\": [%s]}") "}",
		   texts);
	XFREE(MTYPE_TMP, texts);
	schema_refused("schema: 101 filter texts", json, "Too many \"debug-text\" instances");
	schema_refused("schema: severity debugging",
		       "{" LOGGING("\"stdout\": {\"severity\": \"debugging\"}") "}",
		       "Invalid enumeration value \"debugging\"");
	schema_refused("schema: timestamp precision 7",
		       "{" LOGGING("\"timestamp-precision\": 7") "}", "Unsatisfied range");
	schema_refused("schema: a message id with an I",
		       "{" LOGGING("\"backtrace\": [{\"message-id\": \"SHI1T-A4ZN0\"}]") "}",
		       "Unsatisfied pattern");

	memset(long_name, 'k', 64);
	long_name[64] = '\0';
	snprintfrr(json, sizeof(json), "{" CHAINS("{\"name\": \"%s\"}") "}", long_name);
	schema_refused("schema: a chain name of 64 characters", json, "Unsatisfied length");
	schema_refused("schema: a chain name with spaces",
		       "{" CHAINS("{\"name\": \"ospf area 0\"}") "}", "Unsatisfied pattern");
	schema_refused("schema: key id 256", "{" CHAINS(CHAIN("kc1", KEY("256", ""))) "}",
		       "out of type uint8");
	schema_refused("schema: a key without algorithm",
		       "{" CHAINS(CHAIN("kc1", "{\"id\": 1, \"key-string\": \"k\"}")) "}",
		       "Mandatory node \"algorithm\"");
	schema_refused("schema: a key without key string",
		       "{" CHAINS(CHAIN("kc1", "{\"id\": 1, \"algorithm\": \"md5\"}")) "}",
		       "Mandatory node \"key-string\"");
	schema_refused("schema: algorithm null",
		       "{" CHAINS(
			       CHAIN("kc1",
				     "{\"id\": 1, \"algorithm\": \"null\", \"key-string\": \"k\"}")) "}",
		       "Invalid enumeration value \"null\"");
	schema_refused(
		"schema: an end time and a duration",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"send-lifetime\": {"
			    "\"start\": \"2035-01-01T00:00:00Z\", \"end-time\": \"2035-02-01T00:00:00Z\", \"duration\": 60}"))) "}",
		"Data for both cases");
	schema_refused("schema: a duration of 0",
		       "{" CHAINS(
			       CHAIN("kc1",
				     KEY("1",
					 ", \"accept-lifetime\": {"
					 "\"start\": \"2035-01-01T00:00:00Z\", \"duration\": 0}"))) "}",
		       "Unsatisfied range");
	schema_refused("schema: a duration without start",
		       "{" CHAINS(CHAIN("kc1",
					KEY("1", ", \"send-lifetime\": {\"duration\": 60}"))) "}",
		       "A lifetime with a duration needs a start.");
#ifndef CRYPTO_OPENSSL
	schema_refused("schema: an algorithm of OpenSSL in a build without it",
		       "{" CHAINS(
			       CHAIN("kc1",
				     "{\"id\": 1, \"algorithm\": \"hmac-sha-1\", \"key-string\": \"k\"}")) "}",
		       "Invalid enumeration value \"hmac-sha-1\"");
#else
	schema_ok("schema: an algorithm of OpenSSL in a build without it",
		  "{" CHAINS(
			  CHAIN("kc1",
				"{\"id\": 1, \"algorithm\": \"hmac-sha-1\", \"key-string\": \"k\"}")) "}");
#endif
}

/* A node of one side of a rule: its name in the case and its tree. */
struct side_node {
	const char *name;
	const char *json;
};

/* frr-system's host settings */
static const struct side_node system_host[] = {
	{ "name", SYS("\"name\": \"r1\"") },
	{ "domain-name", SYS("\"domain-name\": \"example.net\"") },
	{ "allow-reserved-ranges", SYS("\"allow-reserved-ranges\": true") },
	{ "allow-reserved-ranges set to its default", SYS("\"allow-reserved-ranges\": false") },
};

/* frr-host's settings */
static const struct side_node host_host[] = {
	{ "hostname", "\"frr-host:host\": {\"hostname\": \"r1\"}" },
	{ "domainname", "\"frr-host:host\": {\"domainname\": \"example.net\"}" },
	{ "allow-reserved-ranges", "\"frr-host:host\": {\"allow-reserved-ranges\": true}" },
	{ "allow-reserved-ranges set to its default",
	  "\"frr-host:host\": {\"allow-reserved-ranges\": false}" },
};

/* frr-system's logging */
static const struct side_node system_logging[] = {
	{ "stdout", LOGGING("\"stdout\": {}") },
	{ "syslog", LOGGING("\"syslog\": {\"severity\": \"error\"}") },
	{ "file", LOGGING("\"file\": {\"path\": \"/tmp/frr.log\"}") },
	{ "filtered-file",
	  LOGGING("\"filtered-file\": {\"path\": \"/tmp/f.log\", \"debug-text\": [\"x\"]}") },
	{ "timestamp-precision", LOGGING("\"timestamp-precision\": 3") },
	{ "record-priority", LOGGING("\"record-priority\": true") },
	{ "record-severity", LOGGING("\"record-severity\": true") },
	{ "error-category", LOGGING("\"error-category\": false") },
	{ "unique-id", LOGGING("\"unique-id\": false") },
	{ "immediate", LOGGING("\"immediate\": true") },
	{ "commands", LOGGING("\"commands\": true") },
	{ "backtrace", LOGGING("\"backtrace\": [{\"message-id\": \"SH01T-A4ZN0\"}]") },
	{ "timestamp-precision set to its default", LOGGING("\"timestamp-precision\": 0") },
};

#define FRR_LOGGING(body) "\"frr-logging:logging\": {" body "}"

/* frr-logging's settings */
static const struct side_node logging_logging[] = {
	{ "stdout", FRR_LOGGING("\"stdout\": {}") },
	{ "syslog", FRR_LOGGING("\"syslog\": {}") },
	{ "file", FRR_LOGGING("\"file\": {\"filename\": \"/tmp/frr.log\"}") },
	{ "filtered-file", FRR_LOGGING("\"filtered-file\": {\"filename\": \"/tmp/f.log\"}") },
	{ "filter-text", FRR_LOGGING("\"filter-text\": [\"x\"]") },
	{ "daemon-file",
	  FRR_LOGGING("\"daemon-file\": [{\"daemon\": \"bgpd\", \"filename\": \"/tmp/b.log\"}]") },
	{ "facility", FRR_LOGGING("\"facility\": \"ietf-syslog-types:local0\"") },
	{ "record-priority", FRR_LOGGING("\"record-priority\": true") },
	{ "record-severity", FRR_LOGGING("\"record-severity\": true") },
	{ "timestamp-precision", FRR_LOGGING("\"timestamp-precision\": 6") },
	{ "error-category", FRR_LOGGING("\"error-category\": false") },
	{ "unique-id", FRR_LOGGING("\"unique-id\": false") },
	{ "immediate-mode", FRR_LOGGING("\"immediate-mode\": true") },
	{ "uid-backtrace", FRR_LOGGING("\"uid-backtrace\": [{\"uid\": \"SH01T-A4ZN0\"}]") },
	{ "timestamp-precision set to its default", FRR_LOGGING("\"timestamp-precision\": 0") },
};

/* frr-key-chain's chains */
static const struct side_node keychain_chains[] = {
	{ "a chain", CHAINS(CHAIN("kc1", KEY("1", ""))) },
	{ "a chain without keys", CHAINS("{\"name\": \"kc2\"}") },
};

#define IETF_KEY                                                                                  \
	"{\"key-id\": \"1\", \"crypto-algorithm\": \"md5\", \"key-string\": {\"keystring\": \"k\"}}"

/* ietf-key-chain's chains */
static const struct side_node ietf_chains[] = {
	{ "a chain", "\"ietf-key-chain:key-chains\": {\"key-chain\": [{"
		     "\"name\": \"kc1\", \"key\": [" IETF_KEY "]}]}" },
	{ "a chain without keys",
	  "\"ietf-key-chain:key-chains\": {\"key-chain\": [{\"name\": \"other\"}]}" },
};

/*
 * For each pair of a node of one side and one of the other: each alone
 * passes, both in one change, one then the other, and the other then the
 * one are refused naming both models. A switch from one to the other in
 * one change passes. Every node of each side meets the first node of the
 * other, the first of each meets every node of the other.
 */
static void pair_cases(const char *area, const char *one_model, const struct side_node *one,
		       size_t none, const char *two_model, const struct side_node *two, size_t ntwo)
{
	const char *const parts[] = { one_model, two_model, NULL };
	char name[256], j1[1024], j2[1024], both[2048];

	for (size_t i = 0; i < none + ntwo - 1; i++) {
		const struct side_node *a = i < none ? &one[i] : &one[0];
		const struct side_node *b = i < none ? &two[0] : &two[i - none + 1];

		snprintfrr(j1, sizeof(j1), "{%s}", a->json);
		snprintfrr(j2, sizeof(j2), "{%s}", b->json);
		snprintfrr(both, sizeof(both), "{%s, %s}", a->json, b->json);

		snprintfrr(name, sizeof(name), "%s: %s's %s alone", area, one_model, a->name);
		accepted(name, "{}", j1);
		snprintfrr(name, sizeof(name), "%s: %s's %s alone", area, two_model, b->name);
		accepted(name, "{}", j2);
		snprintfrr(name, sizeof(name), "%s: %s's %s and %s's %s in one change", area,
			   one_model, a->name, two_model, b->name);
		refused(name, "{}", both, parts);
		snprintfrr(name, sizeof(name), "%s: %s's %s, then %s's %s", area, one_model,
			   a->name, two_model, b->name);
		refused(name, j1, both, parts);
		snprintfrr(name, sizeof(name), "%s: %s's %s, then %s's %s", area, two_model,
			   b->name, one_model, a->name);
		refused(name, j2, both, parts);
		snprintfrr(name, sizeof(name), "%s: from %s's %s to %s's %s in one change", area,
			   one_model, a->name, two_model, b->name);
		accepted(name, j1, j2);
		snprintfrr(name, sizeof(name), "%s: from %s's %s to %s's %s in one change", area,
			   two_model, b->name, one_model, a->name);
		accepted(name, j2, j1);
	}
}

static void one_model_cases(void)
{
	pair_cases("host", "frr-system", system_host, array_size(system_host), "frr-host",
		   host_host, array_size(host_host));
	pair_cases("logging", "frr-system", system_logging, array_size(system_logging),
		   "frr-logging", logging_logging, array_size(logging_logging));
	pair_cases("key chains", "frr-key-chain", keychain_chains, array_size(keychain_chains),
		   "ietf-key-chain", ietf_chains, array_size(ietf_chains));
}

static void not_counted_cases(void)
{
	accepted("areas: frr-system's host settings beside frr-logging", "{}",
		 "{" SYS("\"name\": \"r1\"") ", " FRR_LOGGING("\"stdout\": {}") "}");
	accepted("areas: frr-system's logging beside frr-host", "{}",
		 "{" LOGGING("\"stdout\": {}") ", \"frr-host:host\": {\"hostname\": \"r1\"}}");
	accepted("areas: frr-key-chain beside frr-host and frr-logging", "{}",
		 "{" CHAINS(CHAIN("kc1", KEY("1", ""))) ", \"frr-host:host\": {"
							"\"hostname\": \"r1\"}, " FRR_LOGGING(
								"\"stdout\": {}") "}");
	accepted("not counted: frr-system's containers written empty beside both old models", "{}",
		 "{" SYS("\"logging\": {}") ", \"frr-host:host\": {\"hostname\": \"r1\"}, " FRR_LOGGING(
			 "\"stdout\": {}") "}");
	accepted("not counted: frr-key-chain's container written empty beside ietf-key-chain", "{}",
		 "{\"frr-key-chain:key-chains\": {}, \"ietf-key-chain:key-chains\": {"
		 "\"key-chain\": [{\"name\": \"kc1\"}]}}");
	accepted("not counted: the removal of frr-host's last setting beside frr-system",
		 "{\"frr-host:host\": {\"hostname\": \"r1\"}}", "{" SYS("\"name\": \"r1\"") "}");
}

static void lifetime_cases(void)
{
	static const char *const send_parts[] = { "ends before it starts", "send-lifetime", "kc1",
						  NULL };
	static const char *const accept_parts[] = { "ends before it starts", "accept-lifetime",
						    "kc1", NULL };

	refused("lifetime: a send lifetime that ends before it starts", "{}",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"send-lifetime\": {"
			    "\"start\": \"2035-01-02T00:00:00Z\", \"end-time\": \"2035-01-01T00:00:00Z\"}"))) "}",
		send_parts);
	refused("lifetime: an accept lifetime that ends before it starts", "{}",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"accept-lifetime\": {"
			    "\"start\": \"2035-01-01T00:00:01Z\", \"end-time\": \"2035-01-01T00:00:00Z\"}"))) "}",
		accept_parts);
	refused("lifetime: an end before the start in another time zone", "{}",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"send-lifetime\": {"
			    "\"start\": \"2035-01-01T10:30:00Z\", \"end-time\": \"2035-01-01T12:00:00+02:00\"}"))) "}",
		send_parts);
	accepted("lifetime: an end at the second of the start", "{}",
		 "{" CHAINS(CHAIN(
			 "kc1",
			 KEY("1",
			     ", \"send-lifetime\": {"
			     "\"start\": \"2035-01-01T00:00:00Z\", \"end-time\": \"2035-01-01T00:00:00Z\"}"))) "}");
	accepted("lifetime: an end time and no start", "{}",
		 "{" CHAINS(CHAIN("kc1", KEY("1", ", \"send-lifetime\": {"
						  "\"end-time\": \"2000-01-01T00:00:00Z\"}"))) "}");
	refused("lifetime: a change of the start alone past the end",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"send-lifetime\": {"
			    "\"start\": \"2035-01-01T00:00:00Z\", \"end-time\": \"2035-02-01T00:00:00Z\"}"))) "}",
		"{" CHAINS(CHAIN(
			"kc1",
			KEY("1",
			    ", \"send-lifetime\": {"
			    "\"start\": \"2035-03-01T00:00:00Z\", \"end-time\": \"2035-02-01T00:00:00Z\"}"))) "}",
		send_parts);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	schema_cases();
	one_model_cases();
	not_counted_cases();
	lifetime_cases();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
