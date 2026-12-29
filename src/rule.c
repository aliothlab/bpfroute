// SPDX-License-Identifier: GPL-2.0-or-later
/* The sets and the rules of the configuration file. Each condition of the rules,
 * whatever it asks for, becomes a bit; a rule is the bits that must be there.
 *
 * A condition is one line in the table below, the function that notes who has
 * its bit, and what sets the bit in the kernel.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "config: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "domain.h"
#include "lex.h"
#include "platform.h"
#include "rule.h"
#include "value.h"
#include "lib/compiler.h"
#include "lib/log.h"
#include "lib/strscpy.h"

#define RULE_TEXT 120
#define VALUES_MAX 1024

enum set_kind { IPSET, DOMAINS, APPS, SET_KINDS };

static const char *const set_words[SET_KINDS] = { "ipset", "domain", "app" };

/* file: of apps, which are read again when it changes and stay there */
struct set {
	char name[SET_NAME];
	enum set_kind kind;
	char *file;
	bool used;
	int line; /* where it is declared */
	__u64 bits;
	struct net *nets;
	size_t nnets;
	char *names;
	size_t names_len;
};

static struct conf *into;

static struct set *sets;
static size_t nsets;
/* the domains that rules name themselves */
static struct domain_name *names;
static size_t nnames;

/* the conditions by their texts, each has the bit of its place */
static char *matches[MATCH_MAX];
static int nmatches;
static __u64 domain_matches;

/* What is in front of -> or {. Joined with || it is met in several ways, and
 * each of them makes a rule of its own.
 */
struct ways {
	int n;
	struct way {
		__u64 match;
		unsigned int used; /* the kinds of its conditions */
	} of[RULE_MAX];
};

/* the lines of the rule at hand and of the first domain() without must */
static int rule_line, plain_line;

/* set */

static struct set *find_set(const char *name, enum set_kind kind)
{
	size_t i;

	for (i = 0; i < nsets; i++)
		if (sets[i].kind == kind && !strcmp(sets[i].name, name))
			return &sets[i];
	return NULL;
}

static void add_element(struct set *set, const char *s)
{
	char name[WORD_MAX];
	struct app_bits app;
	size_t n;

	if (set->kind == APPS) {
		if (!parse_app(s, &app))
			lex_fail("%s: not a package, or a package@user", s);
		free(app.name);
		return;
	}
	if (set->kind == IPSET) {
		if (!parse_net(s, array_push(set->nets, set->nnets)))
			lex_fail("%s: not an address or a prefix", s);
		return;
	}
	if (!parse_domain(s, name))
		lex_fail("%s: not a domain", s);
	n = strlen(name) + 1;
	set->names = realloc(set->names, set->names_len + n);
	if (!set->names)
		lex_fail("out of memory");
	memcpy(set->names + set->names_len, name, n);
	set->names_len += n;
}

static void add_file(struct set *set, const char *name)
{
	const char *was_path = lex.path;
	char full[WORD_MAX + sizeof(DATA_DIR)], *text = NULL, *rest, *line,
						*item;
	size_t size = 0, n = 0;
	int was_line = lex.line;
	FILE *f;

	snprintf(full, sizeof(full), "%s%s", name[0] == '/' ? "" : DATA_DIR "/",
		 name);
	if (set->kind == APPS)
		set->file = lex_strdup(full);
	f = fopen(full, "r");
	if (!f && set->kind == APPS && errno == ENOENT) {
		pr_warn("app %s: %s: no such file, the set is empty", set->name,
			full);
		return;
	}
	if (!f)
		lex_fail("%s: %s", full, strerror(errno));
	lex_at(full, 0);
	while (getline(&text, &size, f) > 0) {
		lex_at(full, lex.line + 1);
		conf_note_text(into, text, strlen(text));
		rest = text;
		line = strsep(&rest, "#\n");
		line += strspn(line, " \t\r");
		item = strsep(&line, " \t\r");
		if (!*item)
			continue;
		add_element(set, item);
		n++;
	}
	if (ferror(f))
		lex_fail("%s", strerror(errno));
	free(text);
	fclose(f);
	pr_info("%s %s: %zu lines from %s", set_words[set->kind], set->name, n,
		full);
	lex_at(was_path, was_line);
}

/* An element of a set, or the name of a file that has some. */
static void read_element(struct set *set)
{
	char item[WORD_MAX];

	if (lex.tok != T_WORD)
		lex_fail("expected an element or }");
	strscpy(item, lex.word, sizeof(item));
	lex_next();
	if (set->kind == APPS && (set->file || strcmp(item, "file")))
		lex_fail("app %s: its apps stand in one file(...)", set->name);
	if (strcmp(item, "file") || lex.tok != T_LPAREN) {
		add_element(set, item);
		return;
	}
	lex_next();
	if (lex.tok != T_WORD)
		lex_fail("expected the path of a file");
	strscpy(item, lex.word, sizeof(item));
	lex_next();
	lex_expect(T_RPAREN, ")");
	add_file(set, item);
}

void read_sets(void)
{
	enum set_kind kind;
	struct set *set;

	while (!lex_closed()) {
		for (kind = 0; kind < SET_KINDS && !lex_is(set_words[kind]);
		     kind++)
			;
		if (kind == SET_KINDS || !lex_exists("set", set_words[kind]))
			lex_fail("%s: a set is declared as ipset%s",
				 lex_token(),
				 lex_exists("set", "app") ?
					 ", as domain or as app" :
					 " or as domain");
		lex_next();
		if (lex.tok != T_WORD)
			lex_fail("expected the name of the set");
		if (strlen(lex.word) >= SET_NAME)
			lex_fail("%s: name is longer than %d characters",
				 lex.word, SET_NAME - 1);
		if (find_set(lex.word, kind))
			lex_fail("duplicate %s %s", set_words[kind], lex.word);
		set = array_push(sets, nsets);
		memset(set, 0, sizeof(*set));
		strscpy(set->name, lex.word, sizeof(set->name));
		set->kind = kind;
		set->line = lex.line;
		lex_next();
		lex_expect(T_OPEN, "{");
		for (;;) {
			while (lex.tok == T_NEWLINE)
				lex_next();
			if (lex_closed())
				break;
			read_element(set);
		}
		if (kind == APPS && !set->file)
			lex_fail("app %s: missing file(...)", set->name);
		lex_close_block();
	}
}

/* The conditions. */

static struct set *use_set(const char *name, enum set_kind kind, __u64 bit)
{
	struct set *set = find_set(name + 1, kind);

	if (!set)
		lex_fail("unknown %s%s '%s'", set_words[kind],
			 kind == IPSET ? "" : " set", name);
	set->used = true;
	set->bits |= bit;
	return set;
}

static void add_id(struct id_bits **ids, size_t *n, __u32 id, __u64 bit)
{
	struct id_bits *e;
	size_t i;

	for (i = 0; i < *n; i++) {
		if ((*ids)[i].id == id) {
			(*ids)[i].bits |= bit;
			return;
		}
	}
	e = array_push(*ids, *n);
	e->id = id;
	e->bits = bit;
}

static void add_skuid(const char *v, __u64 bit)
{
	add_id(&into->uids, &into->nuids, user_id(v), bit);
}

static void add_skgid(const char *v, __u64 bit)
{
	add_id(&into->gids, &into->ngids, group_id(v), bit);
}

/* a number, a name, or two numbers with a dash between them */
static void add_uid(const char *v, __u64 bit)
{
	struct range_bits *range = array_push(into->ranges, into->nranges);
	char first[WORD_MAX], *dash;

	snprintf(first, sizeof(first), "%s", v);
	dash = strchr(first, '-');
	if (dash) {
		*dash++ = '\0';
		if (!parse_number(first, &range->from) ||
		    !parse_number(dash, &range->to) || range->from > range->to)
			lex_fail("%s: not a user or a range of users", v);
	} else {
		range->from = user_id(v);
		range->to = range->from;
	}
	range->bits = bit;
}

/* Of the app whether it is there or not: it may be installed later. */
static void add_app(const char *v, __u64 bit)
{
	struct app_bits *app;

	if (v[0] == '@') {
		use_set(v, APPS, bit);
		return;
	}
	app = array_push(into->apps, into->napps);
	if (!parse_app(v, app))
		lex_fail("%s: not a package, or a package@user", v);
	app->bits = bit;
}

static void add_proc(const char *v, __u64 bit)
{
	struct proc_bits *proc;
	size_t i;

	if (strlen(v) >= PROC_NAME)
		lex_fail("%s: too long for proc(): %d bytes at most", v,
			 PROC_NAME - 1);
	if (strchr(v, '/'))
		lex_fail(
			"%s: proc() takes the name of the program's file, without its directory",
			v);
	for (i = 0; i < into->nprocs; i++) {
		if (!strcmp(into->procs[i].name.s, v)) {
			into->procs[i].bits |= bit;
			return;
		}
	}
	proc = array_push(into->procs, into->nprocs);
	memset(proc, 0, sizeof(*proc));
	strscpy(proc->name.s, v, sizeof(proc->name.s));
	proc->bits = bit;
}

static_assert(WORD_MAX <= UNIT_NAME, "a word fits the name of a unit");

static bool unit_name(const char *v)
{
	static const char *const ends[] = { ".service", ".scope", ".slice" };
	size_t len = strlen(v), end, i;

	for (i = 0; i < ARRAY_SIZE(ends); i++) {
		end = strlen(ends[i]);
		if (len > end && !strcmp(v + len - end, ends[i]))
			return true;
	}
	return false;
}

static void add_unit(const char *v, __u64 bit)
{
	struct unit_bits *unit;
	size_t i;

	if (strchr(v, '/'))
		lex_fail(
			"%s: unit() takes the unit's name without the path to it",
			v);
	if (!unit_name(v))
		lex_fail(
			"%s: unit() takes a unit's whole name, one that ends in .service, .scope or .slice",
			v);
	for (i = 0; i < into->nunits; i++) {
		if (!strcmp(into->units[i].name.s, v)) {
			into->units[i].bits |= bit;
			return;
		}
	}
	unit = array_push(into->units, into->nunits);
	memset(unit, 0, sizeof(*unit));
	strscpy(unit->name.s, v, sizeof(unit->name.s));
	unit->bits = bit;
}

static void add_iifname(const char *v, __u64 bit)
{
	struct if_bits *ifc;
	size_t i;

	check_ifname(v, true);
	if (!conf_in_lan(into, v))
		lex_fail("iifname(%s): %s is not in lan", v, v);
	for (i = 0; i < into->nifs; i++) {
		if (!strcmp(into->ifs[i].name, v)) {
			into->ifs[i].bits |= bit;
			return;
		}
	}
	ifc = array_push(into->ifs, into->nifs);
	strscpy(ifc->name, v, sizeof(ifc->name));
	ifc->bits = bit;
}

static void add_inbound(const char *v, __u64 bit)
{
	struct conf_in *in = conf_find_in(into, v);

	if (!in)
		lex_fail("unknown inbound '%s'", v);
	in->bits |= bit;
}

static void add_smac(const char *v, __u64 bit)
{
	struct mac_bits *mac = array_push(into->macs, into->nmacs);
	int n;

	memset(mac, 0, sizeof(*mac));
	if (sscanf(v, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx%n", &mac->mac.a[0],
		   &mac->mac.a[1], &mac->mac.a[2], &mac->mac.a[3],
		   &mac->mac.a[4], &mac->mac.a[5], &n) != 6 ||
	    v[n] || strlen(v) != 17)
		lex_fail("%s: not a MAC address", v);
	mac->bits = bit;
}

static void add_net(const char *v, __u64 bit)
{
	struct net_bits *net;

	if (v[0] == '@') {
		use_set(v, IPSET, bit);
		return;
	}
	net = array_push(into->nets, into->nnets);
	if (!parse_net(v, &net->net))
		lex_fail("%s: not an address or a prefix", v);
	net->bits = bit;
}

static void add_saddr(const char *v, __u64 bit)
{
	into->saddr_mask |= bit;
	add_net(v, bit);
}

static void add_daddr(const char *v, __u64 bit)
{
	into->daddr_mask |= bit;
	add_net(v, bit);
}

static void add_dport(const char *v, __u64 bit)
{
	struct port_bits *ports = array_push(into->ports, into->nports);
	char first[WORD_MAX], *dash;

	snprintf(first, sizeof(first), "%s", v);
	dash = strchr(first, '-');
	if (dash)
		*dash++ = '\0';
	if (!parse_port(first, &ports->lo) ||
	    !parse_port(dash ? dash : first, &ports->hi) ||
	    ports->lo > ports->hi)
		lex_fail("%s: not a port or a range of ports", v);
	ports->bits = bit;
}

static void add_proto(const char *v, __u64 bit)
{
	if (!strcmp(v, "tcp"))
		into->tcp_bits |= bit;
	else if (!strcmp(v, "udp"))
		into->udp_bits |= bit;
	else if (!strcmp(v, "stun"))
		into->stun_bits |= bit;
	else
		lex_fail("%s: not a protocol: tcp, udp, stun", v);
}

static void add_domain(const char *v, __u64 bit)
{
	struct domain_name *one;
	char name[WORD_MAX];

	domain_matches |= bit;
	if (v[0] == '@') {
		use_set(v, DOMAINS, bit);
		return;
	}
	if (!parse_domain(v, name))
		lex_fail("%s: not a domain", v);
	one = array_push(names, nnames);
	one->name = lex_strdup(name);
	one->bits = bit;
}

static void add_unix(const char *v, __u64 bit)
{
	struct unix_bits *sock;
	size_t i;

	if (v[0] != '/')
		lex_fail("%s: not an absolute path", v);
	if (strlen(v) >= UNIX_PATH)
		lex_fail("%s: too long for unix(): %d bytes at most", v,
			 UNIX_PATH - 1);
	for (i = 0; i < into->nunixes; i++) {
		if (!strcmp(into->unixes[i].path.s, v)) {
			into->unixes[i].bits |= bit;
			return;
		}
	}
	sock = array_push(into->unixes, into->nunixes);
	memset(sock, 0, sizeof(*sock));
	strscpy(sock->path.s, v, sizeof(sock->path.s));
	sock->bits = bit;
}

/* the traffic of the system itself that nothing else can carry, see platform.h */
static void add_system(const char *v, __u64 bit)
{
	if (strcmp(v, "essential"))
		lex_fail("%s: system() takes essential", v);
	into->essential |= bit;
}

/* the resolver of the system, while it is free to ask without encryption */
static void add_private_dns(const char *v, __u64 bit)
{
	if (strcmp(v, "automatic"))
		lex_fail("%s: private-dns() takes automatic", v);
	into->private_dns |= bit;
}

/* A rule is about a program of this host or about a device, not about both. */
enum about { A_PROGRAM, A_DEVICE, A_PACKET, A_NAME };

enum {
	SKUID,
	SKGID,
	UID,
	APP,
	PROC,
	UNIT,
	IIFNAME,
	INBOUND,
	SMAC,
	SADDR,
	DADDR,
	DPORT,
	PROTO,
	DOMAIN,
	UNIX,
	SYSTEM,
	PRIVATE_DNS,
	NKINDS
};

static const struct kind {
	const char *name;
	enum about about;
	/* one of its values, bit: of the condition */
	void (*add)(const char *v, __u64 bit);
} kinds[NKINDS] = {
	[SKUID] = { "skuid", A_PROGRAM, add_skuid },
	[SKGID] = { "skgid", A_PROGRAM, add_skgid },
	[UID] = { "uid", A_PROGRAM, add_uid },
	[APP] = { "app", A_PROGRAM, add_app },
	[PROC] = { "proc", A_PROGRAM, add_proc },
	[UNIT] = { "unit", A_PROGRAM, add_unit },
	[IIFNAME] = { "iifname", A_DEVICE, add_iifname },
	[INBOUND] = { "inbound", A_DEVICE, add_inbound },
	[SMAC] = { "smac", A_DEVICE, add_smac },
	[SADDR] = { "saddr", A_DEVICE, add_saddr },
	[DADDR] = { "daddr", A_PACKET, add_daddr },
	[DPORT] = { "dport", A_PACKET, add_dport },
	[PROTO] = { "proto", A_PACKET, add_proto },
	[DOMAIN] = { "domain", A_NAME, add_domain },
	[UNIX] = { "unix", A_PROGRAM, add_unix },
	[SYSTEM] = { "system", A_PROGRAM, add_system },
	[PRIVATE_DNS] = { "private-dns", A_PROGRAM, add_private_dns },
};

static void add_essential(__u64 bit)
{
	const struct essential *e;
	int kind;

	for (e = essential; e->condition; e++)
		for (kind = 0; kind < NKINDS; kind++)
			if (!strcmp(kinds[kind].name, e->condition))
				kinds[kind].add(e->value, bit);
}

/* the name of the first of these that is about that, or NULL */
static const char *first(unsigned int used, enum about about)
{
	int i;

	for (i = 0; i < NKINDS; i++)
		if (used & 1u << i && kinds[i].about == about)
			return kinds[i].name;
	return NULL;
}

/* What goes together in one rule. */
static void check_kinds(unsigned int used)
{
	const char *program = first(used, A_PROGRAM),
		   *device = first(used, A_DEVICE),
		   *packet = first(used, A_PACKET);

	if (!(~used & (1u << IIFNAME | 1u << INBOUND)))
		lex_fail("iifname() cannot be specified with inbound()");
	if (program && device)
		lex_fail("%s() cannot be specified with %s()", program, device);
	if (used & 1u << UNIX && packet)
		lex_fail("unix() cannot be specified with %s()", packet);
}

/* The bit of a condition by its text, a new one if it is the first of its kind. */
static __u64 match_bit(char *text, bool *known)
{
	int i;

	for (i = 0; i < nmatches; i++) {
		if (!strcmp(matches[i], text)) {
			free(text);
			*known = true;
			return 1ull << i;
		}
	}
	if (nmatches == MATCH_MAX)
		lex_fail("more than %d different conditions", MATCH_MAX);
	matches[nmatches] = text;
	*known = false;
	return 1ull << nmatches++;
}

/* What is known of an address may come from several names, so that a rule must
 * not find one of its domain() met by one of them and one by another. Those of
 * a rule with must have a bit that no other rule looks at: another rule goes by
 * the last name alone.
 */
static __u64 join_domains(__u64 match, bool must)
{
	__u64 need = match & domain_matches, bit;
	bool known;
	char *text;

	if (!must && !(need & (need - 1)))
		return match;
	if (asprintf(&text, "%llx%s", (unsigned long long)need,
		     must ? " must" : "") < 0)
		lex_fail("out of memory");
	bit = match_bit(text, &known);
	if (!known)
		into->joined[into->njoined++] = (struct joined){ need, bit };
	if (must)
		into->must |= bit;
	return (match & ~need) | bit;
}

/* The text of a condition by which it is known again. */
static char *condition_text(const char *name, char (*values)[WORD_MAX], int n)
{
	char *text = NULL;
	size_t size = 0;
	FILE *f = open_memstream(&text, &size);
	int i;

	if (!f)
		lex_fail("out of memory");
	fprintf(f, "%s(", name);
	for (i = 0; i < n; i++)
		fprintf(f, "%s%s", i ? "," : "", values[i]);
	fputc(')', f);
	if (fclose(f))
		lex_fail("out of memory");
	return text;
}

static struct way read_condition(bool dns)
{
	static char values[VALUES_MAX][WORD_MAX];
	int kind, n = 0, i;
	bool known;
	__u64 bit;

	for (kind = 0; kind < NKINDS && !lex_is(kinds[kind].name); kind++)
		;
	if (kind == NKINDS || !lex_exists("condition", kinds[kind].name))
		lex_fail("unknown condition '%s'", lex_token());
	if (dns && kind == DOMAIN)
		lex_fail("domain() is not known before a query is hijacked");
	if (!dns && kind == DOMAIN && !into->hijacks)
		lex_fail("domain() needs a dns section that hijacks queries");
	if (!dns && kind == UNIX)
		lex_fail("unix() belongs to dns");
	lex_next();
	lex_expect(T_LPAREN, "(");
	if (lex.tok == T_RPAREN)
		lex_fail("expected a value");
	for (;;) {
		if (lex.tok != T_WORD)
			lex_fail("expected a value");
		if (n == VALUES_MAX)
			lex_fail("more than %d values", VALUES_MAX);
		if (dns && kind == PROTO && lex_is("stun"))
			lex_fail(
				"proto(stun) is not known before a query is hijacked");
		strscpy(values[n++], lex.word, sizeof(values[0]));
		lex_next();
		if (lex.tok != T_COMMA)
			break;
		lex_next();
	}
	lex_expect(T_RPAREN, ", or )");

	bit = match_bit(condition_text(kinds[kind].name, values, n), &known);
	for (i = 0; i < n && !known; i++)
		kinds[kind].add(values[i], bit);
	if (kind == SYSTEM && !known)
		add_essential(bit);
	return (struct way){ bit, 1u << kind };
}

static void add_way(struct ways *to, __u64 match, unsigned int used)
{
	if (to->n == RULE_MAX)
		lex_fail("more than %d rules when || is taken apart", RULE_MAX);
	to->of[to->n++] = (struct way){ match, used };
}

/* a && b */
static struct ways both(const struct ways *a, const struct ways *b)
{
	struct ways all = { 0 };
	int i, k;

	for (i = 0; i < b->n; i++)
		for (k = 0; k < a->n; k++)
			add_way(&all, a->of[k].match | b->of[i].match,
				a->of[k].used | b->of[i].used);
	return all;
}

static struct ways expression(bool dns, bool inside);

/* a condition, or conditions in parentheses */
static struct ways operand(bool dns, bool inside)
{
	struct ways ways = { .n = 1 };

	if (lex.tok != T_LPAREN) {
		ways.of[0] = read_condition(dns);
		return ways;
	}
	if (inside)
		lex_fail("parentheses cannot be nested more than one level");
	lex_next();
	ways = expression(dns, true);
	lex_expect(T_RPAREN, "&&, || or )");
	return ways;
}

/* Conditions, && before ||. inside: of parentheses. */
static struct ways expression(bool dns, bool inside)
{
	struct ways any = { 0 }, all, one;
	int i;

	for (;;) {
		all = operand(dns, inside);
		while (lex.tok == T_AND) {
			lex_next();
			one = operand(dns, inside);
			all = both(&all, &one);
		}
		for (i = 0; i < all.n; i++)
			add_way(&any, all.of[i].match, all.of[i].used);
		if (lex.tok != T_OR)
			break;
		lex_next();
	}
	if (lex.tok == T_WORD)
		lex_fail("conditions are joined with && or ||");
	return any;
}

/* The conditions up to -> or {, inside those of a block. */
static struct ways read_conditions(bool dns, const struct ways *outer)
{
	struct ways ways = expression(dns, false);
	int i;

	ways = both(outer, &ways);
	for (i = 0; i < ways.n; i++)
		check_kinds(ways.of[i].used);
	return ways;
}

/* dns and route */

/* Adds what stands from s to end, or to where the line or its conditions end,
 * with one space where there are more.
 */
static size_t add_text(char *text, size_t n, const char *s, const char *end)
{
	for (; s != end && *s && !strchr("{#\n", *s) && n < RULE_TEXT - 1;
	     s++) {
		if (!strchr(" \t\r", *s))
			text[n++] = *s;
		else if (text[n - 1] != ' ')
			text[n++] = ' ';
	}
	return n;
}

/* What is told of a rule: the conditions that stand at from, and the arrow with
 * what follows it. For final in a block they are those of the block.
 */
static char *rule_text(const char *from, const char *arrow)
{
	char text[RULE_TEXT];
	size_t n = add_text(text, 0, from, arrow);

	n = add_text(text, n, arrow, NULL);
	n -= text[n - 1] == ' ';
	text[n] = '\0';
	return lex_strdup(text);
}

static void add_rule(bool dns, __u64 match, __u8 out, char *text)
{
	struct rule *rules = dns ? into->dns : into->routes;
	int *n = dns ? &into->ndns : &into->nroutes;

	if (*n == RULE_MAX)
		lex_fail("more than %d rules", RULE_MAX);
	if (!dns)
		into->route_text[*n] = text;
	rules[*n].match = match;
	rules[(*n)++].out = out;
}

/* What the clients send goes as it is, or it would come back to them: to their
 * servers, and the answers that they hand on.
 */
static void add_client_rule(void)
{
	bool known;
	__u64 bit;
	char *text;
	int out;

	for (out = 0; out < into->nouts &&
		      (into->outs[out].port || into->outs[out].oifname[0] ||
		       into->outs[out].url);
	     out++)
		;
	if (out == into->nouts)
		lex_fail(
			"an outbound of type shadowsocks needs one of type direct, without oifname, besides");
	into->outs[out].used = true;
	bit = match_bit(lex_strdup("skuid(" CLIENT_USER ")"), &known);
	add_id(&into->uids, &into->nuids, into->client_uid, bit);
	if (asprintf(&text, "skuid(" CLIENT_USER ") -> %s",
		     into->outs[out].name) < 0)
		lex_fail("out of memory");
	add_rule(false, bit, out, text);
}

/* The rules of domain() with must stand above those without, or one of them
 * would lose to a rule that it is meant to win against.
 */
static bool read_must(bool dns, unsigned int any, unsigned int all)
{
	unsigned int domain = 1u << DOMAIN;
	bool found = lex.tok == T_LPAREN;

	if (found) {
		lex_next();
		if (!lex_is("must"))
			lex_fail("expected must");
		if (dns || !(all & domain))
			lex_fail("must takes a rule of route with domain()");
		if (plain_line)
			lex_fail(
				"a domain() rule with must belongs above every one without, there is one in line %d",
				plain_line);
		lex_next();
		lex_expect(T_RPAREN, ")");
	} else if (!dns && any & domain && !plain_line) {
		plain_line = rule_line;
	}
	lex_end_line();
	return found;
}

static __u8 target(bool dns)
{
	__u8 out;
	int i;

	if (dns) {
		if (!lex_is("hijack") && !lex_is("pass") && !lex_is("reject"))
			lex_fail(
				"a rule of dns ends in hijack, pass or reject");
		out = lex_is("hijack") ? DNS_HIJACK :
		      lex_is("reject") ? DNS_REJECT :
					 DNS_PASS;
		into->hijacks |= out == DNS_HIJACK;
	} else if (lex_is("reject")) {
		out = OUT_REJECT;
	} else if (lex_is("lan-only") && lex_exists("target", "lan-only")) {
		out = OUT_LAN_ONLY;
	} else {
		if (lex.tok != T_WORD)
			lex_fail("expected an outbound or reject");
		i = conf_find_out(into, lex.word);
		if (i < 0)
			lex_fail("unknown outbound '%s'", lex.word);
		if (into->outs[i].url)
			lex_fail(
				"outbound %s: dns = %s is for a server_resolver alone",
				lex.word, into->outs[i].url);
		into->outs[i].used = true;
		out = i;
	}
	lex_next();
	return out;
}

/* A socket of this host has the source for the interface of an outbound before
 * there is a datagram to look into. What an interface in lan brings in has all.
 */
static void check_exit(const struct way *way, __u8 out)
{
	if (out < OUT_MAX && into->outs[out].oifname[0] &&
	    way->match & into->stun_bits & ~into->udp_bits &&
	    !(way->used & 1u << IIFNAME))
		lex_fail(
			"a rule with proto(stun) cannot end in %s, which has oifname, unless it has iifname()",
			into->outs[out].name);
}

/* -> and where the line leads. The conditions stand at from. */
static void rule_end(bool dns, const struct ways *ways, const char *from)
{
	const char *arrow = lex.from;
	unsigned int any = 0, all = ~0u;
	const struct way *way;
	bool stays;
	char *text;
	__u8 out;

	lex_expect(T_ARROW, "->");
	for (way = ways->of; way < ways->of + ways->n; way++) {
		any |= way->used;
		all &= way->used;
	}
	if (any & 1u << UNIX && lex_is("hijack"))
		lex_fail("a rule with unix() ends in reject or pass");
	if (dns && !(all & 1u << UNIX) && lex_is("reject"))
		lex_fail(
			"reject in dns takes unix(): a query is refused by route");
	out = target(dns);
	for (way = ways->of; !dns && way < ways->of + ways->n; way++)
		check_exit(way, out);
	stays = read_must(dns, any, all);
	text = dns ? NULL : rule_text(from, arrow);
	for (way = ways->of; way < ways->of + ways->n; way++)
		add_rule(dns, join_domains(way->match, stays), out, text);
}

/* The lines of dns or route, or those of a block in it that begins at head.
 * Says whether the last one is final.
 */
static bool statements(bool dns, const struct ways *outer, const char *head)
{
	bool final = false;
	const char *from;
	struct ways ways;

	while (!lex_closed()) {
		rule_line = lex.line;
		from = lex.from;
		if (final)
			lex_fail("final is the last line of %s",
				 head ? "a block" : "route");
		if (lex_is("final")) {
			if (dns)
				lex_fail("final belongs to route");
			lex_next();
			rule_end(false, outer, head ? head : from);
			final = true;
			continue;
		}
		ways = read_conditions(dns, outer);
		if (lex.tok != T_OPEN) {
			if (lex.tok != T_ARROW)
				lex_fail("expected -> or {");
			rule_end(dns, &ways, from);
			continue;
		}
		if (head)
			lex_fail("blocks cannot be nested more than one level");
		lex_open_block();
		statements(dns, &ways, from);
		lex_close_block();
	}
	return final;
}

void read_rules(bool dns)
{
	static const struct ways always = { .n = 1 };

	if (!dns && into->client_uid)
		add_client_rule();
	if (!statements(dns, &always, NULL) && !dns)
		lex_fail("missing final in route");
}

void rules_start(struct conf *c)
{
	into = c;
	plain_line = 0;
	domain_matches = 0;
}

/* The domains of the sets and those that rules name themselves. */
static void pack_names(void)
{
	size_t count = nnames, i, off;
	const struct set *set;
	struct domain_name *all;

	for (set = sets; set < sets + nsets; set++)
		for (off = 0; set->kind == DOMAINS && off < set->names_len;
		     off += strlen(set->names + off) + 1)
			count++;
	all = calloc(count ? count : 1, sizeof(*all));
	if (!all)
		lex_fail("out of memory");
	for (i = 0; i < nnames; i++)
		all[i] = names[i];
	for (set = sets; set < sets + nsets; set++)
		for (off = 0; set->kind == DOMAINS && off < set->names_len;
		     off += strlen(set->names + off) + 1)
			all[i++] = (struct domain_name){ set->names + off,
							 set->bits };
	domain_pack(into, all, count);
	free(all);
}

void rules_finish(void)
{
	struct net_bits *net;
	struct set *set;
	size_t i;

	for (set = sets; set < sets + nsets; set++) {
		if (!set->used) {
			lex_at(lex.path, set->line);
			lex_fail("%s %s is not used", set_words[set->kind],
				 set->name);
		}
		if (set->kind == APPS)
			*array_push(into->app_sets, into->napp_sets) =
				(struct app_set){ lex_strdup(set->name),
						  set->file, set->bits };
		for (i = 0; i < set->nnets; i++) {
			net = array_push(into->nets, into->nnets);
			net->net = set->nets[i];
			net->bits = set->bits;
		}
	}
	pack_names();
	for (set = sets; set < sets + nsets; set++) {
		free(set->nets);
		free(set->names);
	}
	free(sets);
	sets = NULL;
	nsets = 0;
	while (nnames)
		free(names[--nnames].name);
	free(names);
	names = NULL;
	while (nmatches)
		free(matches[--nmatches]);
}
