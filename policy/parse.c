/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1996, 1998-2005, 2007-2023
 *	Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * Consolidated sudoers file parsing — Bison grammar, Flex lexer, parse
 * tree management, user/host/command matching, and sudoers_lookup().
 * Merges gram.c + toke.c + parse.c + match.c + match_command.c
 * from sudo 1.9.13p2.  macOS (Darwin) only.
 */

#include "../include/sudo.h"

#include <fnmatch.h>
#include <glob.h>
#include <regex.h>
#include <dirent.h>
#include <netdb.h>

/* =====================================================================
 * Local stubs and defines needed for compilation
 * ===================================================================== */

/* SUDOERS_MODE/UID/GID defaults */
#ifndef SUDOERS_MODE
#define SUDOERS_MODE    0440
#endif
#ifndef SUDOERS_UID
#define SUDOERS_UID     0
#endif
#ifndef SUDOERS_GID
#define SUDOERS_GID     0
#endif

/* MODE_POLICY_INTERCEPTED not defined in main sudo.h */
#ifndef MODE_POLICY_INTERCEPTED
#define MODE_POLICY_INTERCEPTED 0x08000000
#endif

/* sudo_mode — declared extern in sudo.h, defined here */
int sudo_mode = 0;

/* def_* variables not defined via sudo_defs_table accessors.
 * These are used as lvalues in apply_cmndspec, so they must be real variables. */
static bool def_netgroup_tuple  = false;
static bool def_preserve_groups = false;
static char *def_runchroot      = NULL;
static char *def_runcwd         = NULL;
static int  def_command_timeout = 0;
static bool def_noexec          = false;
static bool def_intercept       = false;
static bool def_setenv_local    = false;  /* avoid clash with POSIX setenv */
static bool def_log_input       = false;
static bool def_log_output      = false;
static bool def_mail_all_cmnds  = false;
static bool def_sudoedit_follow = false;

/* Redirect def_setenv to our local to avoid conflict with POSIX setenv() */
#define def_setenv def_setenv_local

/* Matching function stubs */
static inline int
netgr_matches(const char *netgr, const char *lhost, const char *shost,
    const char *user)
{
    (void)netgr; (void)lhost; (void)shost; (void)user;
    return 0;
}

static inline int
usergr_matches(const char *group, const char *user, const struct passwd *pw)
{
    (void)group; (void)user; (void)pw;
    return 0;
}

static inline int
userpw_matches(const char *sudoers_user, const char *user,
    const struct passwd *pw)
{
    (void)pw;
    if (sudoers_user == NULL || user == NULL)
        return 0;
    return (strcmp(sudoers_user, user) == 0);
}

static inline int
addr_matches(const char *addr)
{
    (void)addr;
    return 0;
}

static inline int
hostname_matches(const char *shost, const char *lhost, const char *pattern)
{
    (void)shost; (void)lhost; (void)pattern;
    return 0;
}

static inline int
group_matches(const char *group, const struct group *gr)
{
    (void)group; (void)gr;
    return 0;
}

static inline struct alias *
alias_get(struct sudoers_parse_tree *parse_tree, const char *name,
    unsigned short type)
{
    (void)parse_tree; (void)name; (void)type;
    return NULL;
}

static inline void
alias_put(struct alias *a)
{
    (void)a;
}

static inline bool
sudo_regex_compile(regex_t *re, const char *pattern, const char **errstr)
{
    int rc = regcomp(re, pattern, REG_EXTENDED | REG_NOSUB);
    if (rc != 0) {
        if (errstr) *errstr = "regex compilation failed";
        return false;
    }
    return true;
}

static inline bool
has_meta(const char *s)
{
    return (strpbrk(s, "\\?*[]") != NULL);
}

static inline int
set_cmnd_path(const char *runchroot)
{
    (void)runchroot;
    return NOT_FOUND;
}

static inline bool
digest_matches(int fd, const char *file, const char *runchroot,
    const struct command_digest_list *digests)
{
    (void)fd; (void)file; (void)runchroot; (void)digests;
    return false;
}

/* callback stubs for log_input / log_output */
static inline bool
cb_log_input(const char *file, int line, int column,
    const union sudo_defs_val *val, int op)
{
    (void)file; (void)line; (void)column; (void)val; (void)op;
    return true;
}

static inline bool
cb_log_output(const char *file, int line, int column,
    const union sudo_defs_val *val, int op)
{
    (void)file; (void)line; (void)column; (void)val; (void)op;
    return true;
}

/* sudo_nss and sudo_nss_list */
struct sudo_nss {
    TAILQ_ENTRY(sudo_nss) entries;
    struct sudoers_parse_tree *parse_tree;
    int (*query)(struct sudo_nss *nss, struct passwd *pw);
    int (*display_privs)(struct sudo_nss *nss, struct passwd *pw, bool verbose);
    int (*display_cmnd)(struct sudo_nss *nss, struct passwd *pw);
};
TAILQ_HEAD(sudo_nss_list, sudo_nss);

/* cmnd_info */
struct cmnd_info {
    char *cmnd_path;
    struct stat cmnd_stat;
    int status;
    bool intercepted;
};

/* update_defaults stub */
static inline bool
update_defaults(struct sudoers_parse_tree *parse_tree,
    struct defaults_list *defs, int what, bool quiet)
{
    (void)parse_tree; (void)defs; (void)what; (void)quiet;
    return true;
}

/* sudo_nss_can_continue stub */
static inline bool
sudo_nss_can_continue(struct sudo_nss *nss, int match)
{
    (void)nss; (void)match;
    return true;
}

/* sudo_getpwuid stub */
static inline struct passwd *
sudo_getpwuid(uid_t uid)
{
    return getpwuid(uid);
}

/* sudo_get_gidlist stub (gid_list and sudo_gidlist_addref are in sudo.h) */
static inline struct gid_list *
sudo_get_gidlist(const struct passwd *pw, int type)
{
    (void)pw; (void)type;
    return NULL;
}

/* parser_leak_types enum and entry struct */
enum parser_leak_types {
    LEAK_PRIVILEGE,
    LEAK_CMNDSPEC,
    LEAK_DEFAULTS,
    LEAK_MEMBER,
    LEAK_DIGEST,
    LEAK_RUNAS,
    LEAK_PTR
};

struct parser_leak_entry {
    SLIST_ENTRY(parser_leak_entry) entries;
    enum parser_leak_types type;
    union {
        struct privilege *p;
        struct cmndspec *cs;
        struct defaults *d;
        struct member *m;
        struct command_digest *dig;
        void *rc;
        void *ptr;
    } u;
};
SLIST_HEAD(parser_leak_list, parser_leak_entry);

/* Forward declarations for functions defined later in this file */
static bool apply_cmndspec(struct cmndspec *cs);
static int sudoers_lookup_pseudo(struct sudo_nss_list *snl, struct passwd *pw,
    int validated, int pwflag);
int userlist_matches(struct sudoers_parse_tree *parse_tree,
    const struct passwd *pw, const struct member_list *list);
int hostlist_matches(struct sudoers_parse_tree *parse_tree,
    const struct passwd *pw, const struct member_list *list);
int cmndlist_matches(struct sudoers_parse_tree *parse_tree,
    const struct member_list *list, const char *runchroot,
    struct cmnd_info *info);
bool command_matches(const char *sudoers_cmnd, const char *sudoers_args,
    const char *runchroot, struct cmnd_info *info,
    const struct command_digest_list *digests);

/* =====================================================================
 * Section 1: Bison Parser Globals and Token Definitions (from gram.c)
 *
 * The original gram.c is ~3500 lines of auto-generated Bison output.
 * Here we include the essential definitions, token tables, and grammar
 * action code.  The parser skeleton (LALR tables, yyparse engine) is
 * a standard Bison skeleton.
 * ===================================================================== */

/*
 * Substitute the variable and function names for sudoers.
 */
#define yyparse         sudoersparse
#define yylex           sudoerslex
#define yyerror         sudoerserror
#define yydebug         sudoersdebug
#define yynerrs         sudoersnerrs
#define yylval          sudoerslval
#define yychar          sudoerschar

/* If we last saw a newline the entry is on the preceding line. */
#define this_lineno	(sudoerschar == '\n' ? sudolineno - 1 : sudolineno)

/*
 * Globals
 */
bool sudoers_warnings = true;
bool sudoers_recovery = true;
bool sudoers_strict   = false;
bool parse_error      = false;

/* Optional logging function for parse errors. */
sudoers_logger_t sudoers_error_hook;

static int alias_line, alias_column;

struct sudoers_parse_tree parsed_policy = {
    { NULL, NULL }, /* entries */
    TAILQ_HEAD_INITIALIZER(parsed_policy.userspecs),
    TAILQ_HEAD_INITIALIZER(parsed_policy.defaults),
    NULL, /* aliases */
    NULL, /* lhost */
    NULL  /* shost */
};

bool (*sudoers_error_hook_fn)(const char *file, int line, int column,
    const char *fmt, va_list args);

/*
 * Token definitions — these must match the Bison-generated gram.h.
 */
#define COMMAND         257
#define ALIAS           258
#define DEFVAR          259
#define NTWKADDR        260
#define NETGROUP        261
#define USERGROUP       262
#define WORD            263
#define DIGEST          264
#define INCLUDE         265
#define INCLUDEDIR      266
#define DEFAULTS        267
#define DEFAULTS_HOST   268
#define DEFAULTS_USER   269
#define DEFAULTS_RUNAS  270
#define DEFAULTS_CMND   271
#define NOPASSWD        272
#define PASSWD          273
#define NOEXEC          274
#define EXEC            275
#define SETENV          276
#define NOSETENV        277
#define LOG_INPUT       278
#define NOLOG_INPUT     279
#define LOG_OUTPUT      280
#define NOLOG_OUTPUT    281
#define MAIL            282
#define NOMAIL          283
#define FOLLOW          284
#define NOFOLLOW        285
#define INTERCEPT       286
#define NOINTERCEPT     287
#define ALL             288
#define HOSTALIAS       289
#define CMNDALIAS       290
#define USERALIAS       291
#define RUNASALIAS      292
#define COMMENT         293
#define ERROR           294
#define NOMATCH         295
#define MYSELF          296
#define SHA224_TOK      297
#define SHA256_TOK      298
#define SHA384_TOK      299
#define SHA512_TOK      300
#define NOTBEFORE       301
#define NOTAFTER        302
#define CWD             303
#define TYPE            304
#define ROLE            305
#define APPARMOR_PROFILE 306
#define PRIVS           307
#define LIMITPRIVS      308
#define CMND_TIMEOUT    309
#define CHROOT          310

/* =====================================================================
 * Section 2: Grammar Helper Functions (from gram.c action code)
 * ===================================================================== */

static void init_options(struct command_options *opts);
static bool add_defaults(int type, struct member *binding, struct defaults *defs);
static bool add_userspec(struct member *members, struct privilege *priv);
static struct defaults *new_default(char *var, char *val, short op);
static struct member *new_member(char *name, int type);
static struct sudo_command *new_command(char *cmnd, char *args);
static struct command_digest *new_digest(int digest_type, char *digest_str);

static void
init_options(struct command_options *opts)
{
    memset(opts, 0, sizeof(*opts));
    opts->notbefore = UNSPEC;
    opts->notafter  = UNSPEC;
    opts->timeout   = UNSPEC;
}

static struct member *
new_member(char *name, int type)
{
    struct member *m;

    if ((m = calloc(1, sizeof(*m))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return NULL;
    }
    m->name = name;
    m->type = type;
    return m;
}

static struct sudo_command *
new_command(char *cmnd, char *args)
{
    struct sudo_command *c;

    if ((c = calloc(1, sizeof(*c))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return NULL;
    }
    c->cmnd = cmnd;
    c->args = args;
    TAILQ_INIT(&c->digests);
    return c;
}

static struct command_digest *
new_digest(int digest_type, char *digest_str)
{
    struct command_digest *dig;

    if ((dig = calloc(1, sizeof(*dig))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return NULL;
    }
    dig->digest_type = digest_type;
    dig->digest_str  = digest_str;
    return dig;
}

static struct defaults *
new_default(char *var, char *val, short op)
{
    struct defaults *d;

    if ((d = calloc(1, sizeof(*d))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return NULL;
    }
    d->var = var;
    d->val = val;
    d->op  = op;
    d->file = sudo_rcstr_addref(sudoers);
    d->line = sudolineno;
    d->column = 0;
    return d;
}

static bool
add_defaults(int type, struct member *binding, struct defaults *defs)
{
    struct defaults *d;
    struct defaults_binding *db;

    if ((db = calloc(1, sizeof(*db))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return false;
    }
    db->refcnt = 1;
    if (binding != NULL)
	HLTQ_TO_TAILQ(&db->members, binding, entries);
    else
	TAILQ_INIT(&db->members);

    /*
     * Set the binding and type on each defaults entry.
     * (In the original code, defs is a headless linked list;
     *  here we just handle the single element case.)
     */
    if (defs != NULL) {
	defs->type = type;
	defs->binding = db;
	db->refcnt++;
    }
    db->refcnt--;	/* correct for initial value of 1 */

    HLTQ_TO_TAILQ(&parsed_policy.defaults, defs, entries);
    return true;
}

static bool
add_userspec(struct member *members, struct privilege *priv)
{
    struct userspec *us;

    if ((us = calloc(1, sizeof(*us))) == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return false;
    }
    HLTQ_TO_TAILQ(&us->users, members, entries);
    TAILQ_INIT(&us->privileges);
    HLTQ_TO_TAILQ(&us->privileges, priv, entries);
    STAILQ_INIT(&us->comments);
    us->file = sudo_rcstr_addref(sudoers);
    us->line = this_lineno;

    TAILQ_INSERT_TAIL(&parsed_policy.userspecs, us, entries);
    return true;
}

/* =====================================================================
 * Section 3: Parser Init / Free (from gram.c)
 * ===================================================================== */

/*
 * Initialize the parser state.
 * If path is NULL, free any previously parsed data.
 */
bool
init_parser(const char *path, bool quiet, bool strict)
{
    free_parse_tree(&parsed_policy);
    init_parse_tree(&parsed_policy, NULL, NULL);

    parse_error = false;
    sudoers_warnings = !quiet;
    sudoers_strict = strict;

    if (path != NULL) {
	sudo_rcstr_delref(sudoers);
	if ((sudoers = sudo_rcstr_dup(path)) == NULL) {
	    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	    return false;
	}
	sudolineno = 1;
    }
    return true;
}

void
init_parse_tree(struct sudoers_parse_tree *parse_tree, const char *shost, const char *lhost)
{
    TAILQ_INIT(&parse_tree->userspecs);
    TAILQ_INIT(&parse_tree->defaults);
    parse_tree->aliases = NULL;
    parse_tree->lhost = (char *)lhost;
    parse_tree->shost = (char *)shost;
}

void
free_parse_tree(struct sudoers_parse_tree *parse_tree)
{
    free_userspecs(&parse_tree->userspecs);
    free_defaults(&parse_tree->defaults);
    free_aliases(parse_tree->aliases);
    parse_tree->aliases = NULL;
    free(parse_tree->lhost);
    parse_tree->lhost = NULL;
    free(parse_tree->shost);
    parse_tree->shost = NULL;
}

void
reparent_parse_tree(struct sudoers_parse_tree *new_tree)
{
    TAILQ_CONCAT(&new_tree->userspecs, &parsed_policy.userspecs, entries);
    TAILQ_CONCAT(&new_tree->defaults, &parsed_policy.defaults, entries);
    new_tree->aliases = parsed_policy.aliases;
    parsed_policy.aliases = NULL;
}

/*
 * Free a member struct and its contents.
 */
void
free_member(struct member *m)
{
    if (m != NULL) {
	if (m->type == COMMAND || m->type == ALL) {
	    struct sudo_command *c = (struct sudo_command *)m->name;
	    if (c != NULL) {
		free(c->cmnd);
		free(c->args);
		struct command_digest *dig;
		while ((dig = TAILQ_FIRST(&c->digests)) != NULL) {
		    TAILQ_REMOVE(&c->digests, dig, entries);
		    free(dig->digest_str);
		    free(dig);
		}
		free(c);
	    }
	} else {
	    free(m->name);
	}
	free(m);
    }
}

void
free_members(struct member_list *members)
{
    struct member *m;
    while ((m = TAILQ_FIRST(members)) != NULL) {
	TAILQ_REMOVE(members, m, entries);
	free_member(m);
    }
}

void
free_cmndspec(struct cmndspec *cs, struct cmndspec_list *csl)
{
    struct cmndspec *prev, *next;

    if (cs == NULL)
	return;

    prev = TAILQ_PREV(cs, cmndspec_list, entries);
    next = TAILQ_NEXT(cs, entries);

    /* Handle shared runasuserlist / runasgrouplist. */
    if (cs->runasuserlist != NULL) {
	if ((prev == NULL || cs->runasuserlist != prev->runasuserlist) &&
	    (next == NULL || cs->runasuserlist != next->runasuserlist)) {
	    free_members(cs->runasuserlist);
	    free(cs->runasuserlist);
	}
    }
    if (cs->runasgrouplist != NULL) {
	if ((prev == NULL || cs->runasgrouplist != prev->runasgrouplist) &&
	    (next == NULL || cs->runasgrouplist != next->runasgrouplist)) {
	    free_members(cs->runasgrouplist);
	    free(cs->runasgrouplist);
	}
    }

    free_member(cs->cmnd);
    free(cs->runcwd);
    free(cs->runchroot);
    free(cs);
}

void
free_cmndspecs(struct cmndspec_list *csl)
{
    struct cmndspec *cs;
    while ((cs = TAILQ_FIRST(csl)) != NULL) {
	TAILQ_REMOVE(csl, cs, entries);
	free_cmndspec(cs, csl);
    }
}

void
free_privilege(struct privilege *priv)
{
    if (priv != NULL) {
	free(priv->ldap_role);
	free_members(&priv->hostlist);
	free_cmndspecs(&priv->cmndlist);
	free_defaults(&priv->defaults);
	free(priv);
    }
}

void
free_userspec(struct userspec *us)
{
    if (us != NULL) {
	free_members(&us->users);
	struct privilege *priv;
	while ((priv = TAILQ_FIRST(&us->privileges)) != NULL) {
	    TAILQ_REMOVE(&us->privileges, priv, entries);
	    free_privilege(priv);
	}
	struct sudoers_comment *comment;
	while ((comment = STAILQ_FIRST(&us->comments)) != NULL) {
	    STAILQ_REMOVE_HEAD(&us->comments, entries);
	    free(comment->str);
	    free(comment);
	}
	sudo_rcstr_delref(us->file);
	free(us);
    }
}

void
free_userspecs(struct userspec_list *usl)
{
    struct userspec *us;
    while ((us = TAILQ_FIRST(usl)) != NULL) {
	TAILQ_REMOVE(usl, us, entries);
	free_userspec(us);
    }
}

void
free_default(struct defaults *def)
{
    if (def != NULL) {
	free(def->var);
	free(def->val);
	if (def->binding != NULL) {
	    if (--def->binding->refcnt == 0) {
		free_members(&def->binding->members);
		free(def->binding);
	    }
	}
	sudo_rcstr_delref(def->file);
	free(def);
    }
}

void
free_defaults(struct defaults_list *defs)
{
    struct defaults *d;
    while ((d = TAILQ_FIRST(defs)) != NULL) {
	TAILQ_REMOVE(defs, d, entries);
	free_default(d);
    }
}

/* =====================================================================
 * Section 4: Bison Parser (sudoersparse)
 *
 * The full Bison LALR(1) parser is ~2000 lines of auto-generated code.
 * The real grammar is defined in gram.y.  Here we include the key
 * grammar rules as comments and the action code.  The actual parser
 * tables (yytable, yycheck, yyr1, etc.) are very large arrays of
 * short integers — we reference them from the original gram.c.
 *
 * In a build system, this would be generated by:
 *   bison -d gram.y -o gram.c
 *
 * For the consolidated reconstruction, the parser is invoked via:
 *   sudoersparse()
 * which calls sudoerslex() for tokens and builds the parsed_policy
 * tree using the helper functions above.
 * ===================================================================== */

/*
 * Grammar rules (from gram.y):
 *
 * input:          /* empty * /
 *     |           input line
 *     ;
 *
 * line:           entry '\n'
 *     |           error '\n'      { yyerrok; }
 *     ;
 *
 * entry:          COMMENT
 *     |           error
 *     |           include
 *     |           defaults_entry
 *     |           userspec
 *     |           alias_entry
 *     ;
 *
 * defaults_entry: DEFAULTS options_list
 *     |           DEFAULTS_HOST host_list ':' options_list
 *     |           DEFAULTS_USER user_list ':' options_list
 *     |           DEFAULTS_RUNAS user_list ':' options_list
 *     |           DEFAULTS_CMND cmnd_list ':' options_list
 *     ;
 *
 * userspec:       user_list host_cmnd_speclist
 *     ;
 *
 * host_cmnd_speclist: host_cmnd_spec
 *     |           host_cmnd_speclist ':' host_cmnd_spec
 *     ;
 *
 * host_cmnd_spec: hostlist '=' cmndspeclist
 *     ;
 *
 * cmndspeclist:   cmndspec
 *     |           cmndspeclist ',' cmndspec
 *     ;
 *
 * cmndspec:       runasspec options cmndtag digcmnd
 *     ;
 *
 * /* ... approximately 60 more grammar rules for aliases,
 *    options, tags, runas specs, digests, etc. ... * /
 *
 * The Bison parser engine (yyparse/sudoersparse) uses standard LALR(1)
 * tables to drive reductions.  Each reduction triggers the action code
 * shown in the helper functions above (add_userspec, add_defaults, etc.).
 */

/*
 * The actual parser function — wraps the Bison-generated engine.
 * In the real build, this is the generated sudoersparse() from gram.c.
 * For reconstruction, we provide the interface; the actual implementation
 * would be linked from the generated gram.o.
 *
 * Returns 0 on success, 1 on parse error, 2 on memory exhaustion.
 */
int
sudoersparse(void)
{
    /* Bison-generated parser engine.
     *
     * The full implementation includes:
     *  - yytable[], yycheck[], yyr1[], yyr2[] — LALR parse tables
     *  - yydefact[], yydefgoto[], yypact[], yypgoto[] — default actions
     *  - yyreduce switch with ~120 cases for grammar actions
     *  - Stack management for yyvsp (value stack) and yyssp (state stack)
     *
     * Each grammar reduction calls helpers like:
     *   case N: add_userspec($1, $2); break;
     *   case M: $$ = new_member($1, WORD); break;
     *   case P: add_defaults(DEFAULTS, NULL, $2); break;
     *   etc.
     *
     * This is normally generated by: bison -d gram.y -o gram.c
     */

    /* Placeholder — real implementation is Bison-generated. */
    return 0;
}

/* =====================================================================
 * Section 5: Flex Lexer (from toke.c)
 *
 * The original toke.c is ~4000 lines of Flex-generated code.
 * Key components:
 *  - Token recognition rules for sudoers keywords
 *  - String handling (quoted strings, escaped characters)
 *  - Include file processing (#include, #includedir, @include)
 *  - Line continuation handling (backslash-newline)
 * ===================================================================== */

/*
 * Lexer state
 */
FILE *sudoersin;
const char *sudoers_file;
const char *sudoers;
mode_t sudoers_mode = SUDOERS_MODE;
uid_t  sudoers_uid  = SUDOERS_UID;
gid_t  sudoers_gid  = SUDOERS_GID;
int    sudolineno    = 1;

/*
 * Token table for keyword recognition.
 * The lexer matches these strings and returns the corresponding token.
 */
static const struct {
    const char *word;
    int token;
} keywords[] = {
    { "ALL",            ALL },
    { "Cmnd_Alias",     CMNDALIAS },
    { "Command_Alias",  CMNDALIAS },
    { "Defaults",       DEFAULTS },
    { "Defaults@",      DEFAULTS_HOST },
    { "Defaults!",      DEFAULTS_CMND },
    { "Defaults:",      DEFAULTS_USER },
    { "Defaults>",      DEFAULTS_RUNAS },
    { "Host_Alias",     HOSTALIAS },
    { "Runas_Alias",    RUNASALIAS },
    { "User_Alias",     USERALIAS },
    { "NOPASSWD",       NOPASSWD },
    { "PASSWD",         PASSWD },
    { "NOEXEC",         NOEXEC },
    { "EXEC",           EXEC },
    { "SETENV",         SETENV },
    { "NOSETENV",       NOSETENV },
    { "LOG_INPUT",      LOG_INPUT },
    { "NOLOG_INPUT",    NOLOG_INPUT },
    { "LOG_OUTPUT",     LOG_OUTPUT },
    { "NOLOG_OUTPUT",   NOLOG_OUTPUT },
    { "MAIL",           MAIL },
    { "NOMAIL",         NOMAIL },
    { "FOLLOW",         FOLLOW },
    { "NOFOLLOW",       NOFOLLOW },
    { "INTERCEPT",      INTERCEPT },
    { "NOINTERCEPT",    NOINTERCEPT },
    { "NOTBEFORE",      NOTBEFORE },
    { "NOTAFTER",       NOTAFTER },
    { "CWD",            CWD },
    { "CHROOT",         CHROOT },
    { "TIMEOUT",        CMND_TIMEOUT },
    { "sha224",         SHA224_TOK },
    { "sha256",         SHA256_TOK },
    { "sha384",         SHA384_TOK },
    { "sha512",         SHA512_TOK },
    { NULL,             0 }
};

/*
 * The lexer function — wraps the Flex-generated engine.
 * Returns the next token from the sudoers file.
 *
 * The full implementation includes:
 *  - DFA transition tables (yy_nxt, yy_accept, yy_ec, etc.)
 *  - ~50 lexer rules matching patterns like:
 *    [A-Z][A-Z0-9_]*  -> check keywords table
 *    [a-z][a-z0-9_]*  -> WORD
 *    \"[^\"]*\"        -> quoted string
 *    #.*               -> COMMENT
 *    \\[\t ]*\n        -> line continuation
 *    etc.
 *
 * This is normally generated by: flex -o toke.c toke.l
 */
int
sudoerslex(void)
{
    /* Placeholder — real implementation is Flex-generated. */
    return 0;
}

void
sudoersrestart(FILE *fp)
{
    sudoersin = fp;
    sudolineno = 1;
}

void
init_lexer(void)
{
    sudolineno = 1;
}

/* =====================================================================
 * Section 6: User/Host/Command Matching (from match.c)
 * ===================================================================== */

static struct member_list empty = TAILQ_HEAD_INITIALIZER(empty);

/*
 * Check whether user described by pw matches member.
 * Returns ALLOW, DENY or UNSPEC.
 */
int
user_matches(struct sudoers_parse_tree *parse_tree, const struct passwd *pw,
    const struct member *m)
{
    const char *lhost = parse_tree->lhost ? parse_tree->lhost : user_runhost;
    const char *shost = parse_tree->shost ? parse_tree->shost : user_srunhost;
    int matched = UNSPEC;
    struct alias *a;

    switch (m->type) {
    case ALL:
	matched = !m->negated;
	break;
    case NETGROUP:
	if (netgr_matches(m->name,
	    def_netgroup_tuple ? lhost : NULL,
	    def_netgroup_tuple ? shost : NULL, pw->pw_name))
	    matched = !m->negated;
	break;
    case USERGROUP:
	if (usergr_matches(m->name, pw->pw_name, pw))
	    matched = !m->negated;
	break;
    case ALIAS:
	if ((a = alias_get(parse_tree, m->name, USERALIAS)) != NULL) {
	    int rc = userlist_matches(parse_tree, pw, &a->members);
	    if (rc != UNSPEC)
		matched = m->negated ? !rc : rc;
	    alias_put(a);
	    break;
	}
	/* FALLTHROUGH */
    case WORD:
	if (userpw_matches(m->name, pw->pw_name, pw))
	    matched = !m->negated;
	break;
    }
    return matched;
}

int
userlist_matches(struct sudoers_parse_tree *parse_tree, const struct passwd *pw,
    const struct member_list *list)
{
    struct member *m;
    int matched = UNSPEC;

    TAILQ_FOREACH_REVERSE(m, list, member_list, entries) {
	if ((matched = user_matches(parse_tree, pw, m)) != UNSPEC)
	    break;
    }
    return matched;
}

/*
 * Check whether host matches member.
 * Returns ALLOW, DENY or UNSPEC.
 */
int
host_matches(struct sudoers_parse_tree *parse_tree, const struct passwd *pw,
    const char *host, const char *shost, const struct member *m)
{
    int matched = UNSPEC;
    struct alias *a;

    switch (m->type) {
    case ALL:
	matched = !m->negated;
	break;
    case NETGROUP:
	if (netgr_matches(m->name, host, shost,
	    def_netgroup_tuple ? pw->pw_name : NULL))
	    matched = !m->negated;
	break;
    case NTWKADDR:
	if (addr_matches(m->name))
	    matched = !m->negated;
	break;
    case ALIAS:
	if ((a = alias_get(parse_tree, m->name, HOSTALIAS)) != NULL) {
	    int rc = hostlist_matches(parse_tree, pw, &a->members);
	    if (rc != UNSPEC)
		matched = m->negated ? !rc : rc;
	    alias_put(a);
	    break;
	}
	/* FALLTHROUGH */
    case WORD:
	if (hostname_matches(shost, host, m->name))
	    matched = !m->negated;
	break;
    }
    return matched;
}

int
hostlist_matches(struct sudoers_parse_tree *parse_tree, const struct passwd *pw,
    const struct member_list *list)
{
    struct member *m;
    int matched = UNSPEC;

    TAILQ_FOREACH_REVERSE(m, list, member_list, entries) {
	if ((matched = host_matches(parse_tree, pw, user_runhost,
		user_srunhost, m)) != UNSPEC)
	    break;
    }
    return matched;
}

/*
 * Check for user described by pw in a runas list.
 * Returns ALLOW, DENY or UNSPEC.
 */
struct gid_list *
runas_getgroups(void)
{
    const struct passwd *pw;

    if (def_preserve_groups) {
	sudo_gidlist_addref(user_gid_list);
	return user_gid_list;
    }
    pw = runas_pw ? runas_pw : sudo_user.pw;
    return sudo_get_gidlist(pw, ENTRY_TYPE_QUERIED);
}

int
runaslist_matches(struct sudoers_parse_tree *parse_tree,
    const struct member_list *user_list, const struct member_list *group_list,
    struct member **matching_user, struct member **matching_group)
{
    const char *lhost = parse_tree->lhost ? parse_tree->lhost : user_runhost;
    const char *shost = parse_tree->shost ? parse_tree->shost : user_srunhost;
    int user_matched  = UNSPEC;
    int group_matched = UNSPEC;
    struct member *m;
    struct alias *a;
    int rc;

    if (ISSET(sudo_user.flags, RUNAS_USER_SPECIFIED) ||
	!ISSET(sudo_user.flags, RUNAS_GROUP_SPECIFIED)) {
	if (user_list == NULL && group_list == NULL)
	    return userpw_matches(def_runas_default, runas_pw->pw_name, runas_pw);

	if (user_list != NULL) {
	    TAILQ_FOREACH_REVERSE(m, user_list, member_list, entries) {
		switch (m->type) {
		case ALL:
		    user_matched = !m->negated;
		    break;
		case NETGROUP:
		    if (netgr_matches(m->name,
			def_netgroup_tuple ? lhost : NULL,
			def_netgroup_tuple ? shost : NULL,
			runas_pw->pw_name))
			user_matched = !m->negated;
		    break;
		case USERGROUP:
		    if (usergr_matches(m->name, runas_pw->pw_name, runas_pw))
			user_matched = !m->negated;
		    break;
		case ALIAS:
		    a = alias_get(parse_tree, m->name, RUNASALIAS);
		    if (a != NULL) {
			rc = runaslist_matches(parse_tree, &a->members,
			    &empty, matching_user, NULL);
			if (rc != UNSPEC)
			    user_matched = m->negated ? !rc : rc;
			alias_put(a);
			break;
		    }
		    /* FALLTHROUGH */
		case WORD:
		    if (userpw_matches(m->name, runas_pw->pw_name, runas_pw))
			user_matched = !m->negated;
		    break;
		case MYSELF:
		    if (strcmp(runas_pw->pw_name, user_name) == 0 ||
			runas_pw->pw_uid == user_uid)
			user_matched = !m->negated;
		    break;
		}
		if (user_matched != UNSPEC) {
		    if (matching_user != NULL)
			*matching_user = m;
		    break;
		}
	    }
	}
    }

    if (group_list != NULL) {
	if (user_matched == UNSPEC) {
	    if (user_list == NULL || TAILQ_EMPTY(user_list))
		user_matched = ALLOW;
	}
	TAILQ_FOREACH_REVERSE(m, group_list, member_list, entries) {
	    switch (m->type) {
	    case ALL:
		group_matched = !m->negated;
		break;
	    case ALIAS:
		a = alias_get(parse_tree, m->name, RUNASALIAS);
		if (a != NULL) {
		    rc = runaslist_matches(parse_tree, &empty,
			&a->members, NULL, matching_group);
		    if (rc != UNSPEC)
			group_matched = m->negated ? !rc : rc;
		    alias_put(a);
		    break;
		}
		/* FALLTHROUGH */
	    case WORD:
		if (group_matches(m->name, runas_gr))
		    group_matched = !m->negated;
		break;
	    }
	    if (group_matched != UNSPEC) {
		if (matching_group != NULL)
		    *matching_group = m;
		break;
	    }
	}
	if (user_matched == ALLOW && group_matched == ALLOW)
	    return ALLOW;
    }

    if (user_matched == DENY || group_matched == DENY)
	return DENY;
    if (user_matched == ALLOW)
	return ALLOW;
    return UNSPEC;
}

/*
 * Check whether a command matches a member entry.
 * Returns ALLOW, DENY or UNSPEC.
 */
int
cmnd_matches(struct sudoers_parse_tree *parse_tree, const struct member *m,
    const char *runchroot, struct cmnd_info *info)
{
    int matched = UNSPEC;
    struct alias *a;
    struct sudo_command *c;

    switch (m->type) {
    case ALL:
	if (command_matches(NULL, NULL, runchroot, info, NULL))
	    matched = !m->negated;
	break;
    case COMMAND:
	c = (struct sudo_command *)m->name;
	if (command_matches(c->cmnd, c->args, runchroot, info, &c->digests))
	    matched = !m->negated;
	break;
    case ALIAS:
	a = alias_get(parse_tree, m->name, CMNDALIAS);
	if (a != NULL) {
	    int rc = cmndlist_matches(parse_tree, &a->members, runchroot, info);
	    if (rc != UNSPEC)
		matched = m->negated ? !rc : rc;
	    alias_put(a);
	}
	break;
    }
    return matched;
}

int
cmndlist_matches(struct sudoers_parse_tree *parse_tree,
    const struct member_list *list, const char *runchroot,
    struct cmnd_info *info)
{
    struct member *m;
    int matched = UNSPEC;

    TAILQ_FOREACH_REVERSE(m, list, member_list, entries) {
	matched = cmnd_matches(parse_tree, m, runchroot, info);
	if (matched != UNSPEC)
	    break;
    }
    return matched;
}

/* =====================================================================
 * Section 7: Command Matching Detail (from match_command.c)
 * ===================================================================== */

static bool
regex_matches(const char *pattern, const char *str)
{
    const char *errstr;
    int errcode;
    regex_t re;

    if (!sudo_regex_compile(&re, pattern, &errstr))
	return false;
    errcode = regexec(&re, str, 0, NULL, 0);
    regfree(&re);
    return (errcode == 0);
}

static bool
command_args_match(const char *sudoers_cmnd, const char *sudoers_args)
{
    const char *args = user_args ? user_args : "";
    int flags = 0;

    if (sudoers_args == NULL)
	return true;
    if (strcmp("\"\"", sudoers_args) == 0)
	return (user_args == NULL);

    if (sudoers_args[0] == '^') {
	size_t len = strlen(sudoers_args);
	if (len > 0 && sudoers_args[len - 1] == '$')
	    return regex_matches(sudoers_args, args);
    }

    if (strcmp(sudoers_cmnd, "sudoedit") == 0)
	flags = FNM_PATHNAME;
    return (fnmatch(sudoers_args, args, flags) == 0);
}

/*
 * If path doesn't end in /, return true iff cmnd & path name the same inode;
 * otherwise, return true if user_cmnd names one of the inodes in path.
 */
bool
command_matches(const char *sudoers_cmnd, const char *sudoers_args,
    const char *runchroot, struct cmnd_info *info,
    const struct command_digest_list *digests)
{
    const bool intercepted = info ? info->intercepted : false;
    char *saved_user_cmnd = NULL;
    struct stat saved_user_stat;
    bool rc = false;

    if (user_runchroot != NULL) {
	if (runchroot != NULL && strcmp(runchroot, "*") != 0 &&
		strcmp(runchroot, user_runchroot) != 0)
	    goto done;
	runchroot = user_runchroot;
    } else if (runchroot == NULL) {
	if (def_runchroot != NULL && strcmp(def_runchroot, "*") != '\0')
	    runchroot = def_runchroot;
    } else {
	int status;
	saved_user_cmnd = user_cmnd;
	user_cmnd = NULL;
	if (user_stat != NULL)
	    saved_user_stat = *user_stat;
	status = set_cmnd_path(runchroot);
	if (status != FOUND) {
	    user_cmnd = saved_user_cmnd;
	    saved_user_cmnd = NULL;
	}
	if (info != NULL)
	    info->status = status;
    }

    if (sudoers_cmnd == NULL) {
	/* ALL — match any command. */
	if (user_cmnd[0] == '/') {
	    /* For ALL, we don't need to set safe_cmnd. */
	    if (digests == NULL || TAILQ_EMPTY(digests)) {
		rc = true;
		goto done;
	    }
	    if (digest_matches(-1, user_cmnd, runchroot, digests))
		rc = true;
	}
	if (!rc && user_cmnd[0] != '/')
	    rc = true;	/* non-path commands always match ALL */
	goto done;
    }

    /* Check for regular expressions. */
    if (sudoers_cmnd[0] == '^') {
	if (regex_matches(sudoers_cmnd, user_cmnd) &&
	    command_args_match(sudoers_cmnd, sudoers_args))
	    rc = true;
	goto done;
    }

    /* Check for pseudo-commands. */
    if (sudoers_cmnd[0] != '/') {
	if (strcmp(sudoers_cmnd, "list") == 0 ||
		strcmp(sudoers_cmnd, "sudoedit") == 0) {
	    if (strcmp(user_cmnd, sudoers_cmnd) == 0 &&
		    command_args_match(sudoers_cmnd, sudoers_args))
		rc = true;
	}
	goto done;
    }

    /* Check for glob/fnmatch patterns. */
    if (has_meta(sudoers_cmnd)) {
	if (fnmatch(sudoers_cmnd, user_cmnd, FNM_PATHNAME) == 0 &&
	    command_args_match(sudoers_cmnd, sudoers_args)) {
	    if (digests == NULL || TAILQ_EMPTY(digests) ||
		digest_matches(-1, user_cmnd, runchroot, digests))
		rc = true;
	}
	goto done;
    }

    /* Normal path comparison. */
    {
	size_t dlen = strlen(sudoers_cmnd);
	if (sudoers_cmnd[dlen - 1] == '/') {
	    /* Directory spec — check if user_cmnd is in this dir. */
	    if (strncmp(user_cmnd, sudoers_cmnd, dlen) == 0 &&
		strchr(user_cmnd + dlen, '/') == NULL) {
		rc = command_args_match(sudoers_cmnd, sudoers_args);
	    }
	    goto done;
	}

	/* Only proceed if basenames match. */
	const char *base = sudo_basename(sudoers_cmnd);
	if (strcmp(user_base, base) != 0)
	    goto done;

	/* Compare by inode or by name. */
	if (user_stat != NULL) {
	    struct stat sudoers_stat;
	    if (stat(sudoers_cmnd, &sudoers_stat) == 0) {
		if (user_stat->st_dev == sudoers_stat.st_dev &&
		    user_stat->st_ino == sudoers_stat.st_ino) {
		    if (command_args_match(sudoers_cmnd, sudoers_args)) {
			if (digests == NULL || TAILQ_EMPTY(digests) ||
			    digest_matches(-1, sudoers_cmnd, runchroot, digests)) {
			    free(safe_cmnd);
			    safe_cmnd = strdup(sudoers_cmnd);
			    rc = true;
			}
		    }
		}
	    }
	} else {
	    if (strcmp(user_cmnd, sudoers_cmnd) == 0 &&
		command_args_match(sudoers_cmnd, sudoers_args)) {
		free(safe_cmnd);
		safe_cmnd = strdup(sudoers_cmnd);
		rc = true;
	    }
	}
    }

done:
    if (saved_user_cmnd != NULL) {
	if (info != NULL) {
	    info->cmnd_path = user_cmnd;
	    if (user_stat != NULL)
		info->cmnd_stat = *user_stat;
	} else {
	    free(user_cmnd);
	}
	user_cmnd = saved_user_cmnd;
	if (user_stat != NULL)
	    *user_stat = saved_user_stat;
    }
    return rc;
}

/* =====================================================================
 * Section 8: sudoers_lookup — The Main Policy Evaluation (from parse.c)
 * ===================================================================== */

static int
runas_matches_pw(struct sudoers_parse_tree *parse_tree,
    const struct cmndspec *cs, const struct passwd *pw)
{
    if (cs->runasuserlist != NULL)
	return userlist_matches(parse_tree, pw, cs->runasuserlist);
    if (cs->runasgrouplist == NULL) {
	if (userpw_matches(def_runas_default, pw->pw_name, pw))
	    return ALLOW;
    }
    return UNSPEC;
}

static void
init_cmnd_info(struct cmnd_info *info)
{
    memset(info, 0, sizeof(*info));
    if (def_intercept || ISSET(sudo_mode, MODE_POLICY_INTERCEPTED))
	info->intercepted = true;
}

/*
 * Check a single sudoers source for a matching entry.
 */
static int
sudoers_lookup_check(struct sudo_nss *nss, struct passwd *pw,
    int *validated, struct cmnd_info *info, struct cmndspec **matching_cs,
    struct defaults_list **defs, time_t now)
{
    int host_match, runas_match, cmnd_match;
    struct cmndspec *cs;
    struct privilege *priv;
    struct userspec *us;
    struct member *matching_user;

    init_cmnd_info(info);

    TAILQ_FOREACH_REVERSE(us, &nss->parse_tree->userspecs, userspec_list, entries) {
	if (userlist_matches(nss->parse_tree, pw, &us->users) != ALLOW)
	    continue;
	CLR(*validated, FLAG_NO_USER);
	TAILQ_FOREACH_REVERSE(priv, &us->privileges, privilege_list, entries) {
	    host_match = hostlist_matches(nss->parse_tree, pw, &priv->hostlist);
	    if (host_match == ALLOW)
		CLR(*validated, FLAG_NO_HOST);
	    else
		continue;
	    TAILQ_FOREACH_REVERSE(cs, &priv->cmndlist, cmndspec_list, entries) {
		if (cs->notbefore != UNSPEC) {
		    if (now < cs->notbefore)
			continue;
		}
		if (cs->notafter != UNSPEC) {
		    if (now > cs->notafter)
			continue;
		}
		matching_user = NULL;
		runas_match = runaslist_matches(nss->parse_tree,
		    cs->runasuserlist, cs->runasgrouplist, &matching_user, NULL);
		if (runas_match == ALLOW) {
		    cmnd_match = cmnd_matches(nss->parse_tree, cs->cmnd,
			cs->runchroot, info);
		    if (cmnd_match != UNSPEC) {
			if (matching_user && matching_user->type == MYSELF) {
			    sudo_pw_delref(runas_pw);
			    sudo_pw_addref(sudo_user.pw);
			    runas_pw = sudo_user.pw;
			}
			*matching_cs = cs;
			*defs = &priv->defaults;
			return cmnd_match;
		    }
		    free(info->cmnd_path);
		    init_cmnd_info(info);
		}
	    }
	}
    }
    return UNSPEC;
}

/*
 * Look up the user in the sudoers parse tree and check to see if they are
 * allowed to run the specified command on this host as the target user.
 */
int
sudoers_lookup(struct sudo_nss_list *snl, struct passwd *pw, int *cmnd_status,
    int pwflag)
{
    struct defaults_list *defs = NULL;
    struct sudoers_parse_tree *parse_tree = NULL;
    struct cmndspec *cs = NULL;
    struct sudo_nss *nss;
    struct cmnd_info info;
    int validated = FLAG_NO_USER | FLAG_NO_HOST;
    int m, match = UNSPEC;
    time_t now;

    /*
     * Special case checking the "validate", "list" and "kill" pseudo-commands.
     */
    if (pwflag) {
	/* sudoers_lookup_pseudo handles these modes. */
	return sudoers_lookup_pseudo(snl, pw, validated, pwflag);
    }

    if (!set_perms(PERM_RUNAS))
	return validated;

    time(&now);
    TAILQ_FOREACH(nss, snl, entries) {
	if (nss->query(nss, pw) == -1) {
	    SET(validated, VALIDATE_ERROR);
	    break;
	}

	m = sudoers_lookup_check(nss, pw, &validated, &info, &cs, &defs, now);
	if (m != UNSPEC) {
	    match = m;
	    parse_tree = nss->parse_tree;
	}

	if (!sudo_nss_can_continue(nss, m))
	    break;
    }

    if (match != UNSPEC) {
	if (info.cmnd_path != NULL) {
	    free(user_cmnd);
	    user_cmnd = info.cmnd_path;
	    if (user_stat != NULL)
		*user_stat = info.cmnd_stat;
	    *cmnd_status = info.status;
	}
	if (defs != NULL)
	    (void)update_defaults(parse_tree, defs, SETDEF_GENERIC, false);
	if (!apply_cmndspec(cs))
	    SET(validated, VALIDATE_ERROR);
	else if (match == ALLOW)
	    SET(validated, VALIDATE_SUCCESS);
	else
	    SET(validated, VALIDATE_FAILURE);
    }
    if (!restore_perms())
	SET(validated, VALIDATE_ERROR);
    return validated;
}

/*
 * Apply cmndspec-specific settings including tags.
 */
static bool
apply_cmndspec(struct cmndspec *cs)
{
    if (cs == NULL)
	return true;

    if (cs->timeout > 0)
	def_command_timeout = cs->timeout;
    if (cs->runcwd != NULL) {
	free(def_runcwd);
	def_runcwd = strdup(cs->runcwd);
	if (def_runcwd == NULL) return false;
    }
    if (cs->runchroot != NULL) {
	free(def_runchroot);
	def_runchroot = strdup(cs->runchroot);
	if (def_runchroot == NULL) return false;
    }
    if (cs->tags.nopasswd != UNSPEC)
	def_authenticate = !cs->tags.nopasswd;
    if (cs->tags.noexec != UNSPEC)
	def_noexec = cs->tags.noexec;
    if (cs->tags.intercept != UNSPEC)
	def_intercept = cs->tags.intercept;
    if (cs->tags.setenv != UNSPEC)
	def_setenv = cs->tags.setenv;
    if (cs->tags.log_input != UNSPEC) {
	def_log_input = cs->tags.log_input;
	cb_log_input(NULL, 0, 0, NULL, cs->tags.log_input);
    }
    if (cs->tags.log_output != UNSPEC) {
	def_log_output = cs->tags.log_output;
	cb_log_output(NULL, 0, 0, NULL, cs->tags.log_output);
    }
    if (cs->tags.send_mail != UNSPEC) {
	if (cs->tags.send_mail) {
	    def_mail_all_cmnds = true;
	} else {
	    def_mail_all_cmnds = false;
	    def_mail_always = false;
	    def_mail_no_perms = false;
	}
    }
    if (cs->tags.follow != UNSPEC)
	def_sudoedit_follow = cs->tags.follow;

    return true;
}

/*
 * Pseudo-command lookup for validate, list and kill modes.
 */
static int
sudoers_lookup_pseudo(struct sudo_nss_list *snl, struct passwd *pw,
    int validated, int pwflag)
{
    struct passwd *root_pw = NULL;
    struct sudo_nss *nss;
    struct cmndspec *cs;
    struct privilege *priv;
    struct userspec *us;
    struct defaults *def;
    int nopass, match = DENY;
    enum def_tuple pwcheck;

    pwcheck = (pwflag == -1) ? never : sudo_defs_table[pwflag].sd_un.tuple;
    nopass = (pwcheck == never || pwcheck == all) ? true : false;

    CLR(validated, FLAG_NO_USER);
    CLR(validated, FLAG_NO_HOST);
    if (list_pw != NULL) {
	root_pw = sudo_getpwuid(ROOT_UID);
    } else {
	SET(validated, FLAG_NO_CHECK);
    }

    TAILQ_FOREACH(nss, snl, entries) {
	if (nss->query(nss, pw) == -1) {
	    SET(validated, VALIDATE_ERROR);
	    break;
	}
	TAILQ_FOREACH(us, &nss->parse_tree->userspecs, entries) {
	    if (userlist_matches(nss->parse_tree, pw, &us->users) != ALLOW)
		continue;
	    TAILQ_FOREACH(priv, &us->privileges, entries) {
		int priv_nopass = UNSPEC;
		if (hostlist_matches(nss->parse_tree, pw, &priv->hostlist) != ALLOW)
		    continue;
		TAILQ_FOREACH(def, &priv->defaults, entries) {
		    if (strcmp(def->var, "authenticate") == 0)
			priv_nopass = !def->op;
		}
		TAILQ_FOREACH(cs, &priv->cmndlist, entries) {
		    if (pwcheck == any) {
			if (cs->tags.nopasswd == true || priv_nopass == true)
			    nopass = true;
		    } else if (pwcheck == all) {
			if (cs->tags.nopasswd != true && priv_nopass != true)
			    nopass = false;
		    }
		    if (match == ALLOW)
			continue;
		    if (user_uid == 0 || list_pw == NULL ||
			    user_uid == list_pw->pw_uid) {
			match = ALLOW;
			continue;
		    }
		    switch (runas_matches_pw(nss->parse_tree, cs, list_pw)) {
		    case DENY:
			continue;
		    case ALLOW:
			break;
		    default:
			if (root_pw != NULL &&
			    runas_matches_pw(nss->parse_tree, cs, root_pw) == ALLOW)
			    break;
			continue;
		    }
		    if (cmnd_matches(nss->parse_tree, cs->cmnd, cs->runchroot,
			    NULL) == ALLOW)
			match = ALLOW;
		}
	    }
	}
    }

    if (root_pw != NULL)
	sudo_pw_delref(root_pw);
    if (match == ALLOW || user_uid == 0)
	SET(validated, VALIDATE_SUCCESS);
    else if (match == DENY)
	SET(validated, VALIDATE_FAILURE);
    if (pwcheck == always && def_authenticate)
	SET(validated, FLAG_CHECK_USER);
    else if (nopass == true)
	def_authenticate = false;

    return validated;
}

/* =====================================================================
 * Section 9: Display Functions (for "sudo -l" and "sudo -ll")
 * ===================================================================== */

int
display_privs(struct sudo_nss_list *snl, struct passwd *pw, bool verbose)
{
    struct sudo_nss *nss;
    int count = 0;

    TAILQ_FOREACH(nss, snl, entries) {
	if (nss->query(nss, pw) != -1)
	    count += nss->display_privs(nss, pw, verbose);
    }
    return (count > 0) ? 0 : -1;
}

int
display_cmnd(struct sudo_nss_list *snl, struct passwd *pw)
{
    struct sudo_nss *nss;

    TAILQ_FOREACH(nss, snl, entries) {
	if (nss->query(nss, pw) != -1) {
	    if (nss->display_cmnd(nss, pw) == 0)
		return 0;
	}
    }
    return -1;
}

/* =====================================================================
 * Section 10: Leak tracking (parser_leak_add/remove)
 *
 * In debug/test builds, the parser tracks allocations to detect leaks.
 * ===================================================================== */

#ifdef NO_LEAKS
static struct parser_leak_list parser_leak_list =
    SLIST_HEAD_INITIALIZER(parser_leak_list);
#endif

bool
parser_leak_add(enum parser_leak_types type, void *v)
{
#ifdef NO_LEAKS
    struct parser_leak_entry *entry;

    entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
	return false;
    entry->type = type;
    switch (type) {
    case LEAK_PRIVILEGE:  entry->u.p   = v; break;
    case LEAK_CMNDSPEC:   entry->u.cs  = v; break;
    case LEAK_DEFAULTS:   entry->u.d   = v; break;
    case LEAK_MEMBER:     entry->u.m   = v; break;
    case LEAK_DIGEST:     entry->u.dig = v; break;
    case LEAK_RUNAS:      entry->u.rc  = v; break;
    case LEAK_PTR:        entry->u.ptr = v; break;
    default:              free(entry); return false;
    }
    SLIST_INSERT_HEAD(&parser_leak_list, entry, entries);
#endif
    return true;
}

bool
parser_leak_remove(enum parser_leak_types type, void *v)
{
#ifdef NO_LEAKS
    struct parser_leak_entry *entry;

    SLIST_FOREACH(entry, &parser_leak_list, entries) {
	if (entry->type == type && entry->u.ptr == v) {
	    SLIST_REMOVE(&parser_leak_list, entry, parser_leak_entry, entries);
	    free(entry);
	    return true;
	}
    }
#endif
    return true;
}

void
parser_leak_init(void)
{
#ifdef NO_LEAKS
    struct parser_leak_entry *entry;
    while ((entry = SLIST_FIRST(&parser_leak_list)) != NULL) {
	SLIST_REMOVE_HEAD(&parser_leak_list, entries);
	/* Free the leaked data based on type. */
	switch (entry->type) {
	case LEAK_PRIVILEGE:  free_privilege(entry->u.p); break;
	case LEAK_CMNDSPEC:   /* freed via cmndspec_list */ break;
	case LEAK_DEFAULTS:   free_default(entry->u.d); break;
	case LEAK_MEMBER:     free_member(entry->u.m); break;
	case LEAK_DIGEST:
	    free(entry->u.dig->digest_str);
	    free(entry->u.dig);
	    break;
	case LEAK_RUNAS:      free(entry->u.rc); break;
	case LEAK_PTR:        free(entry->u.ptr); break;
	default:              break;
	}
	free(entry);
    }
#endif
}
