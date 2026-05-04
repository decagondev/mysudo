/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1993-1996, 1998-2023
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
 * Sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F39502-99-1-0512.
 *
 * -----------------------------------------------------------------------
 * Consolidated reconstruction of sudo 1.9.13p2 main entry point.
 * Original code by Todd C. Miller; reconstruction by the mysudo project.
 * Sources merged: sudo.c, parse_args.c, conversation.c, load_plugins.c,
 * hooks.c, env_hooks.c, net_ifs.c, ttyname.c, limits.c, preserve_fds.c
 * macOS (Darwin) only.
 * -----------------------------------------------------------------------
 */

#include "include/sudo.h"

/* Additional headers needed by consolidated sources */
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/resource.h>
#include <stdarg.h>
#include <ctype.h>
#include <locale.h>
#include <dirent.h>
#include <getopt.h>
#include <dlfcn.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>

extern char **environ;

/* ===================================================================
 * Macro replacements per build rules
 * =================================================================== */

#ifndef ISSET
#define ISSET(x, y)	((x) & (y))
#endif
#ifndef SET
#define SET(x, y)	((x) |= (y))
#endif
#ifndef CLR
#define CLR(x, y)	((x) &= ~(y))
#endif

#define ROOT_UID		0
#define MAX_UID_T_LEN		10
#define W_EXITCODE(ret, sig)	((ret) << 8 | (sig))

#define GROUP_SOURCE_STATIC	0
#define GROUP_SOURCE_DYNAMIC	1
#define GROUP_SOURCE_ADAPTIVE	2

#ifndef nitems
#define nitems(_a)	(sizeof((_a)) / sizeof((_a)[0]))
#endif

#ifndef NBBY
#define NBBY 8
#endif

#define sudo_setbit(_a, _i)	((_a)[(_i) / NBBY] |= 1 << ((_i) % NBBY))
#define sudo_isset(_a, _i)	((_a)[(_i) / NBBY] & (1 << ((_i) % NBBY)))

#ifndef FALLTHROUGH
#if __has_attribute(fallthrough)
#define FALLTHROUGH __attribute__((fallthrough))
#else
#define FALLTHROUGH /* FALLTHROUGH */
#endif
#endif

/* IFF_LOOPBACK should exist on macOS, but just in case */
#ifndef IFF_LOOPBACK
#define IFF_LOOPBACK 0
#endif

#ifndef INET6_ADDRSTRLEN
#define INET6_ADDRSTRLEN 46
#endif

#ifndef INADDR_NONE
#define INADDR_NONE 0xffffffffU
#endif

/* ===================================================================
 * Sudo conf stubs/externs per build rules
 * =================================================================== */

/* sudo_conf_read is provided by libutil */
extern int sudo_conf_read_v1(const char *conf_file, int conf_types);
#define sudo_conf_read(_a, _b) sudo_conf_read_v1((_a), (_b))

#define SUDO_CONF_DEBUG		0x01
#define SUDO_CONF_PATHS		0x02
#define SUDO_CONF_PLUGINS	0x04
#define SUDO_CONF_SETTINGS	0x08
#define SUDO_CONF_ALL		0x0f

/* Stubs for sudo_conf accessors */
static inline bool sudo_conf_disable_coredump(void) { return true; }
static inline int  sudo_conf_group_source(void) { return GROUP_SOURCE_ADAPTIVE; }
static inline int  sudo_conf_max_groups(void) { return -1; }
static inline bool sudo_conf_probe_interfaces(void) { return true; }
static inline const char *sudo_conf_plugin_dir_path(void) { return _PATH_SUDO_PLUGIN_DIR; }

/* These are real externs from libutil */
extern struct sudo_conf_debug_file_list *sudo_conf_debug_files_v1(const char *progname);
#define sudo_conf_debug_files(_a) sudo_conf_debug_files_v1((_a))
/* sudo_debug_file and sudo_conf_debug_file_list defined in include/sudo.h */

/* plugin_info for load_plugins */
struct plugin_info {
    TAILQ_ENTRY(plugin_info) entries;
    char *path;
    char *symbol_name;
    char **options;
    unsigned int lineno;
};
TAILQ_HEAD(plugin_info_list, plugin_info);

extern struct plugin_info_list *sudo_conf_plugins_v1(void);
#define sudo_conf_plugins() sudo_conf_plugins_v1()

/* Extern utility functions from util/util.c */
extern int    sudo_strtobool_v1(const char *str);
#define sudo_strtobool(_a) sudo_strtobool_v1((_a))
extern long long sudo_strtonum(const char *str, long long minval, long long maxval, const char **errstr);
extern id_t   sudo_strtoid_v1(const char *str, const char **errstr);
#define sudo_strtoid(_a, _b) sudo_strtoid_v1((_a), (_b))
extern mode_t sudo_strtomode_v1(const char *str, const char **errstr);
#define sudo_strtomode(_a, _b) sudo_strtomode_v1((_a), (_b))
extern char  *sudo_new_key_val_v1(const char *key, const char *val);
#define sudo_new_key_val(_a, _b) sudo_new_key_val_v1((_a), (_b))
extern const char *sudo_strsplit_v1(const char *str, const char *endstr, const char *sep, const char **last);
#define sudo_strsplit(_a, _b, _c, _d) sudo_strsplit_v1((_a), (_b), (_c), (_d))
extern int    sudo_parse_gids_v1(const char *gidstr, const gid_t *basegid, gid_t **gidsp);
#define sudo_parse_gids(_a, _b, _c) sudo_parse_gids_v1((_a), (_b), (_c))
extern void   sudo_get_ttysize_v1(int *rowp, int *colp);
#define sudo_get_ttysize(_a, _b) sudo_get_ttysize_v1((_a), (_b))
extern struct sudo_event_base *sudo_ev_base_alloc_v1(void);
#define sudo_ev_base_alloc() sudo_ev_base_alloc_v1()
extern bool   sudo_term_is_raw_v1(int fd);
#define sudo_term_is_raw(_a) sudo_term_is_raw_v1((_a))
extern void   sudo_debug_update_fd_v1(int ofd, int nfd);
#define sudo_debug_update_fd(_a, _b) sudo_debug_update_fd_v1((_a), (_b))

/* sudo_ev wrappers -- provided by libutil event subsystem */
extern int sudo_ev_set(struct sudo_event *ev, int fd, int events,
    void (*callback)(int, int, void *), void *closure);
extern int sudo_ev_add(struct sudo_event_base *base, struct sudo_event *ev,
    const struct timespec *timo, bool tohead);
extern int sudo_ev_del(struct sudo_event_base *base, struct sudo_event *ev);
extern int sudo_ev_pending(struct sudo_event *ev, int events, struct timespec *ts);
extern int sudo_ev_get_fd(struct sudo_event *ev);
extern void sudo_ev_loopbreak(struct sudo_event_base *base);
extern void sudo_ev_free(struct sudo_event *ev);

/* sudo_dso wrappers -- provided by libutil */
#define SUDO_DSO_LAZY   RTLD_LAZY
#define SUDO_DSO_GLOBAL RTLD_GLOBAL
#define SUDO_DSO_NEXT   RTLD_NEXT
static inline void *sudo_dso_load(const char *path, int mode) { return dlopen(path, mode); }
static inline void *sudo_dso_findsym(void *handle, const char *sym) { return dlsym(handle, sym); }
static inline const char *sudo_dso_strerror(void) { return dlerror(); }
static inline int sudo_dso_unload(void *handle) { return dlclose(handle); }

/* sudo_lbuf -- provided by libutil */
typedef int (*sudo_lbuf_output_t)(const char *);
struct sudo_lbuf {
    sudo_lbuf_output_t output;
    char *buf;
    const char *continuation;
    int indent;
    int cols;
    int len;
    int size;
    bool error;
};
extern void sudo_lbuf_init_v1(struct sudo_lbuf *lbuf, sudo_lbuf_output_t output,
    int indent, const char *continuation, int cols);
#define sudo_lbuf_init(_a, _b, _c, _d, _e) sudo_lbuf_init_v1((_a), (_b), (_c), (_d), (_e))
extern void sudo_lbuf_destroy_v1(struct sudo_lbuf *lbuf);
#define sudo_lbuf_destroy(_a) sudo_lbuf_destroy_v1((_a))
extern bool sudo_lbuf_append_v1(struct sudo_lbuf *lbuf, const char *fmt, ...);
#define sudo_lbuf_append sudo_lbuf_append_v1
extern void sudo_lbuf_print_v1(struct sudo_lbuf *lbuf);
#define sudo_lbuf_print(_a) sudo_lbuf_print_v1((_a))

/* freezero -- provided by libutil or compat */
extern void sudo_freezero(void *p, size_t n);
#define freezero(_a, _b) sudo_freezero((_a), (_b))

/* sudo_warn_set_conversation -- stub */
static inline void sudo_warn_set_conversation(
    int (*conv)(int, const struct sudo_conv_message[], struct sudo_conv_reply[], struct sudo_conv_callback *))
{
    (void)conv;
}

/* Tty name dev resolution -- extern from libutil */
extern char *sudo_ttyname_dev_v1(dev_t tdev, char *name, size_t namelen);
#define sudo_ttyname_dev(_a, _b, _c) sudo_ttyname_dev_v1((_a), (_b), (_c))

/* strlcpy / strlcat -- macOS has them natively */

/* ===================================================================
 * Usage strings (from sudo_usage.h)
 * =================================================================== */

#define SUDO_USAGE0 " -h | -V"
#define SUDO_USAGE1 " -h | -K | -k | -V"
#define SUDO_USAGE2 " -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]"
#define SUDO_USAGE3 " -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command [arg ...]]"
#define SUDO_USAGE4 " [-ABbEHkNnPS] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i | -s] [command [arg ...]]"
#define SUDO_USAGE5 " -e [-ABkNnS] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] file ..."

#define CONFIGURE_ARGS "--with-password-timeout=0 --disable-setreuid --with-env-editor --with-pam --with-libraries=bsm --with-noexec=no --sysconfdir=/private/etc --without-lecture --enable-static-sudoers --with-rundir=/var/db/sudo"

/* ===================================================================
 * sudo_plugin_event_int -- internal event structure
 * =================================================================== */

struct sudo_plugin_event_int {
    struct sudo_event private;      /* must be first */
    int debug_instance;
    void *closure;
    sudo_ev_callback_t callback;
    struct sudo_plugin_event public;
};

/* __containerof -- macOS sys/cdefs.h may provide it */
#ifndef __containerof
#define __containerof(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#endif

/* ===================================================================
 * Global variables
 * =================================================================== */

struct plugin_container policy_plugin;
struct plugin_container_list io_plugins = TAILQ_HEAD_INITIALIZER(io_plugins);
struct plugin_container_list audit_plugins = TAILQ_HEAD_INITIALIZER(audit_plugins);
struct plugin_container_list approval_plugins = TAILQ_HEAD_INITIALIZER(approval_plugins);
struct user_details user_details;
const char *list_user;
int sudo_debug_instance = 0;
int tgetpass_flags;

static struct command_details command_details;
int sudo_mode;
static struct sudo_event_base *sudo_event_base;

struct sudo_gc_entry {
    SLIST_ENTRY(sudo_gc_entry) entries;
    enum sudo_gc_types type;
    union {
	char **vec;
	void *ptr;
    } u;
};
SLIST_HEAD(sudo_gc_list, sudo_gc_entry);
#ifdef NO_LEAKS
static struct sudo_gc_list sudo_gc_list = SLIST_HEAD_INITIALIZER(sudo_gc_list);
#endif

/* ===================================================================
 * Forward declarations
 * =================================================================== */

/* sudo.c local functions */
static void fix_fds(void);
static void sudo_check_suid(const char *path);
static char **get_user_info(struct user_details *);
static void command_info_to_details(char * const info[],
    struct command_details *details);
static void gc_init(void);

/* Policy plugin convenience functions. */
static void policy_open(void);
static void policy_close(int exit_status, int error);
static int policy_show_version(int verbose);
static bool policy_check(int argc, char * const argv[], char *env_add[],
    char **command_info[], char **run_argv[], char **run_envp[]);
static void policy_list(int argc, char * const argv[],
    int verbose, const char *user);
static void policy_validate(char * const argv[]);
static void policy_invalidate(int unlinkit);

/* I/O log plugin convenience functions. */
static bool iolog_open(char * const command_info[], int run_argc,
    char * const run_argv[], char * const run_envp[]);
static void iolog_close(int exit_status, int error);
static void iolog_show_version(int verbose, int argc, char * const argv[],
    char * const envp[]);
static void unlink_plugin(struct plugin_container_list *plugin_list, struct plugin_container *plugin);
static void free_plugin_container(struct plugin_container *plugin, bool ioplugin);

/* Audit plugin convenience functions. */
static void audit_open(void);
static void audit_close(int exit_status, int error);
static void audit_show_version(int verbose);

/* Approval plugin convenience functions. */
static void approval_show_version(int verbose);

/* Format plugin settings */
static char **format_plugin_settings(struct plugin_container *plugin);

/* parse_args.c local functions */
static _Noreturn void help(void);
static _Noreturn void usage_excl(void);
static _Noreturn void usage_excl_ticket(void);

/* parse_args.c statics */
static struct sudo_settings *sudo_settings_ptr;
static char * const *user_info_arr, * const *submit_argv, * const *submit_envp;
static int submit_optind;

/* pw_dup -- inline implementation */
static struct passwd *
pw_dup(const struct passwd *pw)
{
    struct passwd *newpw;
    size_t nlen, plen, dlen, glen, slen;

    nlen = strlen(pw->pw_name) + 1;
    plen = strlen(pw->pw_passwd) + 1;
    dlen = strlen(pw->pw_dir) + 1;
    glen = strlen(pw->pw_gecos) + 1;
    slen = strlen(pw->pw_shell) + 1;

    newpw = malloc(sizeof(*newpw) + nlen + plen + dlen + glen + slen);
    if (newpw == NULL)
	return NULL;

    *newpw = *pw;
    char *cp = (char *)(newpw + 1);
    newpw->pw_name = memcpy(cp, pw->pw_name, nlen); cp += nlen;
    newpw->pw_passwd = memcpy(cp, pw->pw_passwd, plen); cp += plen;
    newpw->pw_gecos = memcpy(cp, pw->pw_gecos, glen); cp += glen;
    newpw->pw_dir = memcpy(cp, pw->pw_dir, dlen); cp += dlen;
    newpw->pw_shell = memcpy(cp, pw->pw_shell, slen);

    return newpw;
}

/* exec_ptrace stubs -- no ptrace intercept on macOS */
void exec_ptrace_fix_flags(struct command_details *details) { (void)details; }
bool exec_ptrace_intercept_supported(void) { return false; }
bool exec_ptrace_subcmds_supported(void) { return false; }

/* ===================================================================
 * parse_args.c -- Argument parsing
 * =================================================================== */

/*
 * Mapping of command line options to name/value settings.
 * Do not reorder, indexes must match ARG_ defines in sudo.h.
 */
static struct sudo_settings sudo_settings_arr[] = {
    { "bsdauth_type" },
    { "login_class" },
    { "preserve_environment" },
    { "runas_group" },
    { "set_home" },
    { "run_shell" },
    { "login_shell" },
    { "ignore_ticket" },
    { "update_ticket" },
    { "prompt" },
    { "selinux_role" },
    { "selinux_type" },
    { "runas_user" },
    { "progname" },
    { "implied_shell" },
    { "preserve_groups" },
    { "noninteractive" },
    { "sudoedit" },
    { "closefrom" },
    { "network_addrs" },
    { "max_groups" },
    { "plugin_dir" },
    { "remote_host" },
    { "timeout" },
    { "cmnd_chroot" },
    { "cmnd_cwd" },
    { "askpass" },
    { "intercept_setid" },
    { "intercept_ptrace" },
    { "apparmor_profile" },
    { NULL }
};

struct environment {
    char **envp;
    size_t env_size;
    size_t env_len;
};

/*
 * Default flags allowed when running a command.
 */
#define DEFAULT_VALID_FLAGS	(MODE_BACKGROUND|MODE_PRESERVE_ENV|MODE_RESET_HOME|MODE_LOGIN_SHELL|MODE_NONINTERACTIVE|MODE_PRESERVE_GROUPS|MODE_SHELL)
#define EDIT_VALID_FLAGS	MODE_NONINTERACTIVE
#define LIST_VALID_FLAGS	(MODE_NONINTERACTIVE|MODE_LONG_LIST)
#define VALIDATE_VALID_FLAGS	MODE_NONINTERACTIVE

/* Option number for the --host long option due to ambiguity of the -h flag. */
#define OPT_HOSTNAME	256

static const char sudo_short_opts[] = "+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv";
static const char edit_short_opts[] = "+Aa:BC:c:D:g:h::KkNnp:R:r:ST:t:u:V";
static struct option sudo_long_opts[] = {
    /* sudo-specific long options */
    { "background",	no_argument,		NULL,	'b' },
    { "preserve-env",	optional_argument,	NULL,	'E' },
    { "edit",		no_argument,		NULL,	'e' },
    { "set-home",	no_argument,		NULL,	'H' },
    { "login",		no_argument,		NULL,	'i' },
    { "remove-timestamp", no_argument,		NULL,	'K' },
    { "list",		no_argument,		NULL,	'l' },
    { "preserve-groups", no_argument,		NULL,	'P' },
    { "shell",		no_argument,		NULL,	's' },
    { "other-user",	required_argument,	NULL,	'U' },
    { "validate",	no_argument,		NULL,	'v' },
    /* common long options */
    { "askpass",	no_argument,		NULL,	'A' },
    { "auth-type",	required_argument,	NULL,	'a' },
    { "bell",		no_argument,		NULL,	'B' },
    { "close-from",	required_argument,	NULL,	'C' },
    { "login-class",	required_argument,	NULL,	'c' },
    { "chdir",		required_argument,	NULL,	'D' },
    { "group",		required_argument,	NULL,	'g' },
    { "help",		no_argument,		NULL,	'h' },
    { "host",		required_argument,	NULL,	OPT_HOSTNAME },
    { "reset-timestamp", no_argument,		NULL,	'k' },
    { "no-update",	no_argument,		NULL,	'N' },
    { "non-interactive", no_argument,		NULL,	'n' },
    { "prompt",		required_argument,	NULL,	'p' },
    { "chroot",		required_argument,	NULL,	'R' },
    { "role",		required_argument,	NULL,	'r' },
    { "stdin",		no_argument,		NULL,	'S' },
    { "command-timeout",required_argument,	NULL,	'T' },
    { "type",		required_argument,	NULL,	't' },
    { "user",		required_argument,	NULL,	'u' },
    { "version",	no_argument,		NULL,	'V' },
    { NULL,		no_argument,		NULL,	'\0' },
};
static struct option *edit_long_opts = &sudo_long_opts[11];

/*
 * Insert a key=value pair into the specified environment.
 */
static void
env_insert(struct environment *e, char *pair)
{
    /* Make sure we have at least two slots free (one for NULL). */
    if (e->env_len + 1 >= e->env_size) {
	char **tmp;

	if (e->env_size == 0)
	    e->env_size = 16;
	tmp = reallocarray(e->envp, e->env_size, 2 * sizeof(char *));
	if (tmp == NULL)
	    sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
	e->envp = tmp;
	e->env_size *= 2;
    }
    e->envp[e->env_len++] = pair;
    e->envp[e->env_len] = NULL;
}

/*
 * Format as var=val and insert into the specified environment.
 */
static void
env_set(struct environment *e, char *var, char *val)
{
    char *pair;

    pair = sudo_new_key_val(var, val);
    if (pair == NULL) {
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
    }
    env_insert(e, pair);
}

/*
 * Parse a comma-separated list of env vars and add to the
 * specified environment.
 */
static void
parse_env_list(struct environment *e, char *list)
{
    char *cp, *last, *val;

    for ((cp = strtok_r(list, ",", &last)); cp != NULL;
	(cp = strtok_r(NULL, ",", &last))) {
	if (strchr(cp, '=') != NULL) {
	    sudo_warnx("invalid environment variable name: %s", cp);
	    usage();
	}
	if ((val = getenv(cp)) != NULL)
	    env_set(e, cp, val);
    }
}

static int
usage_err(const char *buf)
{
    return fputs(buf, stderr);
}

static int
usage_out(const char *buf)
{
    return fputs(buf, stdout);
}

/*
 * Display usage message.
 */
static void
display_usage(int (*output)(const char *))
{
    struct sudo_lbuf lbuf;
    const char *uvec[6];
    int i, ulen;

    if (strcmp(getprogname(), "sudoedit") == 0) {
	uvec[0] = SUDO_USAGE0;
	uvec[1] = &SUDO_USAGE5[3];
	uvec[2] = NULL;
    } else {
	uvec[0] = SUDO_USAGE1;
	uvec[1] = SUDO_USAGE2;
	uvec[2] = SUDO_USAGE3;
	uvec[3] = SUDO_USAGE4;
	uvec[4] = SUDO_USAGE5;
	uvec[5] = NULL;
    }

    ulen = (int)strlen(getprogname()) + 8;
    sudo_lbuf_init(&lbuf, output, ulen, NULL, user_details.ts_cols);
    for (i = 0; uvec[i] != NULL; i++) {
	sudo_lbuf_append(&lbuf, "usage: %s%s", getprogname(), uvec[i]);
	sudo_lbuf_print(&lbuf);
    }
    sudo_lbuf_destroy(&lbuf);
}

/*
 * Display usage message and exit.
 */
_Noreturn void
usage(void)
{
    display_usage(usage_err);
    exit(EXIT_FAILURE);
}

static _Noreturn void
usage_excl(void)
{
    sudo_warnx("%s",
	"Only one of the -e, -h, -i, -K, -l, -s, -v or -V options may be specified");
    usage();
}

static _Noreturn void
usage_excl_ticket(void)
{
    sudo_warnx("%s",
	"Only one of the -K, -k or -N options may be specified");
    usage();
}

static _Noreturn void
help(void)
{
    struct sudo_lbuf lbuf;
    const int indent = 32;
    const char *pname = getprogname();
    bool sudoedit = false;

    sudo_lbuf_init(&lbuf, usage_out, indent, NULL, user_details.ts_cols);
    if (strcmp(pname, "sudoedit") == 0) {
	sudoedit = true;
	sudo_lbuf_append(&lbuf, "%s - edit files as another user\n\n", pname);
    } else {
	sudo_lbuf_append(&lbuf, "%s - execute a command as another user\n\n", pname);
    }
    sudo_lbuf_print(&lbuf);

    display_usage(usage_out);

    sudo_lbuf_append(&lbuf, "%s", "\nOptions:\n");
    sudo_lbuf_append(&lbuf, "  -A, --askpass                 %s\n",
	"use a helper program for password prompting");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -b, --background              %s\n",
	    "run command in the background");
    }
    sudo_lbuf_append(&lbuf, "  -B, --bell                    %s\n",
	"ring bell when prompting");
    sudo_lbuf_append(&lbuf, "  -C, --close-from=num          %s\n",
	"close all file descriptors >= num");
    sudo_lbuf_append(&lbuf, "  -D, --chdir=directory         %s\n",
	"change the working directory before running command");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -E, --preserve-env            %s\n",
	    "preserve user environment when running command");
	sudo_lbuf_append(&lbuf, "      --preserve-env=list       %s\n",
	    "preserve specific environment variables");
	sudo_lbuf_append(&lbuf, "  -e, --edit                    %s\n",
	    "edit files instead of running a command");
    }
    sudo_lbuf_append(&lbuf, "  -g, --group=group             %s\n",
	"run command as the specified group name or ID");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -H, --set-home                %s\n",
	    "set HOME variable to target user's home dir");
    }
    sudo_lbuf_append(&lbuf, "  -h, --help                    %s\n",
	"display help message and exit");
    sudo_lbuf_append(&lbuf, "  -h, --host=host               %s\n",
	"run command on host (if supported by plugin)");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -i, --login                   %s\n",
	    "run login shell as the target user; a command may also be specified");
	sudo_lbuf_append(&lbuf, "  -K, --remove-timestamp        %s\n",
	    "remove timestamp file completely");
    }
    sudo_lbuf_append(&lbuf, "  -k, --reset-timestamp         %s\n",
	"invalidate timestamp file");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -l, --list                    %s\n",
	    "list user's privileges or check a specific command; use twice for longer format");
    }
    sudo_lbuf_append(&lbuf, "  -n, --non-interactive         %s\n",
	"non-interactive mode, no prompts are used");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -P, --preserve-groups         %s\n",
	    "preserve group vector instead of setting to target's");
    }
    sudo_lbuf_append(&lbuf, "  -p, --prompt=prompt           %s\n",
	"use the specified password prompt");
    sudo_lbuf_append(&lbuf, "  -R, --chroot=directory        %s\n",
	"change the root directory before running command");
    sudo_lbuf_append(&lbuf, "  -S, --stdin                   %s\n",
	"read password from standard input");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -s, --shell                   %s\n",
	    "run shell as the target user; a command may also be specified");
    }
    sudo_lbuf_append(&lbuf, "  -T, --command-timeout=timeout %s\n",
	"terminate command after the specified time limit");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -U, --other-user=user         %s\n",
	    "in list mode, display privileges for user");
    }
    sudo_lbuf_append(&lbuf, "  -u, --user=user               %s\n",
	"run command (or edit file) as specified user name or ID");
    sudo_lbuf_append(&lbuf, "  -V, --version                 %s\n",
	"display version information and exit");
    if (!sudoedit) {
	sudo_lbuf_append(&lbuf, "  -v, --validate                %s\n",
	    "update user's timestamp without running a command");
    }
    sudo_lbuf_append(&lbuf, "  --                            %s\n",
	"stop processing command line arguments");
    sudo_lbuf_print(&lbuf);
    sudo_lbuf_destroy(&lbuf);
    exit(EXIT_SUCCESS);
}

/*
 * Command line argument parsing.
 */
int
parse_args(int argc, char **argv, int *old_optind, int *nargc, char ***nargv,
    struct sudo_settings **settingsp, char ***env_addp)
{
    const char *progname, *short_opts = sudo_short_opts;
    struct option *long_opts = sudo_long_opts;
    struct environment extra_env;
    int mode = 0;
    int flags = 0;
    int valid_flags = DEFAULT_VALID_FLAGS;
    int ch, i;
    char *cp;

    /* Is someone trying something funny? */
    if (argc <= 0)
	usage();

    /* The plugin API includes the program name (either sudo or sudoedit). */
    progname = getprogname();
    sudo_settings_arr[ARG_PROGNAME].value = progname;

    /* First, check to see if we were invoked as "sudoedit". */
    if (strcmp(progname, "sudoedit") == 0) {
	mode = MODE_EDIT;
	sudo_settings_arr[ARG_SUDOEDIT].value = "true";
	valid_flags = EDIT_VALID_FLAGS;
	short_opts = edit_short_opts;
	long_opts = edit_long_opts;
    }

    /* Load local IP addresses and masks. */
    if (get_net_ifs(&cp) > 0)
	sudo_settings_arr[ARG_NET_ADDRS].value = cp;

    /* Set max_groups from sudo.conf. */
    i = sudo_conf_max_groups();
    if (i != -1) {
	if (asprintf(&cp, "%d", i) == -1)
	    sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
	sudo_settings_arr[ARG_MAX_GROUPS].value = cp;
    }

    /* Returns true if the last option string was "-h" */
#define got_host_flag	(optind > 1 && argv[optind - 1][0] == '-' && \
	    argv[optind - 1][1] == 'h' && argv[optind - 1][2] == '\0')

    /* Returns true if the last option string was "--" */
#define got_end_of_args	(optind > 1 && argv[optind - 1][0] == '-' && \
	    argv[optind - 1][1] == '-' && argv[optind - 1][2] == '\0')

    /* Returns true if next option is an environment variable */
#define is_envar (optind < argc && argv[optind][0] != '/' && \
	    argv[optind][0] != '=' && strchr(argv[optind], '=') != NULL)

    /* Space for environment variables is lazy allocated. */
    memset(&extra_env, 0, sizeof(extra_env));

    for (;;) {
	if ((ch = getopt_long(argc, argv, short_opts, long_opts, NULL)) != -1) {
	    switch (ch) {
		case 'A':
		    SET(tgetpass_flags, TGP_ASKPASS);
		    sudo_settings_arr[ARG_ASKPASS].value = "true";
		    break;
		case 'a':
		    /* BSD auth type -- not used on macOS builds but keep the slot */
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_BSDAUTH_TYPE].value != NULL)
			usage();
		    sudo_settings_arr[ARG_BSDAUTH_TYPE].value = optarg;
		    break;
		case 'b':
		    SET(flags, MODE_BACKGROUND);
		    break;
		case 'B':
		    SET(tgetpass_flags, TGP_BELL);
		    break;
		case 'C':
		    if (optarg == NULL || sudo_strtonum(optarg, 3, INT_MAX, NULL) == 0) {
			sudo_warnx("%s",
			    "the argument to -C must be a number greater than or equal to 3");
			usage();
		    }
		    if (sudo_settings_arr[ARG_CLOSEFROM].value != NULL)
			usage();
		    sudo_settings_arr[ARG_CLOSEFROM].value = optarg;
		    break;
		case 'c':
		    /* login class -- not used on macOS without login_cap.h */
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_LOGIN_CLASS].value != NULL)
			usage();
		    sudo_settings_arr[ARG_LOGIN_CLASS].value = optarg;
		    break;
		case 'D':
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_CWD].value != NULL)
			usage();
		    sudo_settings_arr[ARG_CWD].value = optarg;
		    break;
		case 'E':
		    if (optarg == NULL) {
			sudo_settings_arr[ARG_PRESERVE_ENVIRONMENT].value = "true";
			SET(flags, MODE_PRESERVE_ENV);
		    } else {
			parse_env_list(&extra_env, optarg);
		    }
		    break;
		case 'e':
		    if (mode && mode != MODE_EDIT)
			usage_excl();
		    mode = MODE_EDIT;
		    sudo_settings_arr[ARG_SUDOEDIT].value = "true";
		    valid_flags = EDIT_VALID_FLAGS;
		    break;
		case 'g':
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_RUNAS_GROUP].value != NULL)
			usage();
		    sudo_settings_arr[ARG_RUNAS_GROUP].value = optarg;
		    break;
		case 'H':
		    sudo_settings_arr[ARG_SET_HOME].value = "true";
		    SET(flags, MODE_RESET_HOME);
		    break;
		case 'h':
		    if (optarg == NULL) {
			if (got_host_flag && argv[optind] != NULL &&
			    argv[optind][0] != '-' && !is_envar) {
			    if (sudo_settings_arr[ARG_REMOTE_HOST].value != NULL)
				usage();
			    sudo_settings_arr[ARG_REMOTE_HOST].value = argv[optind++];
			    continue;
			}
			if (mode && mode != MODE_HELP) {
			    if (strcmp(progname, "sudoedit") != 0)
				usage_excl();
			}
			mode = MODE_HELP;
			valid_flags = 0;
			break;
		    }
		    FALLTHROUGH;
		case OPT_HOSTNAME:
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_REMOTE_HOST].value != NULL)
			usage();
		    sudo_settings_arr[ARG_REMOTE_HOST].value = optarg;
		    break;
		case 'i':
		    sudo_settings_arr[ARG_LOGIN_SHELL].value = "true";
		    SET(flags, MODE_LOGIN_SHELL);
		    break;
		case 'K':
		    if (mode && mode != MODE_KILL)
			usage_excl();
		    mode = MODE_KILL;
		    valid_flags = 0;
		    FALLTHROUGH;
		case 'k':
		    if (sudo_settings_arr[ARG_UPDATE_TICKET].value != NULL)
			usage_excl_ticket();
		    sudo_settings_arr[ARG_IGNORE_TICKET].value = "true";
		    break;
		case 'l':
		    if (mode) {
			if (mode == MODE_LIST)
			    SET(flags, MODE_LONG_LIST);
			else
			    usage_excl();
		    }
		    mode = MODE_LIST;
		    valid_flags = LIST_VALID_FLAGS;
		    break;
		case 'N':
		    if (sudo_settings_arr[ARG_IGNORE_TICKET].value != NULL)
			usage_excl_ticket();
		    sudo_settings_arr[ARG_UPDATE_TICKET].value = "false";
		    break;
		case 'n':
		    SET(flags, MODE_NONINTERACTIVE);
		    sudo_settings_arr[ARG_NONINTERACTIVE].value = "true";
		    break;
		case 'P':
		    sudo_settings_arr[ARG_PRESERVE_GROUPS].value = "true";
		    SET(flags, MODE_PRESERVE_GROUPS);
		    break;
		case 'p':
		    /* An empty prompt is allowed. */
		    if (optarg == NULL)
			usage();
		    if (sudo_settings_arr[ARG_PROMPT].value != NULL)
			usage();
		    sudo_settings_arr[ARG_PROMPT].value = optarg;
		    break;
		case 'R':
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_CHROOT].value != NULL)
			usage();
		    sudo_settings_arr[ARG_CHROOT].value = optarg;
		    break;
		case 'r':
		    /* SELinux role -- not used on macOS */
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_SELINUX_ROLE].value != NULL)
			usage();
		    sudo_settings_arr[ARG_SELINUX_ROLE].value = optarg;
		    break;
		case 't':
		    /* SELinux type -- not used on macOS */
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_SELINUX_TYPE].value != NULL)
			usage();
		    sudo_settings_arr[ARG_SELINUX_TYPE].value = optarg;
		    break;
		case 'T':
		    if (optarg == NULL)
			usage();
		    if (sudo_settings_arr[ARG_TIMEOUT].value != NULL)
			usage();
		    sudo_settings_arr[ARG_TIMEOUT].value = optarg;
		    break;
		case 'S':
		    SET(tgetpass_flags, TGP_STDIN);
		    break;
		case 's':
		    sudo_settings_arr[ARG_USER_SHELL].value = "true";
		    SET(flags, MODE_SHELL);
		    break;
		case 'U':
		    if (optarg == NULL || list_user != NULL || *optarg == '\0')
			usage();
		    list_user = optarg;
		    break;
		case 'u':
		    if (optarg == NULL || *optarg == '\0')
			usage();
		    if (sudo_settings_arr[ARG_RUNAS_USER].value != NULL)
			usage();
		    sudo_settings_arr[ARG_RUNAS_USER].value = optarg;
		    break;
		case 'v':
		    if (mode && mode != MODE_VALIDATE)
			usage_excl();
		    mode = MODE_VALIDATE;
		    valid_flags = VALIDATE_VALID_FLAGS;
		    break;
		case 'V':
		    if (mode && mode != MODE_VERSION) {
			if (strcmp(progname, "sudoedit") != 0)
			    usage_excl();
		    }
		    mode = MODE_VERSION;
		    valid_flags = 0;
		    break;
		default:
		    usage();
	    }
	} else if (!got_end_of_args && is_envar) {
	    env_insert(&extra_env, argv[optind]);
	    optind++;
	} else {
	    break;
	}
    }

    argc -= optind;
    argv += optind;
    *old_optind = optind;

    if (!mode) {
	if (sudo_settings_arr[ARG_IGNORE_TICKET].value != NULL) {
	    if (argc == 0 && !ISSET(flags, MODE_SHELL|MODE_LOGIN_SHELL)) {
		mode = MODE_INVALIDATE;
		sudo_settings_arr[ARG_IGNORE_TICKET].value = NULL;
		valid_flags = 0;
	    }
	}
	if (!mode)
	    mode = MODE_RUN;
    }

    if (argc > 0 && mode == MODE_LIST)
	mode = MODE_CHECK;

    if (ISSET(flags, MODE_LOGIN_SHELL)) {
	if (ISSET(flags, MODE_SHELL)) {
	    sudo_warnx("%s",
		"you may not specify both the -i and -s options");
	    usage();
	}
	if (ISSET(flags, MODE_PRESERVE_ENV)) {
	    sudo_warnx("%s",
		"you may not specify both the -i and -E options");
	    usage();
	}
	SET(flags, MODE_SHELL);
    }
    if ((flags & valid_flags) != flags)
	usage();
    if (mode == MODE_EDIT &&
       (ISSET(flags, MODE_PRESERVE_ENV) || extra_env.env_len != 0)) {
	if (ISSET(mode, MODE_PRESERVE_ENV))
	    sudo_warnx("%s", "the -E option is not valid in edit mode");
	if (extra_env.env_len != 0)
	    sudo_warnx("%s",
		"you may not specify environment variables in edit mode");
	usage();
    }
    if ((sudo_settings_arr[ARG_RUNAS_USER].value != NULL ||
	 sudo_settings_arr[ARG_RUNAS_GROUP].value != NULL) &&
	!ISSET(mode, MODE_EDIT | MODE_RUN | MODE_CHECK | MODE_VALIDATE)) {
	usage();
    }
    if (list_user != NULL && mode != MODE_LIST && mode != MODE_CHECK) {
	sudo_warnx("%s",
	    "the -U option may only be used with the -l option");
	usage();
    }
    if (ISSET(tgetpass_flags, TGP_STDIN) && ISSET(tgetpass_flags, TGP_ASKPASS)) {
	sudo_warnx("%s", "the -A and -S options may not be used together");
	usage();
    }
    if ((argc == 0 && mode == MODE_EDIT) ||
	(argc > 0 && !ISSET(mode, MODE_RUN | MODE_EDIT | MODE_CHECK)))
	usage();
    if (argc == 0 && mode == MODE_RUN && !ISSET(flags, MODE_SHELL)) {
	SET(flags, (MODE_IMPLIED_SHELL | MODE_SHELL));
	sudo_settings_arr[ARG_IMPLIED_SHELL].value = "true";
    }

    sudo_settings_arr[ARG_PLUGIN_DIR].value = sudo_conf_plugin_dir_path();

    if (exec_ptrace_intercept_supported())
	sudo_settings_arr[ARG_INTERCEPT_SETID].value = "true";
    if (exec_ptrace_subcmds_supported())
	sudo_settings_arr[ARG_INTERCEPT_PTRACE].value = "true";

    if (mode == MODE_HELP)
	help();

    /*
     * For shell mode we need to rewrite argv.
     */
    if (ISSET(flags, MODE_SHELL|MODE_LOGIN_SHELL) && ISSET(mode, MODE_RUN)) {
	char **av, *cmnd = NULL;
	int ac = 1;

	if (argc != 0) {
	    char *src, *dst;
	    size_t size = 0;

	    for (av = argv; *av != NULL; av++)
		size += strlen(*av) + 1;
	    if (size == 0 || (cmnd = reallocarray(NULL, size, 2)) == NULL)
		sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
	    if (!gc_add(GC_PTR, cmnd))
		exit(EXIT_FAILURE);

	    for (dst = cmnd, av = argv; *av != NULL; av++) {
		for (src = *av; *src != '\0'; src++) {
		    if (!isalnum((unsigned char)*src) && *src != '_' && *src != '-' && *src != '$')
			*dst++ = '\\';
		    *dst++ = *src;
		}
		*dst++ = ' ';
	    }
	    if (cmnd != dst)
		dst--;
	    *dst = '\0';

	    ac += 2;
	}

	av = reallocarray(NULL, ac + 1, sizeof(char *));
	if (av == NULL)
	    sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
	if (!gc_add(GC_PTR, av))
	    exit(EXIT_FAILURE);

	av[0] = (char *)user_details.shell;
	if (cmnd != NULL) {
	    av[1] = (char *)"-c";
	    av[2] = cmnd;
	}
	av[ac] = NULL;

	argv = av;
	argc = ac;
    }

    /*
     * For sudoedit we need to rewrite argv.
     */
    if (mode == MODE_EDIT) {
	char **av;
	int ac;

	av = reallocarray(NULL, argc + 2, sizeof(char *));
	if (av == NULL)
	    sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
	if (!gc_add(GC_PTR, av))
	    exit(EXIT_FAILURE);

	av[0] = (char *)"sudoedit";
	for (ac = 0; argv[ac] != NULL; ac++) {
	    av[ac + 1] = argv[ac];
	}
	av[++ac] = NULL;

	argv = av;
	argc = ac;
    }

    *settingsp = sudo_settings_arr;
    *env_addp = extra_env.envp;
    *nargc = argc;
    *nargv = argv;
    return (mode | flags);
}

/* ===================================================================
 * conversation.c -- Conversation functions
 * =================================================================== */

/*
 * Sudo conversation function.
 */
int
sudo_conversation(int num_msgs, const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[], struct sudo_conv_callback *callback)
{
    char *pass;
    int n;

    for (n = 0; n < num_msgs; n++) {
	const struct sudo_conv_message *msg = &msgs[n];
	int flags = tgetpass_flags;
	FILE *fp = stdout;

	switch (msg->msg_type & 0xff) {
	    case SUDO_CONV_PROMPT_ECHO_ON:
		SET(flags, TGP_ECHO);
		goto read_pass;
	    case SUDO_CONV_PROMPT_MASK:
		SET(flags, TGP_MASK);
		FALLTHROUGH;
	    case SUDO_CONV_PROMPT_ECHO_OFF:
		if (ISSET(msg->msg_type, SUDO_CONV_PROMPT_ECHO_OK))
		    SET(flags, TGP_NOECHO_TRY);
	    read_pass:
		if (replies == NULL)
		    goto err;
		pass = tgetpass(msg->msg, msg->timeout, flags, callback);
		if (pass == NULL)
		    goto err;
		replies[n].reply = strdup(pass);
		if (replies[n].reply == NULL) {
		    sudo_fatalx("%s: %s", "sudo_conversation",
			"unable to allocate memory");
		}
		explicit_bzero(pass, strlen(pass));
		break;
	    case SUDO_CONV_ERROR_MSG:
		fp = stderr;
		FALLTHROUGH;
	    case SUDO_CONV_INFO_MSG:
		if (msg->msg != NULL) {
		    size_t len = strlen(msg->msg);
		    const char *crnl = NULL;
		    bool written = false;
		    int ttyfd = -1;
		    bool raw_tty = false;

		    if (ISSET(msg->msg_type, SUDO_CONV_PREFER_TTY) &&
			    !ISSET(tgetpass_flags, TGP_STDIN)) {
			ttyfd = open(_PATH_TTY, O_WRONLY);
			raw_tty = sudo_term_is_raw(ttyfd);
		    } else {
			raw_tty = sudo_term_is_raw(fileno(fp));
		    }
		    if (len != 0 && raw_tty) {
			if (msg->msg[len - 1] == '\n') {
			    if (len == 1 || msg->msg[len - 2] != '\r') {
				len--;
				crnl = "\r\n";
			    }
			}
		    }
		    if (ttyfd != -1) {
			if ((len == 0 || write(ttyfd, msg->msg, len) != -1) &&
				(crnl == NULL || write(ttyfd, crnl, 2) != -1)) {
			    written = true;
			}
			close(ttyfd);
		    }
		    if (!written) {
			if (len != 0 && fwrite(msg->msg, 1, len, fp) == 0)
			    goto err;
			if (crnl != NULL && fwrite(crnl, 1, 2, fp) == 0)
			    goto err;
		    }
		}
		break;
	    default:
		goto err;
	}
    }

    return 0;

err:
    if (replies != NULL) {
	do {
	    struct sudo_conv_reply *repl = &replies[n];
	    if (repl->reply == NULL)
		continue;
	    freezero(repl->reply, strlen(repl->reply));
	    repl->reply = NULL;
	} while (n--);
    }

    return -1;
}

int
sudo_conversation_1_7(int num_msgs, const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[])
{
    return sudo_conversation(num_msgs, msgs, replies, NULL);
}

int
sudo_conversation_printf(int msg_type, const char *fmt, ...)
{
    const char *crnl = NULL;
    FILE *ttyfp = NULL;
    FILE *fp = stdout;
    char fmt2[1024];
    va_list ap;
    int len;

    if (ISSET(msg_type, SUDO_CONV_PREFER_TTY) &&
	    !ISSET(tgetpass_flags, TGP_STDIN)) {
	ttyfp = fopen(_PATH_TTY, "w");
    }

    switch (msg_type & 0xff) {
    case SUDO_CONV_ERROR_MSG:
	fp = stderr;
	FALLTHROUGH;
    case SUDO_CONV_INFO_MSG:
	len = strlen(fmt);
	if (sudo_term_is_raw(fileno(ttyfp ? ttyfp : fp))) {
	    if (len < (ssize_t)sizeof(fmt2) && len > 0 && fmt[len - 1] == '\n') {
		if (len == 1 || fmt[len - 2] != '\r') {
		    memcpy(fmt2, fmt, len - 1);
		    fmt2[len - 1] = '\0';
		    fmt = fmt2;
		    crnl = "\r\n";
		}
	    }
	}
	va_start(ap, fmt);
	len = vfprintf(ttyfp ? ttyfp : fp, fmt, ap);
	va_end(ap);
	if (len >= 0 && crnl != NULL) {
	    len += fwrite(crnl, 1, 2, ttyfp ? ttyfp : fp);
	}
	break;
    default:
	len = -1;
	errno = EINVAL;
	break;
    }

    if (ttyfp != NULL)
	fclose(ttyfp);

    return len;
}

/* ===================================================================
 * hooks.c -- Hook infrastructure
 * =================================================================== */

/* Singly linked hook list. */
struct sudo_hook_entry {
    SLIST_ENTRY(sudo_hook_entry) entries;
    union {
	sudo_hook_fn_t generic_fn;
	sudo_hook_fn_setenv_t setenv_fn;
	sudo_hook_fn_unsetenv_t unsetenv_fn;
	sudo_hook_fn_getenv_t getenv_fn;
	sudo_hook_fn_putenv_t putenv_fn;
    } u;
    void *closure;
};
SLIST_HEAD(sudo_hook_list, sudo_hook_entry);

static struct sudo_hook_list sudo_hook_setenv_list =
    SLIST_HEAD_INITIALIZER(sudo_hook_setenv_list);
static struct sudo_hook_list sudo_hook_unsetenv_list =
    SLIST_HEAD_INITIALIZER(sudo_hook_unsetenv_list);
static struct sudo_hook_list sudo_hook_getenv_list =
    SLIST_HEAD_INITIALIZER(sudo_hook_getenv_list);
static struct sudo_hook_list sudo_hook_putenv_list =
    SLIST_HEAD_INITIALIZER(sudo_hook_putenv_list);

int
process_hooks_setenv(const char *name, const char *value, int overwrite)
{
    struct sudo_hook_entry *hook;
    int rc = SUDO_HOOK_RET_NEXT;

    SLIST_FOREACH(hook, &sudo_hook_setenv_list, entries) {
	rc = hook->u.setenv_fn(name, value, overwrite, hook->closure);
	if (rc == SUDO_HOOK_RET_STOP || rc == SUDO_HOOK_RET_ERROR)
	    break;
    }
    return rc;
}

int
process_hooks_putenv(char *string)
{
    struct sudo_hook_entry *hook;
    int rc = SUDO_HOOK_RET_NEXT;

    SLIST_FOREACH(hook, &sudo_hook_putenv_list, entries) {
	rc = hook->u.putenv_fn(string, hook->closure);
	if (rc == SUDO_HOOK_RET_STOP || rc == SUDO_HOOK_RET_ERROR)
	    break;
    }
    return rc;
}

int
process_hooks_getenv(const char *name, char **value)
{
    struct sudo_hook_entry *hook;
    char *val = NULL;
    int rc = SUDO_HOOK_RET_NEXT;

    SLIST_FOREACH(hook, &sudo_hook_getenv_list, entries) {
	rc = hook->u.getenv_fn(name, &val, hook->closure);
	if (rc == SUDO_HOOK_RET_STOP || rc == SUDO_HOOK_RET_ERROR)
	    break;
    }
    if (val != NULL)
	*value = val;
    return rc;
}

int
process_hooks_unsetenv(const char *name)
{
    struct sudo_hook_entry *hook;
    int rc = SUDO_HOOK_RET_NEXT;

    SLIST_FOREACH(hook, &sudo_hook_unsetenv_list, entries) {
	rc = hook->u.unsetenv_fn(name, hook->closure);
	if (rc == SUDO_HOOK_RET_STOP || rc == SUDO_HOOK_RET_ERROR)
	    break;
    }
    return rc;
}

static int
register_hook_internal(struct sudo_hook_list *head,
    int (*hook_fn)(), void *closure)
{
    struct sudo_hook_entry *hook;

    if ((hook = calloc(1, sizeof(*hook))) == NULL) {
	return -1;
    }
    hook->u.generic_fn = hook_fn;
    hook->closure = closure;
    SLIST_INSERT_HEAD(head, hook, entries);

    return 0;
}

int
register_hook(struct sudo_hook *hook)
{
    int ret;

    if (SUDO_API_VERSION_GET_MAJOR(hook->hook_version) != SUDO_HOOK_VERSION_MAJOR) {
	errno = EINVAL;
	ret = -1;
    } else {
	switch (hook->hook_type) {
	    case SUDO_HOOK_GETENV:
		ret = register_hook_internal(&sudo_hook_getenv_list,
		    hook->hook_fn, hook->closure);
		break;
	    case SUDO_HOOK_PUTENV:
		ret = register_hook_internal(&sudo_hook_putenv_list,
		    hook->hook_fn, hook->closure);
		break;
	    case SUDO_HOOK_SETENV:
		ret = register_hook_internal(&sudo_hook_setenv_list,
		    hook->hook_fn, hook->closure);
		break;
	    case SUDO_HOOK_UNSETENV:
		ret = register_hook_internal(&sudo_hook_unsetenv_list,
		    hook->hook_fn, hook->closure);
		break;
	    default:
		errno = ENOTSUP;
		ret = 1;
		break;
	}
    }

    return ret;
}

static void
deregister_hook_internal(struct sudo_hook_list *head,
    int (*hook_fn)(), void *closure)
{
    struct sudo_hook_entry *hook, *prev = NULL;

    SLIST_FOREACH(hook, head, entries) {
	if (hook->u.generic_fn == hook_fn && hook->closure == closure) {
	    if (prev == NULL)
		SLIST_REMOVE_HEAD(head, entries);
	    else
		SLIST_REMOVE_AFTER(prev, entries);
	    free(hook);
	    break;
	}
	prev = hook;
    }
}

int
deregister_hook(struct sudo_hook *hook)
{
    int ret = 0;

    if (SUDO_API_VERSION_GET_MAJOR(hook->hook_version) != SUDO_HOOK_VERSION_MAJOR) {
	ret = -1;
    } else {
	switch (hook->hook_type) {
	    case SUDO_HOOK_GETENV:
		deregister_hook_internal(&sudo_hook_getenv_list, hook->hook_fn,
		    hook->closure);
		break;
	    case SUDO_HOOK_PUTENV:
		deregister_hook_internal(&sudo_hook_putenv_list, hook->hook_fn,
		    hook->closure);
		break;
	    case SUDO_HOOK_SETENV:
		deregister_hook_internal(&sudo_hook_setenv_list, hook->hook_fn,
		    hook->closure);
		break;
	    case SUDO_HOOK_UNSETENV:
		deregister_hook_internal(&sudo_hook_unsetenv_list, hook->hook_fn,
		    hook->closure);
		break;
	    default:
		ret = 1;
		break;
	}
    }

    return ret;
}

/* ===================================================================
 * env_hooks.c -- Environment hooks
 * =================================================================== */

static char **priv_environ;

char *
getenv_unhooked(const char *name)
{
    char **ep, *val = NULL;
    size_t namelen = 0;

    while (name[namelen] != '\0' && name[namelen] != '=')
	namelen++;
    for (ep = environ; *ep != NULL; ep++) {
	if (strncmp(*ep, name, namelen) == 0 && (*ep)[namelen] == '=') {
	    val = *ep + namelen + 1;
	    break;
	}
    }
    return val;
}

/*
 * NOTE: We do NOT override getenv/setenv/putenv/unsetenv here.
 * Those overrides are in env_hooks.c in the original build and are
 * linked via the shared object. In the consolidated build, the hook
 * processing functions are available for plugins to call via the
 * hook registration API.
 */

/* ===================================================================
 * net_ifs.c -- Network interfaces (getifaddrs version for macOS)
 * =================================================================== */

int
get_net_ifs(char **addrinfo_out)
{
    struct ifaddrs *ifa, *ifaddrs;
    struct sockaddr_in *sin4;
    struct sockaddr_in6 *sin6;
    char addrstr[INET6_ADDRSTRLEN], maskstr[INET6_ADDRSTRLEN];
    char *addrinfo = NULL;
    int len, num_interfaces = 0;
    size_t ailen;
    char *cp;

    if (!sudo_conf_probe_interfaces())
	return 0;

    if (getifaddrs(&ifaddrs) == -1)
	return -1;

    /* Allocate space for the interfaces info string. */
    for (ifa = ifaddrs; ifa != NULL; ifa = ifa->ifa_next) {
	if (ifa->ifa_addr == NULL || ifa->ifa_netmask == NULL ||
	    !ISSET(ifa->ifa_flags, IFF_UP) || ISSET(ifa->ifa_flags, IFF_LOOPBACK))
	    continue;

	switch (ifa->ifa_addr->sa_family) {
	    case AF_INET:
	    case AF_INET6:
		num_interfaces++;
		break;
	}
    }
    if (num_interfaces == 0)
	goto done;
    ailen = num_interfaces * 2 * INET6_ADDRSTRLEN;
    if ((cp = malloc(ailen)) == NULL) {
	goto bad;
    }
    addrinfo = cp;

    for (ifa = ifaddrs; ifa != NULL; ifa = ifa->ifa_next) {
	if (ifa->ifa_addr == NULL || ifa->ifa_netmask == NULL ||
	    !ISSET(ifa->ifa_flags, IFF_UP) || ISSET(ifa->ifa_flags, IFF_LOOPBACK))
		continue;

	switch (ifa->ifa_addr->sa_family) {
	case AF_INET:
	    sin4 = (struct sockaddr_in *)ifa->ifa_addr;
	    if (sin4->sin_addr.s_addr == INADDR_ANY || sin4->sin_addr.s_addr == INADDR_NONE) {
		continue;
	    }
	    if (inet_ntop(AF_INET, &sin4->sin_addr, addrstr, sizeof(addrstr)) == NULL) {
		continue;
	    }
	    sin4 = (struct sockaddr_in *)ifa->ifa_netmask;
	    if (inet_ntop(AF_INET, &sin4->sin_addr, maskstr, sizeof(maskstr)) == NULL) {
		continue;
	    }
	    break;
	case AF_INET6:
	    sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
	    if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
		continue;
	    }
	    if (inet_ntop(AF_INET6, &sin6->sin6_addr, addrstr, sizeof(addrstr)) == NULL) {
		continue;
	    }
	    sin6 = (struct sockaddr_in6 *)ifa->ifa_netmask;
	    if (inet_ntop(AF_INET6, &sin6->sin6_addr, maskstr, sizeof(maskstr)) == NULL) {
		continue;
	    }
	    break;
	default:
	    continue;
	}

	len = snprintf(cp, ailen, "%s%s/%s",
	    cp == addrinfo ? "" : " ", addrstr, maskstr);
	if (len < 0 || (size_t)len >= ailen) {
	    sudo_warnx("internal error, %s overflow", __func__);
	    goto bad;
	}
	cp += len;
	ailen -= len;
    }
    *addrinfo_out = addrinfo;
    goto done;

bad:
    free(addrinfo);
    num_interfaces = -1;
done:
    freeifaddrs(ifaddrs);
    return num_interfaces;
}

/* ===================================================================
 * ttyname.c -- TTY name resolution (macOS / BSD via sysctl)
 * =================================================================== */

/*
 * On macOS (HAVE_KINFO_PROC_44BSD), use sysctl KERN_PROC to get tty dev.
 */
char *
get_process_ttyname(char *name, size_t namelen)
{
    struct kinfo_proc *ki_proc = NULL;
    size_t size = sizeof(*ki_proc);
    int mib[4], rc, serrno = errno;
    char *ret = NULL;

    mib[0] = CTL_KERN;
    mib[1] = KERN_PROC;
    mib[2] = KERN_PROC_PID;
    mib[3] = (int)getpid();
    for (;;) {
	struct kinfo_proc *kp;

	size += size / 10;
	if ((kp = realloc(ki_proc, size)) == NULL) {
	    rc = -1;
	    break;
	}
	ki_proc = kp;
	rc = sysctl(mib, 4, ki_proc, &size, NULL, 0);
	if (rc != -1 || errno != ENOMEM)
	    break;
    }
    errno = ENOENT;
    if (rc != -1) {
	if ((dev_t)ki_proc->kp_eproc.e_tdev != (dev_t)-1) {
	    errno = serrno;
	    ret = sudo_ttyname_dev(ki_proc->kp_eproc.e_tdev, name, namelen);
	}
    }
    free(ki_proc);

    return ret;
}

/* ===================================================================
 * limits.c -- Resource limits
 * =================================================================== */

#if defined(OPEN_MAX) && OPEN_MAX > 256
#define SUDO_OPEN_MAX	OPEN_MAX
#else
#define SUDO_OPEN_MAX	256
#endif

#ifdef __LP64__
#define SUDO_STACK_MIN	(4 * 1024 * 1024)
#else
#define SUDO_STACK_MIN	(2 * 1024 * 1024)
#endif

/* Older BSD systems have RLIMIT_VMEM, not RLIMIT_AS. */
#if !defined(RLIMIT_AS) && defined(RLIMIT_VMEM)
#define RLIMIT_AS RLIMIT_VMEM
#endif

static struct rlimit stack_fallback = { SUDO_STACK_MIN, 65532 * 1024 };

static struct saved_limit {
    const char *name;
    int resource;
    bool override;
    bool saved;
    bool policy;
    bool preserve;
    rlim_t minlimit;
    struct rlimit *fallback;
    struct rlimit newlimit;
    struct rlimit oldlimit;
    struct rlimit policylimit;
} saved_limits[] = {
#ifdef RLIMIT_AS
    {
	"rlimit_as",
	RLIMIT_AS,
	true,					/* override */
	false, false, false,
	1 * 1024 * 1024 * 1024,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
#endif
    {
	"rlimit_core",
	RLIMIT_CORE,
	false
    },
    {
	"rlimit_cpu",
	RLIMIT_CPU,
	true,
	false, false, false,
	RLIM_INFINITY,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
    {
	"rlimit_data",
	RLIMIT_DATA,
	true,
	false, false, false,
	1 * 1024 * 1024 * 1024,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
    {
	"rlimit_fsize",
	RLIMIT_FSIZE,
	true,
	false, false, false,
	RLIM_INFINITY,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
#ifdef RLIMIT_MEMLOCK
    {
	"rlimit_memlock",
	RLIMIT_MEMLOCK,
	false
    },
#endif
    {
	"rlimit_nofile",
	RLIMIT_NOFILE,
	true,
	false, false, false,
	SUDO_OPEN_MAX,
	NULL,
	{ SUDO_OPEN_MAX, RLIM_INFINITY }
    },
#ifdef RLIMIT_NPROC
    {
	"rlimit_nproc",
	RLIMIT_NPROC,
	true,
	false, false, false,
	RLIM_INFINITY,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
#endif
#ifdef RLIMIT_RSS
    {
	"rlimit_rss",
	RLIMIT_RSS,
	true,
	false, false, false,
	RLIM_INFINITY,
	NULL,
	{ RLIM_INFINITY, RLIM_INFINITY }
    },
#endif
    {
	"rlimit_stack",
	RLIMIT_STACK,
	true,
	false, false, false,
	SUDO_STACK_MIN,
	&stack_fallback,
	{ SUDO_STACK_MIN, RLIM_INFINITY }
    }
};

static struct rlimit corelimit;
static bool coredump_disabled;

void
disable_coredump(void)
{
    struct rlimit rl = { 0, 0 };

    if (getrlimit(RLIMIT_CORE, &corelimit) == -1)
	sudo_warn("getrlimit(RLIMIT_CORE)");
    if (setrlimit(RLIMIT_CORE, &rl) == -1)
	sudo_warn("setrlimit(RLIMIT_CORE)");
    coredump_disabled = true;
}

static void
restore_coredump(void)
{
    if (coredump_disabled) {
	if (setrlimit(RLIMIT_CORE, &corelimit) == -1) {
	    /* best effort */
	}
    }
}

void
unlimit_nproc(void)
{
    /* On macOS, nproc unlimiting is not needed (Linux-only). */
}

void
restore_nproc(void)
{
    /* On macOS, nproc restore is not needed (Linux-only). */
}

void
unlimit_sudo(void)
{
    unsigned int idx;
    int pass, rc;

    for (idx = 0; idx < nitems(saved_limits); idx++) {
	struct saved_limit *lim = &saved_limits[idx];
	if (getrlimit(lim->resource, &lim->oldlimit) == -1)
	    continue;
	lim->saved = true;

	if (lim->minlimit != RLIM_INFINITY) {
	    if (lim->oldlimit.rlim_cur >= lim->minlimit)
		lim->override = false;
	}
	if (!lim->override)
	    continue;

	for (pass = 0; pass < 2; pass++) {
	    if (lim->newlimit.rlim_cur != RLIM_INFINITY) {
		if (lim->oldlimit.rlim_cur == RLIM_INFINITY ||
			lim->oldlimit.rlim_cur > lim->newlimit.rlim_cur)
		    lim->newlimit.rlim_cur = lim->oldlimit.rlim_cur;
	    }
	    if (lim->newlimit.rlim_max != RLIM_INFINITY) {
		if (lim->oldlimit.rlim_max == RLIM_INFINITY ||
			lim->oldlimit.rlim_max > lim->newlimit.rlim_max)
		    lim->newlimit.rlim_max = lim->oldlimit.rlim_max;
	    }
	    if ((rc = setrlimit(lim->resource, &lim->newlimit)) == -1) {
		if (pass == 0 && lim->fallback != NULL) {
		    lim->newlimit.rlim_cur = lim->fallback->rlim_cur;
		    lim->newlimit.rlim_max = lim->fallback->rlim_max;
		    continue;
		}
	    }
	    break;
	}
	if (rc == -1) {
	    lim->newlimit.rlim_cur = lim->oldlimit.rlim_max;
	    lim->newlimit.rlim_max = lim->oldlimit.rlim_max;
	    if ((rc = setrlimit(lim->resource, &lim->newlimit)) == -1) {
		/* best effort */
	    }
	}
	if (rc == -1)
	    sudo_warn("setrlimit(%s)", lim->name);
    }
}

void
restore_limits(void)
{
    unsigned int idx;

    for (idx = 0; idx < nitems(saved_limits); idx++) {
	struct saved_limit *lim = &saved_limits[idx];
	if (lim->override && lim->saved) {
	    struct rlimit rl = lim->oldlimit;
	    int i, rc;

	    for (i = 0; i < 10; i++) {
		rc = setrlimit(lim->resource, &rl);
		if (rc != -1 || errno != EINVAL)
		    break;

		if (rl.rlim_cur > LLONG_MAX / 2)
		    break;
		rl.rlim_cur *= 2;
		if (lim->newlimit.rlim_cur != RLIM_INFINITY &&
			rl.rlim_cur > lim->newlimit.rlim_cur) {
		    rl.rlim_cur = lim->newlimit.rlim_cur;
		}
		if (rl.rlim_max != RLIM_INFINITY &&
			rl.rlim_cur > rl.rlim_max) {
		    rl.rlim_max = rl.rlim_cur;
		}
		rc = setrlimit(lim->resource, &rl);
		if (rc != -1 || errno != EINVAL)
		    break;
	    }
	    if (rc == -1)
		sudo_warn("setrlimit(%s)", lim->name);
	}
    }
    restore_coredump();
}

static bool
store_rlimit(const char *str, rlim_t *val, bool soft)
{
    const size_t inflen = sizeof("infinity") - 1;

    if (isdigit((unsigned char)*str)) {
	unsigned long long ullval = 0;
	char *ep;

	errno = 0;
	ullval = strtoull(str, &ep, 10);
	if (str == ep || (errno == ERANGE && ullval == ULLONG_MAX))
	    return false;
	if (*ep == '\0' || (soft && *ep == ',')) {
	    *val = ullval;
	    return true;
	}
	return false;
    }
    if (strncmp(str, "infinity", inflen) == 0) {
	if (str[inflen] == '\0' || (soft && str[inflen] == ',')) {
	    *val = RLIM_INFINITY;
	    return true;
	}
    }
    return false;
}

static bool
set_policy_rlimit(int resource, const char *val)
{
    unsigned int idx;

    for (idx = 0; idx < nitems(saved_limits); idx++) {
	struct saved_limit *lim = &saved_limits[idx];
	const char *hard, *soft = val;

	if (lim->resource != resource)
	    continue;

	if (strcmp(val, "default") == 0) {
	    lim->policy = false;
	    lim->preserve = false;
	    return true;
	}
	if (strcmp(val, "user") == 0) {
	    lim->policy = false;
	    lim->preserve = true;
	    return true;
	}

	hard = strchr(val, ',');
	if (hard != NULL)
	    hard++;
	else
	    hard = soft;

	if (store_rlimit(soft, &lim->policylimit.rlim_cur, true) &&
		store_rlimit(hard, &lim->policylimit.rlim_max, false)) {
	    lim->policy = true;
	    lim->preserve = false;
	    return true;
	}
	return false;
    }
    return false;
}

bool
parse_policy_rlimit(const char *str)
{
    bool ret = false;

#ifdef RLIMIT_AS
    if (strncmp(str, "as=", sizeof("as=") - 1) == 0) {
	str += sizeof("as=") - 1;
	ret = set_policy_rlimit(RLIMIT_AS, str);
    } else
#endif
    if (strncmp(str, "core=", sizeof("core=") - 1) == 0) {
	str += sizeof("core=") - 1;
	ret = set_policy_rlimit(RLIMIT_CORE, str);
    } else
    if (strncmp(str, "cpu=", sizeof("cpu=") - 1) == 0) {
	str += sizeof("cpu=") - 1;
	ret = set_policy_rlimit(RLIMIT_CPU, str);
    } else
    if (strncmp(str, "data=", sizeof("data=") - 1) == 0) {
	str += sizeof("data=") - 1;
	ret = set_policy_rlimit(RLIMIT_DATA, str);
    } else
    if (strncmp(str, "fsize=", sizeof("fsize=") - 1) == 0) {
	str += sizeof("fsize=") - 1;
	ret = set_policy_rlimit(RLIMIT_FSIZE, str);
    } else
#ifdef RLIMIT_MEMLOCK
    if (strncmp(str, "memlock=", sizeof("memlock=") - 1) == 0) {
	str += sizeof("memlock=") - 1;
	ret = set_policy_rlimit(RLIMIT_MEMLOCK, str);
    } else
#endif
    if (strncmp(str, "nofile=", sizeof("nofile=") - 1) == 0) {
	str += sizeof("nofile=") - 1;
	ret = set_policy_rlimit(RLIMIT_NOFILE, str);
    } else
#ifdef RLIMIT_NPROC
    if (strncmp(str, "nproc=", sizeof("nproc=") - 1) == 0) {
	str += sizeof("nproc=") - 1;
	ret = set_policy_rlimit(RLIMIT_NPROC, str);
    } else
#endif
#ifdef RLIMIT_RSS
    if (strncmp(str, "rss=", sizeof("rss=") - 1) == 0) {
	str += sizeof("rss=") - 1;
	ret = set_policy_rlimit(RLIMIT_RSS, str);
    } else
#endif
    if (strncmp(str, "stack=", sizeof("stack=") - 1) == 0) {
	str += sizeof("stack=") - 1;
	ret = set_policy_rlimit(RLIMIT_STACK, str);
    }
    return ret;
}

void
set_policy_rlimits(void)
{
    unsigned int idx;

    for (idx = 0; idx < nitems(saved_limits); idx++) {
	struct saved_limit *lim = &saved_limits[idx];
	struct rlimit *rl;
	int rc;

	if (!lim->policy && (!lim->preserve || !lim->saved))
	    continue;

	rl = lim->preserve ? &lim->oldlimit : &lim->policylimit;
	if ((rc = setrlimit(lim->resource, rl)) == 0) {
	    continue;
	}

	if (rl->rlim_cur > lim->oldlimit.rlim_max || rl->rlim_max > lim->oldlimit.rlim_max) {
	    if (rl->rlim_cur > lim->oldlimit.rlim_max)
		rl->rlim_cur = lim->oldlimit.rlim_max;
	    if (rl->rlim_max > lim->oldlimit.rlim_max)
		rl->rlim_max = lim->oldlimit.rlim_max;
	    if ((rc = setrlimit(lim->resource, rl)) == -1) {
		/* best effort */
	    }
	}
	if (rc == -1)
	    sudo_warn("setrlimit(%s)", lim->name);
    }
}

int
serialize_rlimits(char **info, size_t info_max)
{
    char *str;
    unsigned int idx, nstored = 0;

    for (idx = 0; idx < nitems(saved_limits); idx++) {
	const struct saved_limit *lim = &saved_limits[idx];
	const struct rlimit *rl = &lim->oldlimit;
	char curlim[(((sizeof(long long) * 8) + 2) / 3) + 2];
	char maxlim[(((sizeof(long long) * 8) + 2) / 3) + 2];

	if (!lim->saved)
	    continue;

	if (nstored == info_max)
	    goto oom;

	if (rl->rlim_cur == RLIM_INFINITY) {
	    strlcpy(curlim, "infinity", sizeof(curlim));
	} else {
	    snprintf(curlim, sizeof(curlim), "%llu",
		(unsigned long long)rl->rlim_cur);
	}
	if (rl->rlim_max == RLIM_INFINITY) {
	    strlcpy(maxlim, "infinity", sizeof(maxlim));
	} else {
	    snprintf(maxlim, sizeof(maxlim), "%llu",
		(unsigned long long)rl->rlim_max);
	}
	if (asprintf(&str, "%s=%s,%s", lim->name, curlim, maxlim) == -1)
	    goto oom;
	info[nstored++] = str;
    }
    return (int)nstored;
oom:
    while (nstored--)
	free(info[nstored]);
    return -1;
}

/* ===================================================================
 * preserve_fds.c -- FD preservation
 * =================================================================== */

int
add_preserved_fd(struct preserved_fd_list *pfds, int fd)
{
    struct preserved_fd *pfd, *pfd_new;

    pfd_new = malloc(sizeof(*pfd));
    if (pfd_new == NULL)
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
    pfd_new->lowfd = fd;
    pfd_new->highfd = fd;
    pfd_new->flags = fcntl(fd, F_GETFD);
    if (pfd_new->flags == -1) {
	free(pfd_new);
	return -1;
    }

    TAILQ_FOREACH(pfd, pfds, entries) {
	if (fd == pfd->highfd) {
	    free(pfd_new);
	    pfd_new = NULL;
	    break;
	}
	if (fd < pfd->highfd) {
	    TAILQ_INSERT_BEFORE(pfd, pfd_new, entries);
	    pfd_new = NULL;
	    break;
	}
    }
    if (pfd_new != NULL) {
	TAILQ_INSERT_TAIL(pfds, pfd_new, entries);
    }

    return 0;
}

void
closefrom_except(int startfd, struct preserved_fd_list *pfds)
{
    int fd, lastfd = -1;
    struct preserved_fd *pfd, *pfd_next;
    unsigned char *fdbits;

    /* First, relocate preserved fds to be as contiguous as possible.  */
    TAILQ_FOREACH_REVERSE_SAFE(pfd, pfds, preserved_fd_list, entries, pfd_next) {
	if (pfd->highfd < startfd)
	    continue;
	fd = dup(pfd->highfd);
	if (fd == -1) {
	    if (errno == EBADF) {
		TAILQ_REMOVE(pfds, pfd, entries);
		continue;
	    }
	} else if (fd < pfd->highfd) {
	    sudo_debug_update_fd(pfd->highfd, pfd->lowfd);
	    pfd->lowfd = fd;
	    fd = pfd->highfd;
	}
	if (fd != -1)
	    (void) close(fd);

	if (pfd->lowfd > lastfd)
	    lastfd = pfd->lowfd;
    }

    if (lastfd == -1) {
	closefrom(startfd);
	return;
    }

    /* Create bitmap of preserved (relocated) fds.  */
    fdbits = calloc((lastfd + NBBY) / NBBY, 1);
    if (fdbits == NULL)
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
    TAILQ_FOREACH(pfd, pfds, entries) {
	sudo_setbit(fdbits, pfd->lowfd);
    }

    for (fd = startfd; fd <= lastfd; fd++) {
	if (!sudo_isset(fdbits, fd)) {
	    /* Avoid potential libdispatch crash when we close its fds. */
	    (void) fcntl(fd, F_SETFD, FD_CLOEXEC);
	}
    }
    free(fdbits);

    if (lastfd + 1 > startfd)
	startfd = lastfd + 1;
    closefrom(startfd);

    /* Restore preserved fds and set flags. */
    TAILQ_FOREACH_REVERSE(pfd, pfds, preserved_fd_list, entries) {
	if (pfd->lowfd != pfd->highfd) {
	    if (dup2(pfd->lowfd, pfd->highfd) == -1) {
		/* best effort */
	    }
	    if (fcntl(pfd->highfd, F_SETFD, pfd->flags) == -1) {
		/* best effort */
	    }
	    sudo_debug_update_fd(pfd->lowfd, pfd->highfd);
	    (void) close(pfd->lowfd);
	    pfd->lowfd = pfd->highfd;
	}
    }
}

void
parse_preserved_fds(struct preserved_fd_list *pfds, const char *fdstr)
{
    const char *cp = fdstr;
    long lval;
    char *ep;

    do {
	errno = 0;
	lval = strtol(cp, &ep, 10);
	if (ep == cp || (*ep != ',' && *ep != '\0')) {
	    break;
	}
	if ((errno == ERANGE && lval == LONG_MAX) || lval < 0 || lval > INT_MAX) {
	    /* range error, skip */
	} else {
	    add_preserved_fd(pfds, (int)lval);
	}
	cp = ep + 1;
    } while (*ep != '\0');
}

/* ===================================================================
 * load_plugins.c -- Plugin loading
 * =================================================================== */

static bool
sudo_qualify_plugin(struct plugin_info *info, char *fullpath, size_t pathsize)
{
    const char *plugin_dir = sudo_conf_plugin_dir_path();
    int len;

    if (info->path[0] == '/') {
	if (strlcpy(fullpath, info->path, pathsize) >= pathsize) {
	    errno = ENAMETOOLONG;
	    goto bad;
	}
    } else {
	if (plugin_dir == NULL) {
	    errno = ENOENT;
	    goto bad;
	}
	len = snprintf(fullpath, pathsize, "%s%s", plugin_dir, info->path);
	if (len < 0 || (size_t)len >= pathsize) {
	    errno = ENAMETOOLONG;
	    goto bad;
	}
    }
    return true;
bad:
    sudo_warnx("error in %s, line %d while loading plugin \"%s\"",
	_PATH_SUDO_CONF, info->lineno, info->symbol_name);
    if (info->path[0] != '/' && plugin_dir != NULL)
	sudo_warn("%s%s", plugin_dir, info->path);
    else
	sudo_warn("%s", info->path);
    return false;
}

static bool
fill_container(struct plugin_container *container, void *handle,
     const char *path, struct generic_plugin *plugin, struct plugin_info *info)
{
    if ((container->path = strdup(path)) == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	return false;
    }
    container->handle = handle;
    container->name = info->symbol_name;
    container->options = info->options;
    container->debug_instance = 0;
    container->u.generic = plugin;
    container->debug_files = sudo_conf_debug_files(path);

    info->symbol_name = NULL;
    info->options = NULL;

    return true;
}

static struct plugin_container *
new_container(void *handle, const char *path, struct generic_plugin *plugin,
    struct plugin_info *info)
{
    struct plugin_container *container;

    if ((container = calloc(1, sizeof(*container))) == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	goto bad;
    }
    if (!fill_container(container, handle, path, plugin, info))
	goto bad;

    return container;
bad:
    free(container);
    return NULL;
}

static bool
plugin_exists(struct plugin_container_list *plugins, const char *symbol_name)
{
    struct plugin_container *container;

    TAILQ_FOREACH(container, plugins, entries) {
	if (strcmp(container->name, symbol_name) == 0)
	    return true;
    }
    return false;
}

typedef struct generic_plugin * (plugin_clone_func)(void);

static struct generic_plugin *
sudo_plugin_try_to_clone(void *so_handle, const char *symbol_name)
{
    struct generic_plugin *plugin = NULL;
    plugin_clone_func *clone_func;
    char *clone_func_name = NULL;

    if (asprintf(&clone_func_name, "%s_clone", symbol_name) < 0) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	goto cleanup;
    }

    clone_func = (plugin_clone_func *)sudo_dso_findsym(so_handle, clone_func_name);
    if (clone_func) {
	plugin = (*clone_func)();
    }

cleanup:
    free(clone_func_name);
    return plugin;
}

static bool
sudo_insert_plugin(struct plugin_container_list *plugin_list, void *handle,
     const char *path, struct generic_plugin *plugin, struct plugin_info *info)
{
    struct plugin_container *container;

    if (plugin_exists(plugin_list, info->symbol_name)) {
	plugin = sudo_plugin_try_to_clone(handle, info->symbol_name);
	if (plugin == NULL) {
	    sudo_warnx("ignoring duplicate plugin \"%s\" in %s, line %d",
		info->symbol_name, _PATH_SUDO_CONF, info->lineno);
	    sudo_dso_unload(handle);
	    goto done;
	}
    }

    if ((container = new_container(handle, path, plugin, info)) == NULL)
	return false;
    TAILQ_INSERT_TAIL(plugin_list, container, entries);

done:
    return true;
}

static bool
sudo_load_plugin(struct plugin_info *info, bool quiet)
{
    struct generic_plugin *plugin;
    char path[PATH_MAX];
    void *handle = NULL;
    bool ret = false;

    if (!sudo_qualify_plugin(info, path, sizeof(path)))
	goto done;

    handle = sudo_dso_load(path, SUDO_DSO_LAZY|SUDO_DSO_GLOBAL);
    if (!handle) {
	if (!quiet) {
	    const char *errstr = sudo_dso_strerror();
	    sudo_warnx("error in %s, line %d while loading plugin \"%s\"",
		_PATH_SUDO_CONF, info->lineno, info->symbol_name);
	    sudo_warnx("unable to load %s: %s", path,
		errstr ? errstr : "unknown error");
	}
	goto done;
    }
    plugin = sudo_dso_findsym(handle, info->symbol_name);
    if (!plugin) {
	if (!quiet) {
	    sudo_warnx("error in %s, line %d while loading plugin \"%s\"",
		_PATH_SUDO_CONF, info->lineno, info->symbol_name);
	    sudo_warnx("unable to find symbol \"%s\" in %s",
		info->symbol_name, path);
	}
	goto done;
    }

    if (SUDO_API_VERSION_GET_MAJOR(plugin->version) != SUDO_API_VERSION_MAJOR) {
	if (!quiet) {
	    sudo_warnx("error in %s, line %d while loading plugin \"%s\"",
		_PATH_SUDO_CONF, info->lineno, info->symbol_name);
	    sudo_warnx("incompatible plugin major version %d (expected %d) found in %s",
		SUDO_API_VERSION_GET_MAJOR(plugin->version),
		SUDO_API_VERSION_MAJOR, path);
	}
	goto done;
    }

    switch (plugin->type) {
    case SUDO_POLICY_PLUGIN:
	if (policy_plugin.handle != NULL) {
	    if (strcmp(policy_plugin.name, info->symbol_name) == 0) {
		if (!quiet) {
		    sudo_warnx("ignoring duplicate plugin \"%s\" in %s, line %d",
			info->symbol_name, _PATH_SUDO_CONF, info->lineno);
		}
	    } else {
		if (!quiet) {
		    sudo_warnx("ignoring policy plugin \"%s\" in %s, line %d",
			info->symbol_name, _PATH_SUDO_CONF, info->lineno);
		    sudo_warnx("%s",
			"only a single policy plugin may be specified");
		}
		goto done;
	    }
	    ret = true;
	    goto done;
	}
	if (!fill_container(&policy_plugin, handle, path, plugin, info))
	    goto done;
	break;
    case SUDO_IO_PLUGIN:
	if (!sudo_insert_plugin(&io_plugins, handle, path, plugin, info))
	    goto done;
	break;
    case SUDO_AUDIT_PLUGIN:
	if (!sudo_insert_plugin(&audit_plugins, handle, path, plugin, info))
	    goto done;
	break;
    case SUDO_APPROVAL_PLUGIN:
	if (!sudo_insert_plugin(&approval_plugins, handle, path, plugin, info))
	    goto done;
	break;
    default:
	if (!quiet) {
	    sudo_warnx("error in %s, line %d while loading plugin \"%s\"",
		_PATH_SUDO_CONF, info->lineno, info->symbol_name);
	    sudo_warnx("unknown plugin type %d found in %s", plugin->type, path);
	}
	goto done;
    }

    handle = NULL;
    ret = true;

done:
    if (handle != NULL)
	sudo_dso_unload(handle);
    return ret;
}

static void
free_plugin_info(struct plugin_info *info)
{
    free(info->path);
    free(info->symbol_name);
    if (info->options != NULL) {
	int i = 0;
	while (info->options[i] != NULL)
	    free(info->options[i++]);
	free(info->options);
    }
    free(info);
}

static void
sudo_register_hooks(void)
{
    struct plugin_container *container;

    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 2)) {
	if (policy_plugin.u.policy->register_hooks != NULL) {
	    policy_plugin.u.policy->register_hooks(SUDO_HOOK_VERSION,
		register_hook);
	}
    }

    TAILQ_FOREACH(container, &io_plugins, entries) {
	if (container->u.io->version >= SUDO_API_MKVERSION(1, 2)) {
	    if (container->u.io->register_hooks != NULL) {
		container->u.io->register_hooks(SUDO_HOOK_VERSION,
		    register_hook);
	    }
	}
    }

    TAILQ_FOREACH(container, &audit_plugins, entries) {
	if (container->u.audit->register_hooks != NULL) {
	    container->u.audit->register_hooks(SUDO_HOOK_VERSION,
		register_hook);
	}
    }
}

static void
sudo_init_event_alloc(void)
{
    struct plugin_container *container;

    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15))
	policy_plugin.u.policy->event_alloc = sudo_plugin_event_alloc;

    TAILQ_FOREACH(container, &io_plugins, entries) {
	if (container->u.io->version >= SUDO_API_MKVERSION(1, 15))
	    container->u.io->event_alloc = sudo_plugin_event_alloc;
    }
    TAILQ_FOREACH(container, &audit_plugins, entries) {
	if (container->u.audit->version >= SUDO_API_MKVERSION(1, 17))
	    container->u.audit->event_alloc = sudo_plugin_event_alloc;
    }
}

static bool
sudo_load_sudoers_plugin(const char *symbol_name, bool optional)
{
    struct plugin_info *info;
    bool ret = false;

    info = calloc(1, sizeof(*info));
    if (info == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	goto done;
    }
    info->symbol_name = strdup(symbol_name);
    info->path = strdup(_PATH_SUDOERS_PLUGIN);
    if (info->symbol_name == NULL || info->path == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	free_plugin_info(info);
	goto done;
    }
    ret = sudo_load_plugin(info, optional);
    free_plugin_info(info);

done:
    return ret;
}

bool
sudo_load_plugins(void)
{
    struct plugin_info_list *plugins;
    struct plugin_info *info, *next;
    bool ret = false;

    plugins = sudo_conf_plugins();
    TAILQ_FOREACH_SAFE(info, plugins, entries, next) {
	ret = sudo_load_plugin(info, false);
	if (!ret)
	    goto done;
	free_plugin_info(info);
    }
    TAILQ_INIT(plugins);

    if (policy_plugin.handle == NULL) {
	ret = sudo_load_sudoers_plugin("sudoers_policy", false);
	if (!ret)
	    goto done;

	(void)sudo_load_sudoers_plugin("sudoers_audit", true);

	if (TAILQ_EMPTY(&io_plugins)) {
	    ret = sudo_load_sudoers_plugin("sudoers_io", false);
	    if (!ret)
		goto done;
	}
    } else if (strcmp(policy_plugin.name, "sudoers_policy") == 0) {
	if (!plugin_exists(&audit_plugins, "sudoers_audit")) {
	    if (sudo_load_sudoers_plugin("sudoers_audit", true)) {
		if (policy_plugin.options != NULL) {
		    TAILQ_LAST(&audit_plugins, plugin_container_list)->options =
			policy_plugin.options;
		    policy_plugin.options = NULL;
		}
	    }
	}
    }

    if (policy_plugin.u.policy->check_policy == NULL) {
	sudo_warnx("policy plugin %s does not include a check_policy method",
	    policy_plugin.name);
	ret = false;
	goto done;
    }

    sudo_init_event_alloc();
    sudo_register_hooks();

done:
    return ret;
}

/* ===================================================================
 * sudo.c -- Main entry point and core functions
 * =================================================================== */

int
os_init_common(int argc, char *argv[], char *envp[])
{
    gc_init();
    return 0;
}

static void
fix_fds(void)
{
    int miss[3];

    miss[STDIN_FILENO] = fcntl(STDIN_FILENO, F_GETFL, 0) == -1;
    miss[STDOUT_FILENO] = fcntl(STDOUT_FILENO, F_GETFL, 0) == -1;
    miss[STDERR_FILENO] = fcntl(STDERR_FILENO, F_GETFL, 0) == -1;
    if (miss[STDIN_FILENO] || miss[STDOUT_FILENO] || miss[STDERR_FILENO]) {
	int devnull =
	    open(_PATH_DEVNULL, O_RDWR, S_IRUSR|S_IWUSR|S_IRGRP|S_IROTH);
	if (devnull == -1)
	    sudo_fatal("unable to open %s", _PATH_DEVNULL);
	if (miss[STDIN_FILENO] && dup2(devnull, STDIN_FILENO) == -1)
	    sudo_fatal("dup2");
	if (miss[STDOUT_FILENO] && dup2(devnull, STDOUT_FILENO) == -1)
	    sudo_fatal("dup2");
	if (miss[STDERR_FILENO] && dup2(devnull, STDERR_FILENO) == -1)
	    sudo_fatal("dup2");
	if (devnull > STDERR_FILENO)
	    close(devnull);
    }
}

/*
 * Fill group list using getgrouplist() (macOS native).
 * Returns 0 on success and -1 on failure.
 */
static int
fill_group_list(const char *user, struct sudo_cred *cred)
{
    int ret = -1;
    int ngroups;

    cred->ngroups = sudo_conf_max_groups();
    if (cred->ngroups > 0) {
	cred->groups = reallocarray(NULL, cred->ngroups, sizeof(gid_t));
	if (cred->groups != NULL) {
	    ngroups = cred->ngroups;
	    if (getgrouplist(user, cred->gid, (int *)cred->groups, &ngroups) == -1) {
		/* Buffer too small, try again with returned ngroups. */
		gid_t *tmp = reallocarray(NULL, ngroups, sizeof(gid_t));
		if (tmp != NULL) {
		    cred->groups = tmp;
		    if (getgrouplist(user, cred->gid, (int *)cred->groups, &ngroups) != -1) {
			cred->ngroups = ngroups;
			ret = 0;
		    }
		}
	    } else {
		cred->ngroups = ngroups;
		ret = 0;
	    }
	}
    } else {
	/* Let getgrouplist tell us the count. */
	ngroups = 0;
	(void)getgrouplist(user, cred->gid, NULL, &ngroups);
	if (ngroups > 0) {
	    cred->groups = reallocarray(NULL, ngroups, sizeof(gid_t));
	    if (cred->groups != NULL) {
		if (getgrouplist(user, cred->gid, (int *)cred->groups, &ngroups) != -1) {
		    cred->ngroups = ngroups;
		    ret = 0;
		}
	    }
	}
    }
    return ret;
}

static char *
get_user_groups(const char *user, struct sudo_cred *cred)
{
    char *cp, *gid_list = NULL;
    size_t glsize;
    int i, len, group_source;

    cred->groups = NULL;
    group_source = sudo_conf_group_source();
    if (group_source != GROUP_SOURCE_DYNAMIC) {
	int maxgroups = (int)sysconf(_SC_NGROUPS_MAX);
	if (maxgroups < 0)
	    maxgroups = NGROUPS_MAX;

	cred->ngroups = getgroups(0, NULL);
	if (cred->ngroups > 0) {
	    if (cred->ngroups != maxgroups || group_source == GROUP_SOURCE_STATIC) {
		cred->groups = reallocarray(NULL, cred->ngroups, sizeof(gid_t));
		if (cred->groups == NULL)
		    goto done;
		cred->ngroups = getgroups(cred->ngroups, cred->groups);
		if (cred->ngroups < 0) {
		    free(cred->groups);
		    cred->groups = NULL;
		}
	    }
	}
    }
    if (cred->groups == NULL) {
	if (fill_group_list(user, cred) == -1)
	    goto done;
    }

    glsize = sizeof("groups=") - 1 + (cred->ngroups * (MAX_UID_T_LEN + 1));
    if ((gid_list = malloc(glsize)) == NULL)
	goto done;
    memcpy(gid_list, "groups=", sizeof("groups=") - 1);
    cp = gid_list + sizeof("groups=") - 1;
    for (i = 0; i < cred->ngroups; i++) {
	len = snprintf(cp, glsize - (cp - gid_list), "%s%u",
	    i ? "," : "", (unsigned int)cred->groups[i]);
	if (len < 0 || (size_t)len >= glsize - (cp - gid_list))
	    sudo_fatalx("internal error, %s overflow", __func__);
	cp += len;
    }
done:
    return gid_list;
}

static char **
get_user_info(struct user_details *ud)
{
    char *cp, **info, path[PATH_MAX];
    size_t info_max = 32 + RLIM_NLIMITS;
    unsigned int i = 0;
    mode_t mask;
    struct passwd *pw;
    int fd, n;

    /* macOS: keep password/group databases open for performance. */
    setpassent(1);
    setgroupent(1);

    memset(ud, 0, sizeof(*ud));

    info = reallocarray(NULL, info_max, sizeof(char *));
    if (info == NULL)
	goto oom;

    ud->pid = getpid();
    ud->ppid = getppid();
    ud->pgid = getpgid(0);
    fd = open(_PATH_TTY, O_RDWR);
    if (fd != -1) {
	if ((ud->tcpgid = tcgetpgrp(fd)) == -1)
	    ud->tcpgid = 0;
	close(fd);
    }
    if ((ud->sid = getsid(0)) == -1)
	ud->sid = 0;

    ud->cred.uid = getuid();
    ud->cred.euid = geteuid();
    ud->cred.gid = getgid();
    ud->cred.egid = getegid();

    pw = getpwuid(ud->cred.uid);
    if (pw == NULL)
	sudo_fatalx("you do not exist in the %s database", "passwd");

    info[i] = sudo_new_key_val("user", pw->pw_name);
    if (info[i] == NULL)
	goto oom;
    ud->username = info[i] + sizeof("user=") - 1;

    if ((ud->shell = getenv("SHELL")) == NULL || ud->shell[0] == '\0') {
	ud->shell = pw->pw_shell[0] ? pw->pw_shell : _PATH_SUDO_BSHELL;
    }
    if ((ud->shell = strdup(ud->shell)) == NULL)
	goto oom;

    if (asprintf(&info[++i], "pid=%d", (int)ud->pid) == -1)
	goto oom;
    if (asprintf(&info[++i], "ppid=%d", (int)ud->ppid) == -1)
	goto oom;
    if (asprintf(&info[++i], "pgid=%d", (int)ud->pgid) == -1)
	goto oom;
    if (asprintf(&info[++i], "tcpgid=%d", (int)ud->tcpgid) == -1)
	goto oom;
    if (asprintf(&info[++i], "sid=%d", (int)ud->sid) == -1)
	goto oom;
    if (asprintf(&info[++i], "uid=%u", (unsigned int)ud->cred.uid) == -1)
	goto oom;
    if (asprintf(&info[++i], "euid=%u", (unsigned int)ud->cred.euid) == -1)
	goto oom;
    if (asprintf(&info[++i], "gid=%u", (unsigned int)ud->cred.gid) == -1)
	goto oom;
    if (asprintf(&info[++i], "egid=%u", (unsigned int)ud->cred.egid) == -1)
	goto oom;

    if ((cp = get_user_groups(ud->username, &ud->cred)) == NULL)
	goto oom;
    info[++i] = cp;

    mask = umask(0);
    umask(mask);
    if (asprintf(&info[++i], "umask=0%o", (unsigned int)mask) == -1)
	goto oom;

    if (getcwd(path, sizeof(path)) != NULL) {
	info[++i] = sudo_new_key_val("cwd", path);
	if (info[i] == NULL)
	    goto oom;
	ud->cwd = info[i] + sizeof("cwd=") - 1;
    }

    if (get_process_ttyname(path, sizeof(path)) != NULL) {
	info[++i] = sudo_new_key_val("tty", path);
	if (info[i] == NULL)
	    goto oom;
	ud->tty = info[i] + sizeof("tty=") - 1;
    } else {
	if (errno != ENOENT)
	    sudo_warn("%s", "unable to determine tty");
    }

    {
	char hostbuf[256];
	if (gethostname(hostbuf, sizeof(hostbuf)) == -1)
	    strlcpy(hostbuf, "localhost", sizeof(hostbuf));
	info[++i] = sudo_new_key_val("host", hostbuf);
    }
    if (info[i] == NULL)
	goto oom;
    ud->host = info[i] + sizeof("host=") - 1;

    sudo_get_ttysize(&ud->ts_rows, &ud->ts_cols);
    if (asprintf(&info[++i], "lines=%d", ud->ts_rows) == -1)
	goto oom;
    if (asprintf(&info[++i], "cols=%d", ud->ts_cols) == -1)
	goto oom;

    n = serialize_rlimits(&info[i + 1], info_max - (i + 1));
    if (n == -1)
	goto oom;
    i += n;

    info[++i] = NULL;

    if (!gc_add(GC_VECTOR, info))
	goto bad;

    return info;
oom:
    sudo_warnx("%s: %s", __func__, "unable to allocate memory");
bad:
    while (i--)
	free(info[i]);
    free(info);
    return NULL;
}

/*
 * Convert a command_info array into a command_details structure.
 */
#undef login_class  /* conflicts with sudo_user macro from sudo.h */
static void
command_info_to_details(char * const info[], struct command_details *details)
{
    const char *errstr;
    char *cp;
    id_t id;
    int i;

    memset(details, 0, sizeof(*details));
    details->info = info;
    details->closefrom = -1;
    details->execfd = -1;
    details->flags = CD_SUDOEDIT_CHECKDIR | CD_SET_GROUPS;
    TAILQ_INIT(&details->preserved_fds);

#define SET_STRING(s, n) \
    if (strncmp(s, info[i], sizeof(s) - 1) == 0 && info[i][sizeof(s) - 1]) { \
	details->n = info[i] + sizeof(s) - 1; \
	break; \
    }
#define SET_FLAG(s, n) \
    if (strncmp(s, info[i], sizeof(s) - 1) == 0) { \
	switch (sudo_strtobool(info[i] + sizeof(s) - 1)) { \
	    case true: \
		SET(details->flags, n); \
		break; \
	    case false: \
		CLR(details->flags, n); \
		break; \
	    default: \
		break; \
	} \
	break; \
    }

    for (i = 0; info[i] != NULL; i++) {
	switch (info[i][0]) {
	    case 'a':
		SET_STRING("apparmor_profile=", apparmor_profile);
		break;
	    case 'c':
		SET_STRING("chroot=", chroot)
		SET_STRING("command=", command)
		SET_STRING("cwd=", cwd)
		SET_FLAG("cwd_optional=", CD_CWD_OPTIONAL)
		if (strncmp("closefrom=", info[i], sizeof("closefrom=") - 1) == 0) {
		    cp = info[i] + sizeof("closefrom=") - 1;
		    details->closefrom = sudo_strtonum(cp, 0, INT_MAX, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    break;
		}
		break;
	    case 'e':
		SET_FLAG("exec_background=", CD_EXEC_BG)
		if (strncmp("execfd=", info[i], sizeof("execfd=") - 1) == 0) {
		    cp = info[i] + sizeof("execfd=") - 1;
		    details->execfd = sudo_strtonum(cp, 0, INT_MAX, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    /* No fexecve on macOS -- mark close-on-exec */
		    (void)fcntl(details->execfd, F_SETFD, FD_CLOEXEC);
		    details->execfd = -1;
		    break;
		}
		break;
	    case 'i':
		SET_FLAG("intercept=", CD_INTERCEPT)
		SET_FLAG("intercept_verify=", CD_INTERCEPT_VERIFY)
		break;
	    case 'l':
		if (strncmp("login_class=", info[i], sizeof("login_class=") - 1) == 0 && info[i][sizeof("login_class=") - 1]) {
		    details->login_class = info[i] + sizeof("login_class=") - 1;
		    break;
		}
		SET_FLAG("log_subcmds=", CD_LOG_SUBCMDS)
		break;
	    case 'n':
		if (strncmp("nice=", info[i], sizeof("nice=") - 1) == 0) {
		    cp = info[i] + sizeof("nice=") - 1;
		    details->priority = sudo_strtonum(cp, INT_MIN, INT_MAX,
			&errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    SET(details->flags, CD_SET_PRIORITY);
		    break;
		}
		SET_FLAG("noexec=", CD_NOEXEC)
		break;
	    case 'p':
		SET_FLAG("preserve_groups=", CD_PRESERVE_GROUPS)
		if (strncmp("preserve_fds=", info[i], sizeof("preserve_fds=") - 1) == 0) {
		    parse_preserved_fds(&details->preserved_fds,
			info[i] + sizeof("preserve_fds=") - 1);
		    break;
		}
		break;
	    case 'r':
		if (strncmp("rlimit_", info[i], sizeof("rlimit_") - 1) == 0) {
		    parse_policy_rlimit(info[i] + sizeof("rlimit_") - 1);
		    break;
		}
		if (strncmp("runas_egid=", info[i], sizeof("runas_egid=") - 1) == 0) {
		    cp = info[i] + sizeof("runas_egid=") - 1;
		    id = sudo_strtoid(cp, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    details->cred.egid = (gid_t)id;
		    SET(details->flags, CD_SET_EGID);
		    break;
		}
		if (strncmp("runas_euid=", info[i], sizeof("runas_euid=") - 1) == 0) {
		    cp = info[i] + sizeof("runas_euid=") - 1;
		    id = sudo_strtoid(cp, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    details->cred.euid = (uid_t)id;
		    SET(details->flags, CD_SET_EUID);
		    break;
		}
		if (strncmp("runas_gid=", info[i], sizeof("runas_gid=") - 1) == 0) {
		    cp = info[i] + sizeof("runas_gid=") - 1;
		    id = sudo_strtoid(cp, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    details->cred.gid = (gid_t)id;
		    SET(details->flags, CD_SET_GID);
		    break;
		}
		if (strncmp("runas_groups=", info[i], sizeof("runas_groups=") - 1) == 0) {
		    cp = info[i] + sizeof("runas_groups=") - 1;
		    details->cred.ngroups = sudo_parse_gids(cp, NULL, &details->cred.groups);
		    if (details->cred.ngroups == -1)
			exit(EXIT_FAILURE);
		    break;
		}
		if (strncmp("runas_uid=", info[i], sizeof("runas_uid=") - 1) == 0) {
		    cp = info[i] + sizeof("runas_uid=") - 1;
		    id = sudo_strtoid(cp, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    details->cred.uid = (uid_t)id;
		    SET(details->flags, CD_SET_UID);
		    break;
		}
		SET_STRING("runas_user=", runas_user)
		break;
	    case 's':
		SET_STRING("selinux_role=", selinux_role)
		SET_STRING("selinux_type=", selinux_type)
		SET_FLAG("set_utmp=", CD_SET_UTMP)
		SET_FLAG("sudoedit=", CD_SUDOEDIT)
		SET_FLAG("sudoedit_checkdir=", CD_SUDOEDIT_CHECKDIR)
		SET_FLAG("sudoedit_follow=", CD_SUDOEDIT_FOLLOW)
		if (strncmp("sudoedit_nfiles=", info[i], sizeof("sudoedit_nfiles=") - 1) == 0) {
		    cp = info[i] + sizeof("sudoedit_nfiles=") - 1;
		    details->nfiles = sudo_strtonum(cp, 1, INT_MAX,
			&errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    break;
		}
		break;
	    case 't':
		if (strncmp("timeout=", info[i], sizeof("timeout=") - 1) == 0) {
		    cp = info[i] + sizeof("timeout=") - 1;
		    details->timeout = sudo_strtonum(cp, 0, INT_MAX, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    SET(details->flags, CD_SET_TIMEOUT);
		    break;
		}
		break;
	    case 'u':
		if (strncmp("umask=", info[i], sizeof("umask=") - 1) == 0) {
		    cp = info[i] + sizeof("umask=") - 1;
		    details->umask = sudo_strtomode(cp, &errstr);
		    if (errstr != NULL)
			sudo_fatalx("%s: %s", info[i], (errstr));
		    SET(details->flags, CD_SET_UMASK);
		    break;
		}
		SET_FLAG("umask_override=", CD_OVERRIDE_UMASK)
		SET_FLAG("use_ptrace=", CD_USE_PTRACE)
		SET_FLAG("use_pty=", CD_USE_PTY)
		SET_STRING("utmp_user=", utmp_user)
		break;
	}
    }

#undef SET_STRING
#undef SET_FLAG

    /* No ptrace intercept on macOS */
    exec_ptrace_fix_flags(details);

    if (!ISSET(details->flags, CD_SET_EUID))
	details->cred.euid = details->cred.uid;
    if (!ISSET(details->flags, CD_SET_EGID))
	details->cred.egid = details->cred.gid;
    if (!ISSET(details->flags, CD_SET_UMASK))
	CLR(details->flags, CD_OVERRIDE_UMASK);

    if (details->runas_user != NULL)
	details->pw = getpwnam(details->runas_user);
    if (details->pw == NULL)
	details->pw = getpwuid(details->cred.euid);
    if (details->pw != NULL && (details->pw = pw_dup(details->pw)) == NULL)
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");
}

static void
sudo_check_suid(const char *sudo)
{
    char pathbuf[PATH_MAX];
    struct stat sb;
    bool qualified;

    if (geteuid() != ROOT_UID) {
	qualified = strchr(sudo, '/') != NULL;
	if (!qualified) {
	    char *path = getenv_unhooked("PATH");
	    if (path != NULL) {
		const char *cp, *ep;
		const char *pathend = path + strlen(path);

		for (cp = sudo_strsplit(path, pathend, ":", &ep); cp != NULL;
		    cp = sudo_strsplit(NULL, pathend, ":", &ep)) {

		    int len = snprintf(pathbuf, sizeof(pathbuf), "%.*s/%s",
			(int)(ep - cp), cp, sudo);
		    if (len < 0 || len >= (ssize_t)sizeof(pathbuf))
			continue;
		    if (access(pathbuf, X_OK) == 0) {
			sudo = pathbuf;
			qualified = true;
			break;
		    }
		}
	    }
	}

	if (qualified && stat(sudo, &sb) == 0) {
	    if (sb.st_uid != ROOT_UID || !ISSET(sb.st_mode, S_ISUID)) {
		sudo_fatalx(
		    "%s must be owned by uid %d and have the setuid bit set",
		    sudo, ROOT_UID);
	    } else {
		sudo_fatalx("effective uid is not %d, is %s on a file system "
		    "with the 'nosuid' option set or an NFS file system without"
		    " root privileges?", ROOT_UID, sudo);
	    }
	} else {
	    sudo_fatalx(
		"effective uid is not %d, is sudo installed setuid root?",
		ROOT_UID);
	}
    }
}

bool
set_user_groups(struct command_details *details)
{
    bool ret = false;

    if (!ISSET(details->flags, CD_PRESERVE_GROUPS)) {
	if (details->cred.ngroups >= 0) {
	    if (setgroups(details->cred.ngroups, details->cred.groups) < 0) {
		sudo_warn("%s", "unable to set supplementary group IDs");
		goto done;
	    }
	}
    }
    if (ISSET(details->flags, CD_SET_EGID) && setegid(details->cred.egid)) {
	sudo_warn("unable to set effective gid to runas gid %u",
	    (unsigned int)details->cred.egid);
	goto done;
    }
    if (ISSET(details->flags, CD_SET_GID) && setgid(details->cred.gid)) {
	sudo_warn("unable to set gid to runas gid %u",
	    (unsigned int)details->cred.gid);
	goto done;
    }
    ret = true;

done:
    CLR(details->flags, CD_SET_GROUPS);
    return ret;
}

int
run_command(struct command_details *details)
{
    struct command_status cstat;
    int status = W_EXITCODE(1, 0);

    cstat.type = CMD_INVALID;
    cstat.val = 0;

    if (details->command == NULL) {
	sudo_warnx("%s", "command not set by the security policy");
	return status;
    }
    if (details->argv == NULL) {
	sudo_warnx("%s", "argv not set by the security policy");
	return status;
    }
    if (details->envp == NULL) {
	sudo_warnx("%s", "envp not set by the security policy");
	return status;
    }

    sudo_execute(details, &cstat);

    switch (cstat.type) {
    case CMD_ERRNO:
	iolog_close(0, cstat.val);
	policy_close(0, cstat.val);
	audit_close(SUDO_PLUGIN_EXEC_ERROR, cstat.val);
	break;
    case CMD_WSTATUS:
	status = cstat.val;
	iolog_close(status, 0);
	policy_close(status, 0);
	audit_close(SUDO_PLUGIN_WAIT_STATUS, cstat.val);
	break;
    default:
	sudo_warnx("unexpected child termination condition: %d", cstat.type);
	break;
    }
    return status;
}

/*
 * Format struct sudo_settings as name=value pairs for the plugin.
 */
static char **
format_plugin_settings(struct plugin_container *plugin)
{
    size_t plugin_settings_size;
    struct sudo_debug_file *debug_file;
    struct sudo_settings *setting;
    char **plugin_settings;
    unsigned int i = 0;

    if (sudo_settings_arr[ARG_IGNORE_TICKET].value == NULL &&
	    sudo_settings_arr[ARG_UPDATE_TICKET].value == NULL) {
	sudo_settings_arr[ARG_UPDATE_TICKET].value = "true";
    }

    plugin_settings_size = 2;
    for (setting = sudo_settings_arr; setting->name != NULL; setting++)
	plugin_settings_size++;
    if (plugin->debug_files != NULL) {
	TAILQ_FOREACH(debug_file, plugin->debug_files, entries)
	    plugin_settings_size++;
    }

    plugin_settings = reallocarray(NULL, plugin_settings_size, sizeof(char *));
    if (plugin_settings == NULL)
	goto bad;
    plugin_settings[i] = sudo_new_key_val("plugin_path", plugin->path);
    if (plugin_settings[i] == NULL)
	goto bad;
    for (setting = sudo_settings_arr; setting->name != NULL; setting++) {
	if (setting->value != NULL) {
	    plugin_settings[++i] =
		sudo_new_key_val(setting->name, setting->value);
	    if (plugin_settings[i] == NULL)
		goto bad;
	}
    }
    if (plugin->debug_files != NULL) {
	TAILQ_FOREACH(debug_file, plugin->debug_files, entries) {
	    if (asprintf(&plugin_settings[++i], "debug_flags=%s %s",
		debug_file->debug_file, debug_file->debug_flags) == -1)
		goto bad;
	}
    }
    plugin_settings[i + 1] = NULL;

    if (!gc_add(GC_VECTOR, plugin_settings))
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");

    return plugin_settings;
bad:
    while (i--)
	free(plugin_settings[i]);
    free(plugin_settings);
    return NULL;
}

static void
policy_open(void)
{
    char **plugin_settings;
    const char *errstr = NULL;
    int ok;

    plugin_settings = format_plugin_settings(&policy_plugin);
    if (plugin_settings == NULL)
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");

    switch (policy_plugin.u.generic->version) {
    case SUDO_API_MKVERSION(1, 0):
    case SUDO_API_MKVERSION(1, 1):
	ok = policy_plugin.u.policy_1_0->open(policy_plugin.u.io_1_0->version,
	    sudo_conversation_1_7, sudo_conversation_printf, plugin_settings,
	    user_info_arr, submit_envp);
	break;
    default:
	ok = policy_plugin.u.policy->open(SUDO_API_VERSION, sudo_conversation,
	    sudo_conversation_printf, plugin_settings, user_info_arr, submit_envp,
	    policy_plugin.options, &errstr);
    }

    if (ok != 1) {
	if (ok == -2)
	    usage();
	else {
	    sudo_fatalx("%s", "unable to initialize policy plugin");
	}
    }
}

static void
policy_close(int exit_status, int error_code)
{
    if (policy_plugin.u.policy->close != NULL) {
	policy_plugin.u.policy->close(exit_status, error_code);
    } else if (error_code != 0) {
	if (command_details.command != NULL) {
	    errno = error_code;
	    sudo_warn("unable to execute %s", command_details.command);
	}
    }
}

static int
policy_show_version(int verbose)
{
    int ret = true;

    if (policy_plugin.u.policy->show_version != NULL)
	ret = policy_plugin.u.policy->show_version(verbose);
    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15)) {
	if (policy_plugin.u.policy->close != NULL)
	    policy_plugin.u.policy->close(0, 0);
    }

    return ret;
}

static bool
policy_check(int argc, char * const argv[], char *env_add[],
    char **command_info[], char **run_argv[], char **run_envp[])
{
    const char *errstr = NULL;
    int ok;

    if (policy_plugin.u.policy->check_policy == NULL) {
	sudo_fatalx("policy plugin %s is missing the \"check_policy\" method",
	    policy_plugin.name);
    }
    ok = policy_plugin.u.policy->check_policy(argc, argv, env_add,
	command_info, run_argv, run_envp, &errstr);

    if (ok != 1) {
	switch (ok) {
	case 0:
	    audit_reject(policy_plugin.name, SUDO_POLICY_PLUGIN,
		errstr ? errstr : ("command rejected by policy"),
		*command_info);
	    break;
	case -1:
	    audit_error(policy_plugin.name, SUDO_POLICY_PLUGIN,
		errstr ? errstr : ("policy plugin error"),
		*command_info);
	    break;
	case -2:
	    usage();
	    break;
	}
	return false;
    }
    return audit_accept(policy_plugin.name, SUDO_POLICY_PLUGIN,
	*command_info, *run_argv, *run_envp);
}

static void
policy_list(int argc, char * const argv[], int verbose, const char *user)
{
    const char *errstr = NULL;
    const char * const command_info_local[] = {
	"command=list",
	NULL
    };
    int ok;

    if (policy_plugin.u.policy->list == NULL) {
	sudo_fatalx("policy plugin %s does not support listing privileges",
	    policy_plugin.name);
    }
    ok = policy_plugin.u.policy->list(argc, argv, verbose, user, &errstr);

    switch (ok) {
    case 1:
	audit_accept(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    (char **)command_info_local, argv, submit_envp);
	break;
    case 0:
	audit_reject(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    errstr ? errstr : ("command rejected by policy"),
	    (char **)command_info_local);
	break;
    default:
	audit_error(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    errstr ? errstr : ("policy plugin error"),
	    (char **)command_info_local);
	break;
    }

    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15))
	policy_close(0, 0);
    audit_close(SUDO_PLUGIN_NO_STATUS, 0);

    exit(ok != 1);
}

static void
policy_validate(char * const argv[])
{
    const char *errstr = NULL;
    const char * const command_info_local[] = {
	"command=validate",
	NULL
    };
    int ok = 0;

    if (policy_plugin.u.policy->validate == NULL) {
	sudo_fatalx("policy plugin %s does not support the -v option",
	    policy_plugin.name);
    }
    ok = policy_plugin.u.policy->validate(&errstr);

    switch (ok) {
    case 1:
	audit_accept(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    (char **)command_info_local, argv, submit_envp);
	break;
    case 0:
	audit_reject(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    errstr ? errstr : ("command rejected by policy"),
	    (char **)command_info_local);
	break;
    default:
	audit_error(policy_plugin.name, SUDO_POLICY_PLUGIN,
	    errstr ? errstr : ("policy plugin error"),
	    (char **)command_info_local);
	break;
    }

    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15))
	policy_close(0, 0);
    audit_close(SUDO_PLUGIN_NO_STATUS, 0);

    exit(ok != 1);
}

static void
policy_invalidate(int unlinkit)
{
    if (policy_plugin.u.policy->invalidate == NULL) {
	sudo_fatalx("policy plugin %s does not support the -k/-K options",
	    policy_plugin.name);
    }
    policy_plugin.u.policy->invalidate(unlinkit);
    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15)) {
	if (policy_plugin.u.policy->close != NULL)
	    policy_plugin.u.policy->close(0, 0);
    }

    audit_close(SUDO_PLUGIN_NO_STATUS, 0);

    exit(EXIT_SUCCESS);
}

int
policy_init_session(struct command_details *details)
{
    const char *errstr = NULL;
    int ret = true;

    if (ISSET(details->flags, CD_SET_GROUPS)) {
	if (!set_user_groups(details))
	    goto done;
    }

    if (ISSET(details->flags, CD_SET_UMASK))
	(void) umask(details->umask);

    if (policy_plugin.u.policy->init_session) {
	switch (policy_plugin.u.generic->version) {
	case SUDO_API_MKVERSION(1, 0):
	case SUDO_API_MKVERSION(1, 1):
	    ret = policy_plugin.u.policy_1_0->init_session(details->pw);
	    break;
	default:
	    ret = policy_plugin.u.policy->init_session(details->pw,
		&details->envp, &errstr);
	}
	if (ret != 1) {
	    audit_error(policy_plugin.name, SUDO_POLICY_PLUGIN,
		errstr ? errstr : ("policy plugin error"),
		details->info);
	}
    }

done:
    return ret;
}

static int
iolog_open_int(struct plugin_container *plugin, char * const command_info_arr[],
    int argc, char * const argv[], char * const run_envp[], const char **errstr)
{
    char **plugin_settings;
    int ret;

    plugin_settings = format_plugin_settings(plugin);
    if (plugin_settings == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	return -1;
    }

    switch (plugin->u.generic->version) {
    case SUDO_API_MKVERSION(1, 0):
	ret = plugin->u.io_1_0->open(plugin->u.io_1_0->version,
	    sudo_conversation_1_7, sudo_conversation_printf, plugin_settings,
	    user_info_arr, argc, argv, run_envp);
	break;
    case SUDO_API_MKVERSION(1, 1):
	ret = plugin->u.io_1_1->open(plugin->u.io_1_1->version,
	    sudo_conversation_1_7, sudo_conversation_printf, plugin_settings,
	    user_info_arr, command_info_arr, argc, argv, run_envp);
	break;
    default:
	ret = plugin->u.io->open(SUDO_API_VERSION, sudo_conversation,
	    sudo_conversation_printf, plugin_settings, user_info_arr, command_info_arr,
	    argc, argv, run_envp, plugin->options, errstr);
    }

    return ret;
}

static bool
iolog_open(char * const command_info_arr[], int argc, char * const argv[],
    char * const run_envp[])
{
    struct plugin_container *plugin, *next;
    const char *errstr = NULL;

    TAILQ_FOREACH_SAFE(plugin, &io_plugins, entries, next) {
	int ok = iolog_open_int(plugin, command_info_arr, argc, argv, run_envp,
	    &errstr);
	switch (ok) {
	case 1:
	    break;
	case 0:
	    unlink_plugin(&io_plugins, plugin);
	    break;
	case -2:
	    usage();
	    break;
	default:
	    sudo_warnx("error initializing I/O plugin %s",
		plugin->name);
	    audit_error(plugin->name, SUDO_IO_PLUGIN,
		errstr ? errstr : ("error initializing I/O plugin"),
		command_info_arr);
	    return false;
	}
    }

    return true;
}

static void
iolog_close(int exit_status, int error_code)
{
    struct plugin_container *plugin;

    TAILQ_FOREACH(plugin, &io_plugins, entries) {
	if (plugin->u.io->close != NULL) {
	    plugin->u.io->close(exit_status, error_code);
	}
    }
}

static void
iolog_show_version(int verbose, int argc, char * const argv[],
    char * const envp[])
{
    const char *errstr = NULL;
    struct plugin_container *plugin;

    TAILQ_FOREACH(plugin, &io_plugins, entries) {
	int ok = iolog_open_int(plugin, NULL, argc, argv, envp, &errstr);
	if (ok != -1) {
	    if (plugin->u.io->show_version != NULL) {
		plugin->u.io->show_version(verbose);
	    }
	    if (plugin->u.io->version >= SUDO_API_MKVERSION(1, 15)) {
		if (plugin->u.io->close != NULL)
		    plugin->u.io->close(0, 0);
	    }
	}
    }
}

static void
unlink_plugin(struct plugin_container_list *plugin_list,
    struct plugin_container *plugin)
{
    void (*deregister_hooks_fn)(int , int (*)(struct sudo_hook *)) = NULL;

    if (plugin->u.generic->version >= SUDO_API_MKVERSION(1, 2)) {
	switch (plugin->u.generic->type) {
	case SUDO_IO_PLUGIN:
	    deregister_hooks_fn = plugin->u.io->deregister_hooks;
	    break;
	case SUDO_AUDIT_PLUGIN:
	    deregister_hooks_fn = plugin->u.audit->deregister_hooks;
	    break;
	default:
	    break;
	}
    }
    if (deregister_hooks_fn != NULL) {
	deregister_hooks_fn(SUDO_HOOK_VERSION, deregister_hook);
    }

    TAILQ_REMOVE(plugin_list, plugin, entries);
    free_plugin_container(plugin, true);
}

static int
audit_open_int(struct plugin_container *plugin, const char **errstr)
{
    char **plugin_settings;
    int ret;

    plugin_settings = format_plugin_settings(plugin);
    if (plugin_settings == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	return -1;
    }

    ret = plugin->u.audit->open(SUDO_API_VERSION, sudo_conversation,
	sudo_conversation_printf, plugin_settings, user_info_arr,
	submit_optind, submit_argv, submit_envp, plugin->options, errstr);

    return ret;
}

static void
audit_open(void)
{
    struct plugin_container *plugin, *next;
    const char *errstr = NULL;

    TAILQ_FOREACH_SAFE(plugin, &audit_plugins, entries, next) {
	int ok = audit_open_int(plugin, &errstr);
	switch (ok) {
	case 1:
	    break;
	case 0:
	    unlink_plugin(&audit_plugins, plugin);
	    break;
	case -2:
	    usage();
	    break;
	default:
	    sudo_fatalx("error initializing audit plugin %s",
		plugin->name);
	}
    }
}

static void
audit_close(int status_type, int status)
{
    struct plugin_container *plugin;

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
	if (plugin->u.audit->close != NULL) {
	    plugin->u.audit->close(status_type, status);
	}
    }
}

static void
audit_show_version(int verbose)
{
    struct plugin_container *plugin;

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
	if (plugin->u.audit->show_version != NULL) {
	    plugin->u.audit->show_version(verbose);
	}
	if (plugin->u.audit->close != NULL)
	    plugin->u.audit->close(SUDO_PLUGIN_NO_STATUS, 0);
    }
}

static bool
audit_error2(struct plugin_container *source, const char *plugin_name,
    unsigned int plugin_type, const char *audit_msg, char * const command_info_arr[])
{
    struct plugin_container *plugin;
    const char *errstr = NULL;
    bool ret = true;
    int ok;

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
	if (plugin->u.audit->error == NULL)
	    continue;

	if (plugin == source)
	    continue;

	ok = plugin->u.audit->error(plugin_name, plugin_type,
	    audit_msg, command_info_arr, &errstr);
	if (ok != 1) {
	    sudo_warnx("%s: unable to log error event%s%s",
		plugin->name, errstr ? ": " : "", errstr ? errstr : "");
	    ret = false;
	}
    }

    return ret;
}

bool
audit_accept(const char *plugin_name, unsigned int plugin_type,
    char * const command_info_arr[], char * const run_argv[],
    char * const run_envp[])
{
    struct plugin_container *plugin;
    const char *errstr = NULL;
    int ok;

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
	if (plugin->u.audit->accept == NULL)
	    continue;

	ok = plugin->u.audit->accept(plugin_name, plugin_type,
	    command_info_arr, run_argv, run_envp, &errstr);
	if (ok != 1) {
	    sudo_warnx("%s: unable to log accept event%s%s",
		plugin->name, errstr ? ": " : "", errstr ? errstr : "");

	    audit_error2(plugin, plugin->name, SUDO_AUDIT_PLUGIN,
		errstr ? errstr : ("audit plugin error"), command_info_arr);
	    return false;
	}
    }

    return true;
}

bool
audit_reject(const char *plugin_name, unsigned int plugin_type,
    const char *audit_msg, char * const command_info_arr[])
{
    struct plugin_container *plugin;
    const char *errstr = NULL;
    bool ret = true;
    int ok;

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
	if (plugin->u.audit->reject == NULL)
	    continue;

	ok = plugin->u.audit->reject(plugin_name, plugin_type,
	    audit_msg, command_info_arr, &errstr);
	if (ok != 1) {
	    sudo_warnx("%s: unable to log reject event%s%s",
		plugin->name, errstr ? ": " : "", errstr ? errstr : "");

	    audit_error2(plugin, plugin->name, SUDO_AUDIT_PLUGIN,
		errstr ? errstr : ("audit plugin error"), command_info_arr);

	    ret = false;
	    break;
	}
    }

    return ret;
}

bool
audit_error(const char *plugin_name, unsigned int plugin_type,
    const char *audit_msg, char * const command_info_arr[])
{
    return audit_error2(NULL, plugin_name, plugin_type, audit_msg,
	command_info_arr);
}

static int
approval_open_int(struct plugin_container *plugin)
{
    char **plugin_settings;
    const char *errstr = NULL;
    int ret;

    plugin_settings = format_plugin_settings(plugin);
    if (plugin_settings == NULL)
	sudo_fatalx("%s: %s", __func__, "unable to allocate memory");

    ret = plugin->u.approval->open(SUDO_API_VERSION, sudo_conversation,
	sudo_conversation_printf, plugin_settings, user_info_arr, submit_optind,
	submit_argv, submit_envp, plugin->options, &errstr);

    switch (ret) {
    case 1:
	break;
    case 0:
	unlink_plugin(&approval_plugins, plugin);
	break;
    case -2:
	usage();
	break;
    default:
	sudo_fatalx("error initializing approval plugin %s",
	    plugin->name);
    }

    return ret;
}

static void
approval_show_version(int verbose)
{
    struct plugin_container *plugin, *next;
    int ok;

    TAILQ_FOREACH_SAFE(plugin, &approval_plugins, entries, next) {
	if (plugin->u.approval->show_version == NULL)
	    continue;

	ok = approval_open_int(plugin);
	if (ok == 1) {
	    plugin->u.approval->show_version(verbose);
	    if (plugin->u.approval->close != NULL)
		plugin->u.approval->close();
	}
    }
}

bool
approval_check(char * const command_info_arr[], char * const run_argv[],
    char * const run_envp[])
{
    struct plugin_container *plugin, *next;
    const char *errstr = NULL;
    int ok;

    TAILQ_FOREACH_SAFE(plugin, &approval_plugins, entries, next) {
	if (plugin->u.approval->check == NULL)
	    continue;

	ok = approval_open_int(plugin);
	if (ok != 1)
	    continue;

	ok = plugin->u.approval->check(command_info_arr, run_argv, run_envp,
	    &errstr);

	switch (ok) {
	case 0:
	    audit_reject(plugin->name, SUDO_APPROVAL_PLUGIN,
		errstr ? errstr : ("command rejected by approver"),
		command_info_arr);
	    break;
	case 1:
	    if (!audit_accept(plugin->name, SUDO_APPROVAL_PLUGIN, command_info_arr,
		    run_argv, run_envp))
		ok = -1;
	    break;
	case -1:
	    audit_error(plugin->name, SUDO_APPROVAL_PLUGIN,
		errstr ? errstr : ("approval plugin error"),
		command_info_arr);
	    break;
	case -2:
	    usage();
	    break;
	}

	if (plugin->u.approval->close != NULL) {
	    plugin->u.approval->close();
	}

	if (ok != 1)
	    return false;
    }

    return true;
}

/*
 * Plugin event infrastructure.
 * Note: simplified -- we don't have the full event loop wired in yet,
 * but the API surface is here for plugins to use.
 */
static void
plugin_event_callback(int fd, int what, void *v)
{
    struct sudo_plugin_event_int *ev_int = v;
    ev_int->callback(fd, what, ev_int->closure);
}

static int
plugin_event_set(struct sudo_plugin_event *pev, int fd, int events,
    sudo_ev_callback_t callback, void *closure)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    if (sudo_ev_set(&ev_int->private, fd, events, plugin_event_callback, ev_int) == -1)
	return -1;

    ev_int->callback = callback;
    ev_int->closure = closure;
    ev_int->private.base = sudo_event_base;

    return 1;
}

static int
plugin_event_add(struct sudo_plugin_event *pev, struct timespec *timo)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    if (sudo_ev_add(NULL, &ev_int->private, timo, 0) == -1)
	return -1;
    return 1;
}

static int
plugin_event_del(struct sudo_plugin_event *pev)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    if (sudo_ev_del(NULL, &ev_int->private) == -1)
	return -1;
    return 1;
}

static int
plugin_event_pending(struct sudo_plugin_event *pev, int events,
    struct timespec *ts)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    return sudo_ev_pending(&ev_int->private, events, ts);
}

static int
plugin_event_fd(struct sudo_plugin_event *pev)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    return sudo_ev_get_fd(&ev_int->private);
}

static void
plugin_event_loopbreak(struct sudo_plugin_event *pev)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    sudo_ev_loopbreak(ev_int->private.base);
}

static void
plugin_event_setbase(struct sudo_plugin_event *pev, void *base)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    if (ev_int->private.base != NULL)
	sudo_ev_del(ev_int->private.base, &ev_int->private);
    ev_int->private.base = base ? base : sudo_event_base;
}

static void
plugin_event_free(struct sudo_plugin_event *pev)
{
    struct sudo_plugin_event_int *ev_int;

    ev_int = __containerof(pev, struct sudo_plugin_event_int, public);
    sudo_ev_free(&ev_int->private);
}

struct sudo_plugin_event *
sudo_plugin_event_alloc(void)
{
    struct sudo_plugin_event_int *ev_int;

    if ((ev_int = malloc(sizeof(*ev_int))) == NULL)
	return NULL;

    ev_int->public.set = plugin_event_set;
    ev_int->public.add = plugin_event_add;
    ev_int->public.del = plugin_event_del;
    ev_int->public.fd = plugin_event_fd;
    ev_int->public.pending = plugin_event_pending;
    ev_int->public.setbase = plugin_event_setbase;
    ev_int->public.loopbreak = plugin_event_loopbreak;
    ev_int->public.free = plugin_event_free;

    ev_int->debug_instance = 0;

    memset(&ev_int->private, 0, sizeof(ev_int->private));

    return &ev_int->public;
}

static void
free_plugin_container(struct plugin_container *plugin, bool ioplugin)
{
    free(plugin->path);
    free(plugin->name);
    if (plugin->options != NULL) {
	int i = 0;
	while (plugin->options[i] != NULL)
	    free(plugin->options[i++]);
	free(plugin->options);
    }
    if (ioplugin)
	free(plugin);
}

bool
gc_add(enum sudo_gc_types type, void *v)
{
#ifdef NO_LEAKS
    struct sudo_gc_entry *gc;

    if (v == NULL)
	return false;

    gc = calloc(1, sizeof(*gc));
    if (gc == NULL) {
	sudo_warnx("%s: %s", __func__, "unable to allocate memory");
	return false;
    }
    switch (type) {
    case GC_PTR:
	gc->u.ptr = v;
	break;
    case GC_VECTOR:
	gc->u.vec = v;
	break;
    default:
	free(gc);
	sudo_warnx("unexpected garbage type %d", type);
	return false;
    }
    gc->type = type;
    SLIST_INSERT_HEAD(&sudo_gc_list, gc, entries);
    return true;
#else
    (void)type;
    (void)v;
    return true;
#endif /* NO_LEAKS */
}

#ifdef NO_LEAKS
static void
gc_run(void)
{
    struct plugin_container *plugin;
    struct sudo_gc_entry *gc;
    char **cur;

    while ((gc = SLIST_FIRST(&sudo_gc_list))) {
	SLIST_REMOVE_HEAD(&sudo_gc_list, entries);
	switch (gc->type) {
	case GC_PTR:
	    free(gc->u.ptr);
	    free(gc);
	    break;
	case GC_VECTOR:
	    for (cur = gc->u.vec; *cur != NULL; cur++)
		free(*cur);
	    free(gc->u.vec);
	    free(gc);
	    break;
	default:
	    sudo_warnx("unexpected garbage type %d", gc->type);
	}
    }

    free_plugin_container(&policy_plugin, false);
    while ((plugin = TAILQ_FIRST(&io_plugins))) {
	TAILQ_REMOVE(&io_plugins, plugin, entries);
	free_plugin_container(plugin, true);
    }
}
#endif /* NO_LEAKS */

static void
gc_init(void)
{
#ifdef NO_LEAKS
    atexit(gc_run);
#endif
}

void
cleanup(int gotsignal)
{
    (void)gotsignal;
    /* Placeholder for signal-safe cleanup. */
}

/* ===================================================================
 * main() -- Entry point
 * =================================================================== */

int
main(int argc, char *argv[], char *envp[])
{
    int nargc, status = 0;
    char **nargv, **env_add;
    char **command_info_local = NULL, **argv_out = NULL, **run_envp = NULL;
    const char * const allowed_prognames[] = { "sudo", "sudoedit", NULL };
    sigset_t mask;

    /* Only allow "sudo" or "sudoedit" as the program name. */
    setprogname(argc > 0 ? argv[0] : "sudo");

    /* Crank resource limits to unlimited. */
    unlimit_sudo();

    /* Make sure fds 0-2 are open and do OS-specific initialization. */
    fix_fds();
    os_init_common(argc, argv, envp);

    setlocale(LC_ALL, "");
    /* No gettext -- bindtextdomain/textdomain removed */

    (void) tzset();

    /* Initialize the conf subsystem (debug portion). */
    if (sudo_conf_read(NULL, SUDO_CONF_DEBUG) == -1)
	exit(EXIT_FAILURE);

    /* Make sure we are setuid root. */
    sudo_check_suid(argc > 0 ? argv[0] : "sudo");

    /* Save original signal state and setup default signal handlers. */
    save_signals();
    init_signals();

    /* Reset signal mask to the default value (unblock). */
    (void) sigemptyset(&mask);
    (void) sigprocmask(SIG_SETMASK, &mask, NULL);

    /* Parse the rest of sudo.conf. */
    sudo_conf_read(NULL, SUDO_CONF_ALL & ~SUDO_CONF_DEBUG);

    /* Fill in user_info with user name, uid, cwd, etc. */
    if ((user_info_arr = get_user_info(&user_details)) == NULL)
	exit(EXIT_FAILURE);

    /* Disable core dumps if not enabled in sudo.conf. */
    if (sudo_conf_disable_coredump())
	disable_coredump();

    /* Parse command line arguments, preserving the original argv/envp. */
    submit_argv = argv;
    submit_envp = envp;
    sudo_mode = parse_args(argc, argv, &submit_optind, &nargc, &nargv,
	&sudo_settings_ptr, &env_add);

    /* Print sudo version early, in case of plugin init failure. */
    if (ISSET(sudo_mode, MODE_VERSION)) {
	printf("Sudo version %s\n", "1.9.13p2");
	if (user_details.cred.uid == ROOT_UID)
	    (void) printf("Configure options: %s\n", CONFIGURE_ARGS);
    }

    /* Use conversation function for sudo_(warn|fatal)x? for plugins. */
    sudo_warn_set_conversation(sudo_conversation);

    /* Load plugins. */
    if (!sudo_load_plugins())
	sudo_fatalx("%s", "fatal error, unable to load plugins");

    /* Allocate event base so plugin can use it. */
    if ((sudo_event_base = sudo_ev_base_alloc()) == NULL)
	sudo_fatalx("%s", "unable to allocate memory");

    /* Open policy and audit plugins. */
    audit_open();
    policy_open();

    switch (sudo_mode & MODE_MASK) {
	case MODE_VERSION:
	    policy_show_version(!user_details.cred.uid);
	    iolog_show_version(!user_details.cred.uid, nargc, nargv,
		submit_envp);
	    approval_show_version(!user_details.cred.uid);
	    audit_show_version(!user_details.cred.uid);
	    break;
	case MODE_VALIDATE:
	case MODE_VALIDATE|MODE_INVALIDATE:
	    policy_validate(nargv);
	    break;
	case MODE_KILL:
	case MODE_INVALIDATE:
	    policy_invalidate(sudo_mode == MODE_KILL);
	    break;
	case MODE_CHECK:
	case MODE_CHECK|MODE_INVALIDATE:
	case MODE_LIST:
	case MODE_LIST|MODE_INVALIDATE:
	    policy_list(nargc, nargv, ISSET(sudo_mode, MODE_LONG_LIST),
		list_user);
	    break;
	case MODE_EDIT:
	case MODE_RUN:
	    if (!policy_check(nargc, nargv, env_add, &command_info_local, &argv_out,
		    &run_envp))
		goto access_denied;

	    /* Reset nargv/nargc based on argv_out. */
	    for (nargv = argv_out, nargc = 0; nargv[nargc] != NULL; nargc++)
		continue;
	    if (nargc == 0)
		sudo_fatalx("%s",
		    "plugin did not return a command to execute");

	    /* Approval plugins run after policy plugin accepts the command. */
	    if (!approval_check(command_info_local, nargv, run_envp))
		goto access_denied;

	    /* Open I/O plugin once policy and approval plugins succeed. */
	    if (!iolog_open(command_info_local, nargc, nargv, run_envp))
		goto access_denied;

	    /* Audit the accept event on behalf of the sudo front-end. */
	    if (!audit_accept("sudo", SUDO_FRONT_END, command_info_local,
		    nargv, run_envp))
		goto access_denied;

	    /* Setup command details and run command/edit. */
	    command_info_to_details(command_info_local, &command_details);
	    command_details.tty = user_details.tty;
	    command_details.argv = nargv;
	    command_details.argc = nargc;
	    command_details.envp = run_envp;
	    command_details.evbase = sudo_event_base;
	    if (ISSET(sudo_mode, MODE_LOGIN_SHELL))
		SET(command_details.flags, CD_LOGIN_SHELL);
	    if (ISSET(sudo_mode, MODE_BACKGROUND))
		SET(command_details.flags, CD_BACKGROUND);
	    if (ISSET(command_details.flags, CD_SUDOEDIT)) {
		status = sudo_edit(&command_details);
	    } else {
		status = run_command(&command_details);
	    }
	    break;
	default:
	    sudo_fatalx("unexpected sudo mode 0x%x", sudo_mode);
    }

    /*
     * If the command was terminated by a signal, sudo needs to terminate
     * the same way.
     */
    if (WIFSIGNALED(status)) {
	struct sigaction sa;

	if (WCOREDUMP(status))
	    disable_coredump();

	memset(&sa, 0, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = SIG_DFL;
	sigaction(WTERMSIG(status), &sa, NULL);
	kill(getpid(), WTERMSIG(status));
    }
    exit(WEXITSTATUS(status));

access_denied:
    /* Policy/approval failure, close policy and audit plugins before exit. */
    if (policy_plugin.u.policy->version >= SUDO_API_MKVERSION(1, 15))
	policy_close(0, EACCES);
    audit_close(SUDO_PLUGIN_NO_STATUS, 0);
    exit(EXIT_FAILURE);
}
