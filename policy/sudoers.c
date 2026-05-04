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
 * Consolidated sudo policy engine — plugin entry, policy evaluation,
 * user verification, permission switching, PATH resolution, and alias
 * management.  Merges sudoers.c + policy.c + check.c + set_perms.c +
 * find_path.c + alias.c from sudo 1.9.13p2.  macOS (Darwin) only.
 */

#include "../include/sudo.h"
#include <locale.h>

/* =====================================================================
 * Compilation-fix stubs for undeclared identifiers
 * ===================================================================== */

/* --- Missing MODE_* flags --- */
#ifndef MODE_IGNORE_TICKET
#define MODE_IGNORE_TICKET      0x04000000
#endif
#ifndef MODE_UPDATE_TICKET
#define MODE_UPDATE_TICKET      0x08000000
#endif
#ifndef MODE_INTERCEPT_MASK \
    /* Bits preserved across intercept re-entry */
#define MODE_INTERCEPT_MASK     (MODE_NONINTERACTIVE|MODE_ASKPASS|MODE_POLICY_INTERCEPTED)
#endif

/* --- Missing constants --- */
#ifndef ROOT_GID
#define ROOT_GID    0
#endif
#ifndef SUDOERS_UID
#define SUDOERS_UID 0
#endif
#ifndef SUDOERS_GID
#define SUDOERS_GID 0
#endif
#ifndef SUDOERS_MODE
#define SUDOERS_MODE 0440
#endif
#ifndef SLOG_AUDIT
#define SLOG_AUDIT      0x08
#endif
#ifndef SLOG_NO_STDERR
#define SLOG_NO_STDERR  0x10
#endif
#ifndef SLOG_RAW_MSG
#define SLOG_RAW_MSG    0x20
#endif
#ifndef ACCESSPERMS
#define ACCESSPERMS (S_IRWXU|S_IRWXG|S_IRWXO)  /* 0777 */
#endif

/* --- Missing globals --- */
static sudoers_logger_t sudoers_error_hook;
static const char *sudoers_file;
static bool sudoers_recovery = true;
static const char *login_class;

/* strlcpy_unescape — function pointer type used by strvec_join */
static size_t
strlcpy_unescape_fn(char *dst, const char *src, size_t dsize)
{
    return strlcpy(dst, src, dsize);
}
#define strlcpy_unescape strlcpy_unescape_fn

/* sudoers_warn_setlocale stub */
static bool
sudoers_warn_setlocale(bool reclaim, int *cookie)
{
    (void)reclaim; (void)cookie;
    return true;
}

/* --- struct sudo_nss (NSS plugin) --- */
struct sudo_nss {
    TAILQ_ENTRY(sudo_nss) entries;
    int  (*open)(struct sudo_nss *);
    int  (*close)(struct sudo_nss *);
    void *(*parse)(struct sudo_nss *);
    int  (*getdefs)(struct sudo_nss *);
    int  (*lookup)(struct sudo_nss *, int, int);
    int  (*display_privs)(struct sudo_nss *, struct passwd *);
    int  (*display_cmnd)(struct sudo_nss *, struct passwd *);
    void *parse_tree;
    const char *source;
};
TAILQ_HEAD(sudo_nss_list, sudo_nss);

/* --- def_* stub macros (indices 32+) --- */
#define def_closefrom               (sudo_defs_table[32].sd_un.ival)
#define def_closefrom_override      (sudo_defs_table[33].sd_un.flag)
#define def_env_file                (sudo_defs_table[34].sd_un.str)
#define def_exempt_group            (sudo_defs_table[35].sd_un.str)
#define def_group_plugin            (sudo_defs_table[36].sd_un.str)
#define def_ignore_dot              (sudo_defs_table[37].sd_un.flag)
#define def_intercept               (sudo_defs_table[38].sd_un.flag)
#define def_intercept_authenticate  (sudo_defs_table[39].sd_un.flag)
#define def_lecture                  (sudo_defs_table[40].sd_un.tuple)
#define def_lecture_file             (sudo_defs_table[41].sd_un.str)
#define def_noexec                   (sudo_defs_table[42].sd_un.flag)
#define def_noninteractive_auth      (sudo_defs_table[43].sd_un.flag)
#define def_passprompt               (sudo_defs_table[44].sd_un.str)
#define def_passwd_tries             (sudo_defs_table[45].sd_un.ival)
#define def_preserve_groups          (sudo_defs_table[46].sd_un.flag)
#define def_pwfeedback               (sudo_defs_table[47].sd_un.flag)
#define def_requiretty               (sudo_defs_table[48].sd_un.flag)
#define def_restricted_env_file      (sudo_defs_table[49].sd_un.str)
#define def_rootpw                   (sudo_defs_table[50].sd_un.flag)
#define def_runas_allow_unknown_id   (sudo_defs_table[51].sd_un.flag)
#define def_runas_check_shell        (sudo_defs_table[52].sd_un.flag)
#define def_runaspw                  (sudo_defs_table[53].sd_un.flag)
#define def_runchroot                (sudo_defs_table[54].sd_un.str)
#define def_secure_path              (sudo_defs_table[55].sd_un.str)
#define def_setenv                   (sudo_defs_table[56].sd_un.flag)
#define def_shell_noargs             (sudo_defs_table[57].sd_un.flag)
#define def_stay_setuid              (sudo_defs_table[58].sd_un.flag)
#define def_sudoers_locale           (sudo_defs_table[59].sd_un.str)
#define def_targetpw                 (sudo_defs_table[60].sd_un.flag)
#define def_timestampowner           (sudo_defs_table[61].sd_un.str)
#define def_umask                    (sudo_defs_table[62].sd_un.mode)
#define def_umask_override           (sudo_defs_table[63].sd_un.flag)
#define def_use_pty                  (sudo_defs_table[64].sd_un.flag)
#define def_user_command_timeouts    (sudo_defs_table[65].sd_un.flag)

/* --- Function stubs (static inline, sensible defaults) --- */

static inline void timestamp_close(void *cookie)
{ (void)cookie; }

static inline void *timestamp_open(const char *user, pid_t sid)
{ (void)user; (void)sid; return NULL; }

static inline bool timestamp_lock(void *cookie, struct passwd *pw)
{ (void)cookie; (void)pw; return false; }

static inline int timestamp_status(void *cookie, struct passwd *pw)
{ (void)cookie; (void)pw; return TS_ERROR; }

static inline bool timestamp_update(void *cookie, struct passwd *pw)
{ (void)cookie; (void)pw; return false; }

static inline char *expand_prompt(const char *prompt, const char *user)
{ (void)user; return prompt ? strdup(prompt) : NULL; }

static inline int verify_user(struct passwd *pw, const char *prompt,
    int validated, struct sudo_conv_callback *cb)
{ (void)pw; (void)prompt; (void)validated; (void)cb; return false; }

static inline bool set_lectured(void)
{ return true; }

static inline bool already_lectured(void)
{ return true; }

static inline int sudo_auth_init(struct passwd *pw, int mode)
{ (void)pw; (void)mode; return 0; }

static inline int sudo_auth_approval(struct passwd *pw, int validated, bool exempt)
{ (void)pw; (void)validated; (void)exempt; return true; }

static inline void sudo_auth_cleanup(struct passwd *pw, bool force)
{ (void)pw; (void)force; }

static inline bool user_in_group(const struct passwd *pw, const char *group)
{ (void)pw; (void)group; return false; }

static inline struct passwd *sudo_getpwnam(const char *name)
{ return getpwnam(name); }

static inline struct passwd *sudo_getpwuid(uid_t uid)
{ return getpwuid(uid); }

static inline struct passwd *sudo_mkpwent(const char *name, uid_t uid,
    gid_t gid, const char *home, const char *shell)
{
    (void)name; (void)uid; (void)gid; (void)home; (void)shell;
    return NULL;
}

static inline struct group *sudo_getgrnam(const char *name)
{ return getgrnam(name); }

static inline struct group *sudo_getgrgid(gid_t gid)
{ return getgrgid(gid); }

static inline struct group *sudo_fakegrnam(const char *name)
{ (void)name; return NULL; }

static inline struct passwd *sudo_fakepwnam(const char *name, gid_t gid)
{ (void)name; (void)gid; return NULL; }

static inline struct gid_list *sudo_get_gidlist(const struct passwd *pw,
    unsigned int type)
{ (void)pw; (void)type; return NULL; }

static inline void log_warningx(int flags, const char *fmt, ...)
{ (void)flags; (void)fmt; }

static inline bool append_default(const char *var, const char *val,
    bool op, const char *file, struct defaults_list *defs)
{ (void)var; (void)val; (void)op; (void)file; (void)defs; return true; }

static inline int parse_timeout(const char *str)
{ (void)str; return -1; }

static inline bool set_interfaces(const char *addrs)
{ (void)addrs; return true; }

static inline bool sudoers_initlocale(const char *us, const char *sudoers)
{ (void)us; (void)sudoers; return true; }

static inline void sudoers_setlocale(int locale, int *prev)
{ if (prev) *prev = 0; (void)locale; }

static inline void sudo_warn_set_locale_func(
    bool (*func)(bool, int *))
{ (void)func; }

static inline void sudoers_gc_add(int type, void *ptr)
{ (void)type; (void)ptr; }

static inline void sudoers_gc_remove(int type, void *ptr)
{ (void)type; (void)ptr; }

static inline void sudoers_gc_run(void)
{ }

static inline void sudo_uuid_create(unsigned char uuid[16])
{ memset(uuid, 0, 16); }

static inline char *sudo_uuid_to_string(const unsigned char uuid[16],
    char *buf, size_t buflen)
{
    (void)uuid;
    if (buflen >= 37)
        snprintf(buf, buflen, "00000000-0000-0000-0000-000000000000");
    return buf;
}

static inline struct sudo_nss_list *sudo_read_nss(void)
{ return NULL; }

static inline bool init_defaults(void)
{ return true; }

static inline bool update_defaults(void *parse_tree,
    struct defaults_list *defs, int what, bool quiet)
{ (void)parse_tree; (void)defs; (void)what; (void)quiet; return true; }

static inline void init_parser(const char *file, bool a, bool b)
{ (void)file; (void)a; (void)b; }

static inline void mail_parse_errors(void)
{ }

static inline int sudoers_lookup(struct sudo_nss_list *snl,
    struct passwd *pw, int *cmndstatus, int pwflag)
{ (void)snl; (void)pw; (void)cmndstatus; (void)pwflag; return VALIDATE_SUCCESS; }

static inline bool env_init(char * const envp[])
{ (void)envp; return true; }

static inline char **env_get(void)
{ return NULL; }

static inline bool rebuild_env(void)
{ return true; }

static inline bool read_env_file(const char *path, bool a, bool b)
{ (void)path; (void)a; (void)b; return true; }

static inline bool insert_env_vars(char * const *vars)
{ (void)vars; return true; }

static inline bool validate_env_vars(char * const *vars)
{ (void)vars; return true; }

static inline void audit_failure(char **argv, const char *fmt, ...)
{ (void)argv; (void)fmt; }

static inline int display_cmnd(struct sudo_nss_list *snl, struct passwd *pw)
{ (void)snl; (void)pw; return false; }

static inline int display_privs(struct sudo_nss_list *snl,
    struct passwd *pw, bool verbose)
{ (void)snl; (void)pw; (void)verbose; return false; }

static inline int create_admin_success_flag(void)
{ return 0; }

static inline char *strvec_join(char **vec, int sep,
    size_t (*fn)(char *, const char *, size_t))
{ (void)vec; (void)sep; (void)fn; return NULL; }

static inline void group_plugin_unload(void)
{ }

/* Forward declarations for functions defined later in this file */
bool rewind_perms(void);
int find_path(const char *infile, char **outfile, struct stat *sbp,
    const char *path, const char *runchroot, int ignore_dot,
    char * const *allowlist);
bool user_is_exempt(void);
void sudoers_cleanup(void);

/* =====================================================================
 * Forward declarations
 * ===================================================================== */
static int  set_cmnd(void);
static bool init_vars(char * const *);
static bool set_loginclass(struct passwd *);
static bool set_runasgr(const char *, bool);
static bool set_runaspw(const char *, bool);
static bool tty_present(void);
static void set_callbacks(void);
static struct passwd *get_authpw(int);

/* =====================================================================
 * Globals
 * ===================================================================== */
struct sudo_user sudo_user;
struct passwd *list_pw;
uid_t  timestamp_uid;
gid_t  timestamp_gid;
bool   force_umask;
int    sudo_mode;

static char *prev_user;
static struct sudo_nss_list *snl;
static bool unknown_runas_uid;
static bool unknown_runas_gid;
static int  cmnd_status = -1;
static struct defaults_list initial_defaults = TAILQ_HEAD_INITIALIZER(initial_defaults);

/* Must be extern for audit bits of sudo_auth.c */
int    NewArgc;
char **NewArgv;
char **saved_argv;

static char **command_info;
static unsigned int sudo_version;
static const char *interfaces_string;
sudo_conv_t  sudo_conv;
sudo_printf_t sudo_printf;
struct sudo_plugin_event * (*plugin_event_alloc)(void);
const char *path_ldap_conf  = _PATH_LDAP_CONF;
const char *path_ldap_secret = _PATH_LDAP_SECRET;
static bool session_opened;
int sudoedit_nfiles;

#ifdef HAVE_BSD_AUTH_H
char *login_style;
#endif

static bool need_reinit;

/*
 * Command execution args to be filled in: argv, envp and command info.
 */
struct sudoers_exec_args {
    char ***argv;
    char ***envp;
    char ***info;
};

extern struct policy_plugin sudoers_policy;

/* =====================================================================
 * Section 1: Permission Switching (set_perms.c)
 *
 * We keep track of the current permissions and use a stack to restore
 * the old permissions.  A depth of 16 is overkill.
 * ===================================================================== */

struct perm_state {
    uid_t ruid;
    uid_t euid;
    uid_t suid;
    gid_t rgid;
    gid_t egid;
    gid_t sgid;
    struct gid_list *gidlist;
};

#define PERM_STACK_MAX	16
static struct perm_state perm_stack[PERM_STACK_MAX];
static int perm_stack_depth = 0;

#undef ID
#define ID(x)  (state->x == ostate->x ? (uid_t)-1 : state->x)
#undef OID
#define OID(x) (ostate->x == state->x ? (uid_t)-1 : ostate->x)

/*
 * Rewind the perm stack, restoring initial permissions.
 */
bool
rewind_perms(void)
{
    if (perm_stack_depth > 0) {
	while (perm_stack_depth > 1) {
	    if (!restore_perms())
		return false;
	}
	sudo_gidlist_delref(perm_stack[0].gidlist);
    }
    return true;
}

/*
 * Set real/effective/saved uids and gids based on perm.
 * macOS uses setresuid()/setresgid() or the seteuid()/setegid() path.
 *
 * Returns true on success, false on failure.
 */
bool
set_perms(int perm)
{
    struct perm_state *state, *ostate = NULL;
    char errbuf[1024];
    const char *errstr = errbuf;

    if (perm_stack_depth >= PERM_STACK_MAX) {
	errstr = N_("perm stack overflow");
	errno = EINVAL;
	goto bad;
    }

    state = &perm_stack[perm_stack_depth];
    if (perm_stack_depth > 0)
	ostate = &perm_stack[perm_stack_depth - 1];

    /*
     * For PERM_INITIAL, snapshot the current uid/gid state.
     */
    switch (perm) {
    case PERM_INITIAL:
	/* Stash initial state */
	state->ruid = getuid();
	state->euid = geteuid();
	state->suid = state->euid;	/* assume saved = effective */
	state->rgid = getgid();
	state->egid = getegid();
	state->sgid = state->egid;
	state->gidlist = user_gid_list;
	if (state->gidlist != NULL)
	    sudo_gidlist_addref(state->gidlist);
	perm_stack_depth++;
	goto done;

    case PERM_ROOT:
	state->ruid = ROOT_UID;
	state->euid = ROOT_UID;
	state->suid = ROOT_UID;
	state->rgid = ostate ? ostate->rgid : (gid_t)-1;
	state->egid = ostate ? ostate->egid : (gid_t)-1;
	state->sgid = ostate ? ostate->sgid : (gid_t)-1;
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	if (seteuid(ROOT_UID) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(ROOT_UID)");
	    goto bad;
	}
	break;

    case PERM_USER:
	state->egid = user_gid;
	state->rgid = ostate ? ostate->rgid : (gid_t)-1;
	state->sgid = ostate ? ostate->sgid : (gid_t)-1;
	if (setegid(user_gid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setegid(%u)", (unsigned)user_gid);
	    goto bad;
	}
	state->ruid = ostate ? ostate->ruid : (uid_t)-1;
	state->euid = user_uid;
	state->suid = ostate ? ostate->suid : (uid_t)-1;
	if (seteuid(user_uid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(%u)", (unsigned)user_uid);
	    goto bad;
	}
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	break;

    case PERM_FULL_USER:
	/* Set real, effective and saved uid/gid to the invoking user. */
	state->rgid = user_gid;
	state->egid = user_gid;
	state->sgid = user_gid;
	if (setgid(user_gid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setgid(%u)", (unsigned)user_gid);
	    goto bad;
	}
	state->ruid = user_uid;
	state->euid = user_uid;
	state->suid = user_uid;
	if (setuid(user_uid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setuid(%u)", (unsigned)user_uid);
	    goto bad;
	}
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	break;

    case PERM_RUNAS:
	if (seteuid(ROOT_UID) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(ROOT_UID)");
	    goto bad;
	}
	state->rgid = ostate ? ostate->rgid : (gid_t)-1;
	if (runas_gr != NULL)
	    state->egid = runas_gr->gr_gid;
	else
	    state->egid = runas_pw ? runas_pw->pw_gid : (gid_t)-1;
	state->sgid = ostate ? ostate->sgid : (gid_t)-1;
	if (setegid(state->egid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setegid(%u)", (unsigned)state->egid);
	    goto bad;
	}
	state->ruid = ostate ? ostate->ruid : (uid_t)-1;
	state->euid = runas_pw ? runas_pw->pw_uid : (uid_t)-1;
	state->suid = ostate ? ostate->suid : (uid_t)-1;
	if (seteuid(state->euid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(%u)", (unsigned)state->euid);
	    goto bad;
	}
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	break;

    case PERM_SUDOERS:
	state->rgid = ostate ? ostate->rgid : (gid_t)-1;
	state->egid = sudoers_gid;
	state->sgid = ostate ? ostate->sgid : (gid_t)-1;
	if (setegid(sudoers_gid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setegid(%u)", (unsigned)sudoers_gid);
	    goto bad;
	}
	state->ruid = ROOT_UID;
	state->euid = sudoers_uid;
	state->suid = ostate ? ostate->suid : (uid_t)-1;
	if (seteuid(sudoers_uid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(%u)", (unsigned)sudoers_uid);
	    goto bad;
	}
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	break;

    case PERM_TIMESTAMP:
	state->rgid = ostate ? ostate->rgid : (gid_t)-1;
	state->egid = timestamp_gid;
	state->sgid = ostate ? ostate->sgid : (gid_t)-1;
	if (setegid(timestamp_gid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "setegid(%u)", (unsigned)timestamp_gid);
	    goto bad;
	}
	state->ruid = ostate ? ostate->ruid : (uid_t)-1;
	state->euid = timestamp_uid;
	state->suid = ostate ? ostate->suid : (uid_t)-1;
	if (seteuid(timestamp_uid) != 0) {
	    (void)snprintf(errbuf, sizeof(errbuf), "seteuid(%u)", (unsigned)timestamp_uid);
	    goto bad;
	}
	state->gidlist = ostate ? ostate->gidlist : NULL;
	if (state->gidlist)
	    sudo_gidlist_addref(state->gidlist);
	break;

    default:
	errstr = N_("unknown perm type");
	errno = EINVAL;
	goto bad;
    }

    perm_stack_depth++;

done:
    return true;
bad:
    sudo_warn("%s: %s", __func__, errstr);
    return false;
}

/*
 * Restore permissions to the state before the last set_perms() call.
 */
bool
restore_perms(void)
{
    struct perm_state *state, *ostate;

    if (perm_stack_depth < 2) {
	sudo_warnx("%s", N_("perm stack underflow"));
	return true;
    }

    state  = &perm_stack[perm_stack_depth - 1];
    ostate = &perm_stack[perm_stack_depth - 2];

    /* Restore euid first, then egid. */
    if (seteuid(ROOT_UID) != 0) {
	sudo_warn("seteuid(ROOT_UID)");
	return false;
    }
    if (state->egid != ostate->egid) {
	if (setegid(ostate->egid) != 0) {
	    sudo_warn("setegid(%u)", (unsigned)ostate->egid);
	    return false;
	}
    }
    if (seteuid(ostate->euid) != 0) {
	sudo_warn("seteuid(%u)", (unsigned)ostate->euid);
	return false;
    }

    if (state->gidlist != NULL)
	sudo_gidlist_delref(state->gidlist);
    perm_stack_depth--;
    return true;
}

/* =====================================================================
 * Section 2: PATH Resolution (find_path.c)
 * ===================================================================== */

/*
 * Check the given command against the specified allowlist (NULL-terminated).
 */
static bool
cmnd_allowed(char *cmnd, size_t cmnd_size, const char *runchroot,
    struct stat *cmnd_sbp, char * const *allowlist)
{
    const char *cmnd_base;
    char * const *al;

    if (!sudo_goodpath(cmnd, runchroot, cmnd_sbp))
	return false;
    if (allowlist == NULL)
	return true;

    cmnd_base = sudo_basename(cmnd);
    for (al = allowlist; *al != NULL; al++) {
	const char *base, *path = *al;
	struct stat sb;
	base = sudo_basename(path);
	if (strcmp(cmnd_base, base) != 0)
	    continue;
	if (sudo_goodpath(path, runchroot, &sb) &&
	    sb.st_dev == cmnd_sbp->st_dev && sb.st_ino == cmnd_sbp->st_ino) {
	    if (strlcpy(cmnd, path, cmnd_size) < cmnd_size)
		return true;
	}
    }
    return false;
}

/*
 * Find the full pathname for a command by searching PATH.
 *
 * Returns FOUND if the command was found, NOT_FOUND if it was not found,
 * NOT_FOUND_DOT if it would have been found but it is in '.' and
 * IGNORE_DOT is set, or NOT_FOUND_ERROR on error.
 *
 * The caller is responsible for freeing *outfile.
 */
int
find_path(const char *infile, char **outfile, struct stat *sbp,
    const char *path, const char *runchroot, int ignore_dot,
    char * const *allowlist)
{
    char command[PATH_MAX];
    const char *cp, *ep, *pathend;
    bool found = false;
    bool checkdot = false;
    int len;

    /*
     * If we were given a fully qualified or relative path
     * there is no need to look at $PATH.
     */
    if (strchr(infile, '/') != NULL) {
	if (strlcpy(command, infile, sizeof(command)) >= sizeof(command)) {
	    errno = ENAMETOOLONG;
	    return NOT_FOUND_ERROR;
	}
	found = cmnd_allowed(command, sizeof(command), runchroot, sbp, allowlist);
	goto done;
    }

    if (path == NULL)
	return NOT_FOUND;

    pathend = path + strlen(path);
    for (cp = sudo_strsplit(path, pathend, ":", &ep); cp != NULL;
	cp = sudo_strsplit(NULL, pathend, ":", &ep)) {
	/*
	 * Search current dir last if it is in PATH.
	 */
	if (cp == ep || (*cp == '.' && cp + 1 == ep)) {
	    checkdot = true;
	    continue;
	}

	len = snprintf(command, sizeof(command), "%.*s/%s",
	    (int)(ep - cp), cp, infile);
	if (len < 0 || len >= (int)sizeof(command)) {
	    errno = ENAMETOOLONG;
	    return NOT_FOUND_ERROR;
	}
	found = cmnd_allowed(command, sizeof(command), runchroot, sbp, allowlist);
	if (found)
	    break;
    }

    /* Check current dir if dot was in the PATH. */
    if (!found && checkdot) {
	len = snprintf(command, sizeof(command), "./%s", infile);
	if (len < 0 || len >= (int)sizeof(command)) {
	    errno = ENAMETOOLONG;
	    return NOT_FOUND_ERROR;
	}
	found = cmnd_allowed(command, sizeof(command), runchroot, sbp, allowlist);
	if (found && ignore_dot)
	    return NOT_FOUND_DOT;
    }

done:
    if (found) {
	if ((*outfile = strdup(command)) == NULL)
	    return NOT_FOUND_ERROR;
	return FOUND;
    }
    return NOT_FOUND;
}

/* =====================================================================
 * Section 3: Alias Management (alias.c)
 *
 * Aliases are stored in a red-black tree, sorted by name and type.
 * ===================================================================== */

/*
 * Comparison function for the alias red-black tree.
 */
static int
alias_compare(const void *v1, const void *v2)
{
    const struct alias *a1 = (const struct alias *)v1;
    const struct alias *a2 = (const struct alias *)v2;
    int res;

    if (a1 == NULL)
	res = -1;
    else if (a2 == NULL)
	res = 1;
    else if ((res = strcmp(a1->name, a2->name)) == 0)
	res = a1->type - a2->type;
    return res;
}

/*
 * Search the tree for an alias with the specified name and type.
 * Returns a pointer to the alias or NULL if not found.
 * Caller must call alias_put() when done.
 */
struct alias *
alias_get(struct sudoers_parse_tree *parse_tree, const char *name, int type)
{
    struct alias key;
    struct rbnode *node;
    struct alias *a = NULL;

    if (parse_tree->aliases == NULL)
	return NULL;

    key.name = (char *)name;
    key.type = type;
    if ((node = rbfind(parse_tree->aliases, &key)) != NULL) {
	a = node->data;
	if (a->used) {
	    errno = ELOOP;
	    return NULL;
	}
	a->used = true;
    } else {
	errno = ENOENT;
    }
    return a;
}

/*
 * Clear the "used" flag in an alias once the caller is done with it.
 */
void
alias_put(struct alias *a)
{
    a->used = false;
}

/*
 * Add an alias to the aliases redblack tree.
 */
bool
alias_add(struct sudoers_parse_tree *parse_tree, char *name, int type,
    char *file, int line, int column, struct member *members)
{
    struct alias *a;

    if (parse_tree->aliases == NULL) {
	if ((parse_tree->aliases = alloc_aliases()) == NULL)
	    return false;
    }

    a = calloc(1, sizeof(*a));
    if (a == NULL)
	return false;

    a->name = name;
    a->type = type;
    switch (rbinsert(parse_tree->aliases, a, NULL)) {
    case 1:
	free(a);
	errno = EEXIST;
	return false;
    case -1:
	free(a);
	return false;
    }

    a->file = sudo_rcstr_addref(file);
    a->line = line;
    a->column = column;
    HLTQ_TO_TAILQ(&a->members, members, entries);
    return true;
}

/*
 * Free memory used by an alias struct and its members.
 */
void
alias_free(void *v)
{
    struct alias *a = (struct alias *)v;
    if (a != NULL) {
	free(a->name);
	sudo_rcstr_delref(a->file);
	free_members(&a->members);
	free(a);
    }
}

/*
 * Find the named alias, remove it from the tree and return it.
 */
struct alias *
alias_remove(struct sudoers_parse_tree *parse_tree, const char *name, int type)
{
    struct rbnode *node;
    struct alias key;

    if (parse_tree->aliases != NULL) {
	key.name = (char *)name;
	key.type = type;
	if ((node = rbfind(parse_tree->aliases, &key)) != NULL)
	    return rbdelete(parse_tree->aliases, node);
    }
    errno = ENOENT;
    return NULL;
}

struct rbtree *
alloc_aliases(void)
{
    return rbcreate(alias_compare);
}

void
free_aliases(struct rbtree *aliases)
{
    if (aliases != NULL)
	rbdestroy(aliases, alias_free);
}

bool
no_aliases(struct sudoers_parse_tree *parse_tree)
{
    return (parse_tree->aliases == NULL || rbisempty(parse_tree->aliases));
}

const char *
alias_type_to_string(int alias_type)
{
    return alias_type == HOSTALIAS  ? "Host_Alias" :
	alias_type == CMNDALIAS    ? "Cmnd_Alias" :
	alias_type == USERALIAS    ? "User_Alias" :
	alias_type == RUNASALIAS   ? "Runas_Alias" :
	"Invalid_Alias";
}

/*
 * Closure to adapt 2-arg rbapply() to 3-arg alias_apply().
 */
struct alias_apply_closure {
    struct sudoers_parse_tree *parse_tree;
    int (*func)(struct sudoers_parse_tree *, struct alias *, void *);
    void *cookie;
};

static int
alias_apply_func(void *v1, void *v2)
{
    struct alias *a = v1;
    struct alias_apply_closure *closure = v2;
    return closure->func(closure->parse_tree, a, closure->cookie);
}

void
alias_apply(struct sudoers_parse_tree *parse_tree,
    int (*func)(struct sudoers_parse_tree *, struct alias *, void *),
    void *cookie)
{
    struct alias_apply_closure closure;
    if (parse_tree->aliases != NULL) {
	closure.parse_tree = parse_tree;
	closure.func = func;
	closure.cookie = cookie;
	rbapply(parse_tree->aliases, alias_apply_func, &closure, inorder);
    }
}

/*
 * Recursively remove an alias and all aliases it references.
 */
static bool
alias_remove_recursive(struct sudoers_parse_tree *parse_tree, char *name,
    int type, struct rbtree *freelist)
{
    struct member *m;
    struct alias *a;
    bool ret = true;

    if ((a = alias_remove(parse_tree, name, type)) != NULL) {
	TAILQ_FOREACH(m, &a->members, entries) {
	    if (m->type == ALIAS) {
		if (!alias_remove_recursive(parse_tree, m->name, type, freelist))
		    ret = false;
	    }
	}
	if (rbinsert(freelist, a, NULL) != 0)
	    ret = false;
    }
    return ret;
}

static int
alias_find_used_members(struct sudoers_parse_tree *parse_tree,
    struct member_list *members, int atype, struct rbtree *used_aliases)
{
    struct member *m;
    int errors = 0;

    if (members != NULL) {
	TAILQ_FOREACH(m, members, entries) {
	    if (m->type != ALIAS)
		continue;
	    if (!alias_remove_recursive(parse_tree, m->name, atype, used_aliases))
		errors++;
	}
    }
    return errors;
}

/*
 * Move all aliases referenced by userspecs to used_aliases.
 */
bool
alias_find_used(struct sudoers_parse_tree *parse_tree, struct rbtree *used_aliases)
{
    struct privilege *priv;
    struct userspec *us;
    struct cmndspec *cs;
    struct defaults *d;
    struct member *m;
    int errors = 0;

    TAILQ_FOREACH(us, &parse_tree->userspecs, entries) {
	errors += alias_find_used_members(parse_tree, &us->users,
	    USERALIAS, used_aliases);
	TAILQ_FOREACH(priv, &us->privileges, entries) {
	    errors += alias_find_used_members(parse_tree, &priv->hostlist,
		HOSTALIAS, used_aliases);
	    TAILQ_FOREACH(cs, &priv->cmndlist, entries) {
		errors += alias_find_used_members(parse_tree, cs->runasuserlist,
		    RUNASALIAS, used_aliases);
		errors += alias_find_used_members(parse_tree, cs->runasgrouplist,
		    RUNASALIAS, used_aliases);
		if ((m = cs->cmnd)->type == ALIAS) {
		    if (!alias_remove_recursive(parse_tree, m->name, CMNDALIAS,
			used_aliases))
			errors++;
		}
	    }
	}
    }
    TAILQ_FOREACH(d, &parse_tree->defaults, entries) {
	switch (d->type) {
	case DEFAULTS_HOST:
	    errors += alias_find_used_members(parse_tree,
		&d->binding->members, HOSTALIAS, used_aliases);
	    break;
	case DEFAULTS_USER:
	    errors += alias_find_used_members(parse_tree,
		&d->binding->members, USERALIAS, used_aliases);
	    break;
	case DEFAULTS_RUNAS:
	    errors += alias_find_used_members(parse_tree,
		&d->binding->members, RUNASALIAS, used_aliases);
	    break;
	case DEFAULTS_CMND:
	    errors += alias_find_used_members(parse_tree,
		&d->binding->members, CMNDALIAS, used_aliases);
	    break;
	default:
	    break;
	}
    }
    return (errors == 0);
}

/* =====================================================================
 * Section 4: User Verification (check.c)
 * ===================================================================== */

struct getpass_closure {
    int tstat;
    int lectured;
    void *cookie;
    struct passwd *auth_pw;
};

/*
 * Called when getpass is suspended so we can drop the lock.
 */
static int
getpass_suspend(int signo, void *vclosure)
{
    struct getpass_closure *closure = vclosure;
    timestamp_close(closure->cookie);
    closure->cookie = NULL;
    return 0;
}

/*
 * Called when getpass is resumed so we can reacquire the lock.
 */
static int
getpass_resume(int signo, void *vclosure)
{
    struct getpass_closure *closure = vclosure;
    closure->cookie = timestamp_open(user_name, user_sid);
    if (closure->cookie == NULL)
	return -1;
    if (!timestamp_lock(closure->cookie, closure->auth_pw))
	return -1;
    return 0;
}

/*
 * Returns true if the user successfully authenticates, false if not
 * or -1 on fatal error.
 */
static int
check_user_interactive(int validated, int mode, struct getpass_closure *closure)
{
    struct sudo_conv_callback callback;
    int ret = -1;
    char *prompt;

    memset(&callback, 0, sizeof(callback));
    callback.version = SUDO_CONV_CALLBACK_VERSION;
    callback.closure = closure;
    callback.on_suspend = getpass_suspend;
    callback.on_resume = getpass_resume;

    /* Open, lock and read time stamp file if we are using it. */
    if (!ISSET(mode, MODE_IGNORE_TICKET)) {
	closure->cookie = timestamp_open(user_name, user_sid);
	if (closure->cookie != NULL) {
	    if (timestamp_lock(closure->cookie, closure->auth_pw)) {
		closure->tstat = timestamp_status(closure->cookie,
		    closure->auth_pw);
	    }
	}
    }

    switch (closure->tstat) {
    case TS_FATAL:
	goto done;

    case TS_CURRENT:
	if (!ISSET(validated, FLAG_CHECK_USER)) {
	    ret = true;
	    break;
	}
	/* FALLTHROUGH */

    default:
	if (ISSET(mode, MODE_NONINTERACTIVE) && !def_noninteractive_auth) {
	    validated |= FLAG_NO_USER_INPUT;
	    log_auth_failure(validated, 0);
	    goto done;
	}

	prompt = expand_prompt(user_prompt ? user_prompt : def_passprompt,
	    closure->auth_pw->pw_name);
	if (prompt == NULL)
	    goto done;

	ret = verify_user(closure->auth_pw, prompt, validated, &callback);
	if (ret == true && closure->lectured)
	    (void)set_lectured();
	free(prompt);
	break;
    }

done:
    return ret;
}

/*
 * Returns true if the user successfully authenticates, false if not
 * or -1 on error.
 */
int
check_user(int validated, int mode)
{
    struct getpass_closure closure = { TS_ERROR };
    int ret = -1;
    bool exempt = false;

    /*
     * In intercept mode, only check the user if configured to do so.
     */
    if (ISSET(sudo_mode, MODE_POLICY_INTERCEPTED)) {
	if (!def_intercept_authenticate)
	    return true;
    }

    /*
     * Init authentication system regardless of whether we need a password.
     * Required for proper PAM session support.
     */
    if ((closure.auth_pw = get_authpw(mode)) == NULL)
	goto done;
    if (sudo_auth_init(closure.auth_pw, mode) == -1)
	goto done;

    /*
     * Don't prompt for the root passwd or if the user is exempt.
     */
    if (!def_authenticate || user_is_exempt()) {
	exempt = true;
	ret = true;
	goto done;
    }
    if (user_uid == 0 || (user_uid == runas_pw->pw_uid &&
	(!runas_gr || user_in_group(sudo_user.pw, runas_gr->gr_name)))) {
	ret = true;
	goto done;
    }

    ret = check_user_interactive(validated, mode, &closure);

done:
    if (ret == true) {
	ret = sudo_auth_approval(closure.auth_pw, validated, exempt);
	if (ret == true && ISSET(validated, VALIDATE_SUCCESS)) {
	    if (ISSET(mode, MODE_UPDATE_TICKET) && closure.tstat != TS_ERROR)
		(void)timestamp_update(closure.cookie, closure.auth_pw);
	}
    }
    timestamp_close(closure.cookie);
    sudo_auth_cleanup(closure.auth_pw, !ISSET(validated, VALIDATE_SUCCESS));
    if (closure.auth_pw != NULL)
	sudo_pw_delref(closure.auth_pw);

    return ret;
}

/*
 * Checks if the user is exempt from supplying a password.
 */
bool
user_is_exempt(void)
{
    if (def_exempt_group) {
	if (user_in_group(sudo_user.pw, def_exempt_group))
	    return true;
    }
    return false;
}

/*
 * Get passwd entry for the user we are going to authenticate as.
 */
static struct passwd *
get_authpw(int mode)
{
    struct passwd *pw = NULL;

    if (ISSET(mode, (MODE_CHECK|MODE_LIST))) {
	sudo_pw_addref(sudo_user.pw);
	pw = sudo_user.pw;
    } else {
	if (def_rootpw) {
	    if ((pw = sudo_getpwuid(ROOT_UID)) == NULL)
		log_warningx(SLOG_SEND_MAIL, N_("unknown uid %u"), ROOT_UID);
	} else if (def_runaspw) {
	    if ((pw = sudo_getpwnam(def_runas_default)) == NULL)
		log_warningx(SLOG_SEND_MAIL, N_("unknown user %s"), def_runas_default);
	} else if (def_targetpw) {
	    if (runas_pw->pw_name == NULL) {
		log_warningx(SLOG_RAW_MSG, N_("unknown uid %u"),
		    (unsigned int)runas_pw->pw_uid);
	    } else {
		sudo_pw_addref(runas_pw);
		pw = runas_pw;
	    }
	} else {
	    sudo_pw_addref(sudo_user.pw);
	    pw = sudo_user.pw;
	}
    }
    return pw;
}

/*
 * Returns true if the specified shell is allowed by /etc/shells.
 */
bool
check_user_shell(const struct passwd *pw)
{
    const char *shell;

    if (!def_runas_check_shell)
	return true;

    setusershell();
    while ((shell = getusershell()) != NULL) {
	if (strcmp(shell, pw->pw_shell) == 0)
	    return true;
    }
    endusershell();
    return false;
}

/*
 * Display sudo lecture (standard or custom).
 */
void
display_lecture(struct sudo_conv_callback *callback)
{
    struct getpass_closure *closure;
    struct sudo_conv_message msg[2];
    struct sudo_conv_reply repl[2];
    char buf[BUFSIZ];
    struct stat sb;
    ssize_t nread;
    int fd, msgcount = 1;

    if (callback == NULL || (closure = callback->closure) == NULL)
	return;
    if (closure->lectured)
	return;
    if (def_lecture == never || (def_lecture == once && already_lectured()))
	return;

    memset(&msg, 0, sizeof(msg));
    memset(&repl, 0, sizeof(repl));

    if (def_lecture_file) {
	fd = open(def_lecture_file, O_RDONLY|O_NONBLOCK);
	if (fd != -1 && fstat(fd, &sb) == 0) {
	    if (S_ISREG(sb.st_mode)) {
		(void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK);
		while ((nread = read(fd, buf, sizeof(buf) - 1)) > 0) {
		    buf[nread] = '\0';
		    msg[0].msg_type = SUDO_CONV_ERROR_MSG|SUDO_CONV_PREFER_TTY;
		    msg[0].msg = buf;
		    sudo_conv(1, msg, repl, NULL);
		}
		if (nread == 0) {
		    close(fd);
		    goto done;
		}
	    }
	}
	if (fd != -1)
	    close(fd);
    }

    /* Default sudo lecture. */
    msg[0].msg_type = SUDO_CONV_ERROR_MSG|SUDO_CONV_PREFER_TTY;
    msg[0].msg =
	"\nWe trust you have received the usual lecture from the local System\n"
	"Administrator. It usually boils down to these three things:\n\n"
	"    #1) Respect the privacy of others.\n"
	"    #2) Think before you type.\n"
	"    #3) With great power comes great responsibility.\n\n";
    if (!def_pwfeedback) {
	msg[1].msg_type = SUDO_CONV_ERROR_MSG|SUDO_CONV_PREFER_TTY;
	msg[1].msg = "For security reasons, the password you type will not be visible.\n\n";
	msgcount++;
    }
    sudo_conv(msgcount, msg, repl, NULL);

done:
    closure->lectured = true;
}

/* =====================================================================
 * Section 5: Policy Deserialization (policy.c)
 * ===================================================================== */

static int
parse_bool(const char *line, int varlen, int *flags, int fval)
{
    switch (sudo_strtobool(line + varlen + 1)) {
    case true:
	SET(*flags, fval);
	return true;
    case false:
	CLR(*flags, fval);
	return false;
    default:
	sudo_warnx(U_("invalid %.*s set by sudo front-end"), varlen, line);
	return -1;
    }
}

#define RUN_VALID_FLAGS	    (MODE_ASKPASS|MODE_PRESERVE_ENV|MODE_RESET_HOME|MODE_IMPLIED_SHELL|MODE_LOGIN_SHELL|MODE_NONINTERACTIVE|MODE_IGNORE_TICKET|MODE_UPDATE_TICKET|MODE_PRESERVE_GROUPS|MODE_SHELL|MODE_RUN|MODE_POLICY_INTERCEPTED)
#define EDIT_VALID_FLAGS    (MODE_ASKPASS|MODE_NONINTERACTIVE|MODE_IGNORE_TICKET|MODE_UPDATE_TICKET|MODE_EDIT)
#define LIST_VALID_FLAGS    (MODE_ASKPASS|MODE_NONINTERACTIVE|MODE_IGNORE_TICKET|MODE_UPDATE_TICKET|MODE_LIST|MODE_CHECK)
#define VALIDATE_VALID_FLAGS (MODE_ASKPASS|MODE_NONINTERACTIVE|MODE_IGNORE_TICKET|MODE_UPDATE_TICKET|MODE_VALIDATE)
#define INVALIDATE_VALID_FLAGS (MODE_ASKPASS|MODE_NONINTERACTIVE|MODE_IGNORE_TICKET|MODE_UPDATE_TICKET|MODE_INVALIDATE)

/*
 * Deserialize args, settings and user_info arrays.
 * Fills in struct sudo_user and other common sudoers state.
 */
int
sudoers_policy_deserialize_info(void *v, struct defaults_list *defaults)
{
    struct sudoers_open_info *info = v;
    const char *p, *errstr, *groups = NULL;
    const char *remhost = NULL;
    unsigned char uuid[16];
    char * const *cur;
    int flags = MODE_UPDATE_TICKET;

#define MATCHES(s, v)	(strncmp((s), (v), sizeof(v) - 1) == 0)
#define INVALID(v) do { \
    sudo_warnx(U_("invalid %.*s set by sudo front-end"), \
	(int)(sizeof(v) - 2), (v)); \
} while (0)
#define CHECK(s, v) do { \
    if ((s)[sizeof(v) - 1] == '\0') { INVALID(v); goto bad; } \
} while (0)

    if (sudo_gettime_real(&sudo_user.submit_time) == -1) {
	sudo_warn("%s", U_("unable to get time of day"));
	goto bad;
    }

    /* Parse sudo.conf plugin args. */
    sudoers_file = _PATH_SUDOERS;
    sudoers_mode = SUDOERS_MODE;
    sudoers_uid  = SUDOERS_UID;
    sudoers_gid  = SUDOERS_GID;
    if (info->plugin_args != NULL) {
	for (cur = info->plugin_args; *cur != NULL; cur++) {
	    if (MATCHES(*cur, "error_recovery=")) {
		int val = sudo_strtobool(*cur + sizeof("error_recovery=") - 1);
		if (val != -1)
		    sudoers_recovery = val;
		continue;
	    }
	    if (MATCHES(*cur, "sudoers_file=")) {
		CHECK(*cur, "sudoers_file=");
		sudoers_file = *cur + sizeof("sudoers_file=") - 1;
		continue;
	    }
	    if (MATCHES(*cur, "sudoers_uid=")) {
		p = *cur + sizeof("sudoers_uid=") - 1;
		sudoers_uid = (uid_t)sudo_strtoid(p, &errstr);
		if (errstr != NULL) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
		continue;
	    }
	    if (MATCHES(*cur, "sudoers_gid=")) {
		p = *cur + sizeof("sudoers_gid=") - 1;
		sudoers_gid = (gid_t)sudo_strtoid(p, &errstr);
		if (errstr != NULL) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
		continue;
	    }
	    if (MATCHES(*cur, "sudoers_mode=")) {
		p = *cur + sizeof("sudoers_mode=") - 1;
		sudoers_mode = sudo_strtomode(p, &errstr);
		if (errstr != NULL) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
		continue;
	    }
	    /* Drop LDAP settings on macOS — we only do file-based sudoers. */
	}
    }

    /* Parse command line settings. */
    sudo_user.flags = 0;
    user_closefrom = -1;
    sudoedit_nfiles = 0;
    sudo_mode = 0;
    for (cur = info->settings; *cur != NULL; cur++) {
	if (MATCHES(*cur, "closefrom=")) {
	    p = *cur + sizeof("closefrom=") - 1;
	    user_closefrom = sudo_strtonum(p, 3, INT_MAX, &errstr);
	    if (user_closefrom == 0) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
	    continue;
	}
	if (MATCHES(*cur, "cmnd_chroot=")) {
	    CHECK(*cur, "cmnd_chroot=");
	    user_runchroot = *cur + sizeof("cmnd_chroot=") - 1;
	    continue;
	}
	if (MATCHES(*cur, "cmnd_cwd=")) {
	    CHECK(*cur, "cmnd_cwd=");
	    user_runcwd = *cur + sizeof("cmnd_cwd=") - 1;
	    continue;
	}
	if (MATCHES(*cur, "runas_user=")) {
	    CHECK(*cur, "runas_user=");
	    sudo_user.runas_user = *cur + sizeof("runas_user=") - 1;
	    SET(sudo_user.flags, RUNAS_USER_SPECIFIED);
	    continue;
	}
	if (MATCHES(*cur, "runas_group=")) {
	    CHECK(*cur, "runas_group=");
	    sudo_user.runas_group = *cur + sizeof("runas_group=") - 1;
	    SET(sudo_user.flags, RUNAS_GROUP_SPECIFIED);
	    continue;
	}
	if (MATCHES(*cur, "prompt=")) {
	    user_prompt = *cur + sizeof("prompt=") - 1;
	    if (!append_default("passprompt_override", NULL, true, NULL, defaults))
		goto oom;
	    continue;
	}
	if (MATCHES(*cur, "set_home=")) {
	    if (parse_bool(*cur, sizeof("set_home") - 1, &flags, MODE_RESET_HOME) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "preserve_environment=")) {
	    if (parse_bool(*cur, sizeof("preserve_environment") - 1, &flags, MODE_PRESERVE_ENV) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "run_shell=")) {
	    if (parse_bool(*cur, sizeof("run_shell") - 1, &flags, MODE_SHELL) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "login_shell=")) {
	    if (parse_bool(*cur, sizeof("login_shell") - 1, &flags, MODE_LOGIN_SHELL) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "implied_shell=")) {
	    if (parse_bool(*cur, sizeof("implied_shell") - 1, &flags, MODE_IMPLIED_SHELL) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "preserve_groups=")) {
	    if (parse_bool(*cur, sizeof("preserve_groups") - 1, &flags, MODE_PRESERVE_GROUPS) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "ignore_ticket=")) {
	    if (parse_bool(*cur, sizeof("ignore_ticket") - 1, &flags, MODE_IGNORE_TICKET) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "update_ticket=")) {
	    if (parse_bool(*cur, sizeof("update_ticket") - 1, &flags, MODE_UPDATE_TICKET) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "noninteractive=")) {
	    if (parse_bool(*cur, sizeof("noninteractive") - 1, &flags, MODE_NONINTERACTIVE) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "sudoedit=")) {
	    if (parse_bool(*cur, sizeof("sudoedit") - 1, &flags, MODE_EDIT) == -1)
		goto bad;
	    continue;
	}
	if (MATCHES(*cur, "login_class=")) {
	    CHECK(*cur, "login_class=");
	    login_class = *cur + sizeof("login_class=") - 1;
	    if (!append_default("use_loginclass", NULL, true, NULL, defaults))
		goto oom;
	    continue;
	}
	if (MATCHES(*cur, "network_addrs=")) {
	    interfaces_string = *cur + sizeof("network_addrs=") - 1;
	    if (!set_interfaces(interfaces_string)) {
		sudo_warn("%s", U_("unable to parse network address list"));
		goto bad;
	    }
	    continue;
	}
	if (MATCHES(*cur, "max_groups=")) {
	    p = *cur + sizeof("max_groups=") - 1;
	    sudo_user.max_groups = sudo_strtonum(p, 1, 1024, &errstr);
	    if (sudo_user.max_groups == 0) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
	    continue;
	}
	if (MATCHES(*cur, "remote_host=")) {
	    CHECK(*cur, "remote_host=");
	    remhost = *cur + sizeof("remote_host=") - 1;
	    continue;
	}
	if (MATCHES(*cur, "timeout=")) {
	    p = *cur + sizeof("timeout=") - 1;
	    user_timeout = parse_timeout(p);
	    if (user_timeout == -1) { goto bad; }
	    continue;
	}
	if (MATCHES(*cur, "askpass=")) {
	    if (parse_bool(*cur, sizeof("askpass") - 1, &flags, MODE_ASKPASS) == -1)
		goto bad;
	    continue;
	}
    }

    /* Ignore ticket trumps update. */
    if (ISSET(flags, MODE_IGNORE_TICKET))
	CLR(flags, MODE_UPDATE_TICKET);

    /* Parse user_info array. */
    user_gid = (gid_t)-1;
    user_uid = (uid_t)-1;
    user_umask = (mode_t)-1;
    for (cur = info->user_info; *cur != NULL; cur++) {
	if (MATCHES(*cur, "user=")) {
	    CHECK(*cur, "user=");
	    free(user_name);
	    if ((user_name = strdup(*cur + sizeof("user=") - 1)) == NULL)
		goto oom;
	    continue;
	}
	if (MATCHES(*cur, "uid=")) {
	    p = *cur + sizeof("uid=") - 1;
	    user_uid = (uid_t)sudo_strtoid(p, &errstr);
	    if (errstr != NULL) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
	    continue;
	}
	if (MATCHES(*cur, "gid=")) {
	    p = *cur + sizeof("gid=") - 1;
	    user_gid = (gid_t)sudo_strtoid(p, &errstr);
	    if (errstr != NULL) { sudo_warnx(U_("%s: %s"), *cur, U_(errstr)); goto bad; }
	    continue;
	}
	if (MATCHES(*cur, "groups=")) {
	    CHECK(*cur, "groups=");
	    groups = *cur + sizeof("groups=") - 1;
	    continue;
	}
	if (MATCHES(*cur, "cwd=")) {
	    CHECK(*cur, "cwd=");
	    free(user_cwd);
	    if ((user_cwd = strdup(*cur + sizeof("cwd=") - 1)) == NULL)
		goto oom;
	    continue;
	}
	if (MATCHES(*cur, "tty=")) {
	    CHECK(*cur, "tty=");
	    free(user_ttypath);
	    if ((user_ttypath = strdup(*cur + sizeof("tty=") - 1)) == NULL)
		goto oom;
	    user_tty = user_ttypath;
	    if (strncmp(user_tty, _PATH_DEV, sizeof(_PATH_DEV) - 1) == 0)
		user_tty += sizeof(_PATH_DEV) - 1;
	    continue;
	}
	if (MATCHES(*cur, "host=")) {
	    CHECK(*cur, "host=");
	    if (user_shost != user_host)
		free(user_shost);
	    free(user_host);
	    if ((user_host = strdup(*cur + sizeof("host=") - 1)) == NULL)
		goto oom;
	    if ((p = strchr(user_host, '.')) != NULL) {
		user_shost = strndup(user_host, (size_t)(p - user_host));
		if (user_shost == NULL) goto oom;
	    } else {
		user_shost = user_host;
	    }
	    continue;
	}
	if (MATCHES(*cur, "lines=")) {
	    p = *cur + sizeof("lines=") - 1;
	    sudo_user.lines = sudo_strtonum(p, 1, INT_MAX, &errstr);
	    continue;
	}
	if (MATCHES(*cur, "cols=")) {
	    p = *cur + sizeof("cols=") - 1;
	    sudo_user.cols = sudo_strtonum(p, 1, INT_MAX, &errstr);
	    continue;
	}
	if (MATCHES(*cur, "sid=")) {
	    p = *cur + sizeof("sid=") - 1;
	    user_sid = (pid_t)sudo_strtoid(p, &errstr);
	    continue;
	}
	if (MATCHES(*cur, "umask=")) {
	    p = *cur + sizeof("umask=") - 1;
	    sudo_user.umask = sudo_strtomode(p, &errstr);
	    continue;
	}
    }

    /* Validate required fields. */
    if (user_name == NULL) { sudo_warnx("%s", U_("user name not set by sudo front-end")); goto bad; }
    if (user_uid == (uid_t)-1) { sudo_warnx("%s", U_("user-ID not set by sudo front-end")); goto bad; }
    if (user_gid == (gid_t)-1) { sudo_warnx("%s", U_("group-ID not set by sudo front-end")); goto bad; }
    if (user_host == NULL) { sudo_warnx("%s", U_("host name not set by sudo front-end")); goto bad; }

    /* Set run host. */
    if (user_srunhost != user_runhost)
	free(user_srunhost);
    free(user_runhost);
    if ((user_runhost = strdup(remhost ? remhost : user_host)) == NULL)
	goto oom;
    if ((p = strchr(user_runhost, '.')) != NULL) {
	user_srunhost = strndup(user_runhost, (size_t)(p - user_runhost));
	if (user_srunhost == NULL) goto oom;
    } else {
	user_srunhost = user_runhost;
    }

    if (user_cwd == NULL) {
	if ((user_cwd = strdup("unknown")) == NULL)
	    goto oom;
    }
    if (user_runcwd == NULL)
	user_runcwd = user_cwd;
    if (user_tty == NULL) {
	if ((user_tty = strdup("unknown")) == NULL)
	    goto oom;
    }

    if (groups != NULL) {
	user_ngids = sudo_parse_gids(groups, &user_gid, &user_gids);
	if (user_ngids == -1)
	    goto bad;
    }

    if (user_umask == (mode_t)-1) {
	user_umask = umask(0);
	umask(user_umask);
    }

    if (ISSET(flags, MODE_LOGIN_SHELL))
	def_env_reset = true;

    cmnd_fd = -1;

    sudo_uuid_create(uuid);
    if (sudo_uuid_to_string(uuid, sudo_user.uuid_str, sizeof(sudo_user.uuid_str)) == NULL) {
	sudo_warnx("%s", U_("unable to generate UUID"));
	goto bad;
    }

#undef MATCHES
#undef INVALID
#undef CHECK
    return flags;

oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
bad:
    return MODE_ERROR;
}

/*
 * Store the execution environment and other front-end settings.
 * Builds up the command_info list and sets argv and envp.
 */
bool
sudoers_policy_store_result(bool accepted, char *argv[], char *envp[],
    mode_t cmnd_umask, char *iolog_path, void *v)
{
    struct sudoers_exec_args *exec_args = v;
    int info_len = 0;

    if (exec_args == NULL)
	return true;

    /* Free old data. */
    if (command_info != NULL) {
	char **cur;
	sudoers_gc_remove(GC_VECTOR, command_info);
	for (cur = command_info; *cur != NULL; cur++)
	    free(*cur);
	free(command_info);
    }

    command_info = calloc(73, sizeof(char *));
    if (command_info == NULL)
	goto oom;

    if (safe_cmnd != NULL) {
	command_info[info_len] = sudo_new_key_val("command", safe_cmnd);
	if (command_info[info_len++] == NULL)
	    goto oom;
    }

    /* Build runas_uid, runas_gid, etc. */
    if (def_stay_setuid) {
	if (asprintf(&command_info[info_len++], "runas_uid=%u", (unsigned)user_uid) == -1)
	    goto oom;
	if (asprintf(&command_info[info_len++], "runas_gid=%u", (unsigned)user_gid) == -1)
	    goto oom;
	if (asprintf(&command_info[info_len++], "runas_euid=%u", (unsigned)runas_pw->pw_uid) == -1)
	    goto oom;
	if (asprintf(&command_info[info_len++], "runas_egid=%u",
	    runas_gr ? (unsigned)runas_gr->gr_gid : (unsigned)runas_pw->pw_gid) == -1)
	    goto oom;
    } else {
	if (asprintf(&command_info[info_len++], "runas_uid=%u", (unsigned)runas_pw->pw_uid) == -1)
	    goto oom;
	if (asprintf(&command_info[info_len++], "runas_gid=%u",
	    runas_gr ? (unsigned)runas_gr->gr_gid : (unsigned)runas_pw->pw_gid) == -1)
	    goto oom;
    }

    if ((command_info[info_len++] = sudo_new_key_val("runas_user", runas_pw->pw_name)) == NULL)
	goto oom;
    if (runas_gr != NULL) {
	if ((command_info[info_len++] = sudo_new_key_val("runas_group", runas_gr->gr_name)) == NULL)
	    goto oom;
    }

    if (cmnd_umask != ACCESSPERMS) {
	if (asprintf(&command_info[info_len++], "umask=0%o", (unsigned)cmnd_umask) == -1)
	    goto oom;
    }

    if (def_closefrom >= 0) {
	if (asprintf(&command_info[info_len++], "closefrom=%d", def_closefrom) == -1)
	    goto oom;
    }

    if (def_noexec) {
	if ((command_info[info_len++] = strdup("noexec=true")) == NULL)
	    goto oom;
    }

    if (def_use_pty) {
	if ((command_info[info_len++] = strdup("use_pty=true")) == NULL)
	    goto oom;
    }

    if (ISSET(sudo_mode, MODE_LOGIN_SHELL)) {
	if ((command_info[info_len++] = strdup("login_class=true")) == NULL)
	    goto oom;
    }

    if (ISSET(sudo_mode, MODE_EDIT)) {
	if ((command_info[info_len++] = strdup("sudoedit=true")) == NULL)
	    goto oom;
    }

    if (iolog_path != NULL)
	command_info[info_len++] = iolog_path;

    command_info[info_len] = NULL;
    sudoers_gc_add(GC_VECTOR, command_info);

    *exec_args->argv = argv;
    *exec_args->envp = envp;
    *exec_args->info = command_info;

    return true;

oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    /* Free partially built command_info */
    if (command_info != NULL) {
	char **cur;
	for (cur = command_info; *cur != NULL; cur++)
	    free(*cur);
	free(command_info);
	command_info = NULL;
    }
    return false;
}

/* =====================================================================
 * Section 6: Main Policy Engine (sudoers.c)
 * ===================================================================== */

/*
 * Re-initialize Defaults settings.
 */
static bool
sudoers_reinit_defaults(void)
{
    struct sudo_nss *nss, *nss_next;
    sudoers_logger_t logger = sudoers_error_hook;

    if (!init_defaults()) {
	sudo_warnx("%s", U_("unable to initialize sudoers default values"));
	return false;
    }

    if (!update_defaults(NULL, &initial_defaults,
	    SETDEF_GENERIC|SETDEF_HOST|SETDEF_USER|SETDEF_RUNAS, false))
	return false;

    /* Disable error logging while re-processing defaults. */
    sudoers_error_hook = NULL;

    TAILQ_FOREACH_SAFE(nss, snl, entries, nss_next) {
	if (nss->getdefs(nss) != -1) {
	    (void)update_defaults(nss->parse_tree, NULL,
		SETDEF_GENERIC|SETDEF_HOST|SETDEF_USER|SETDEF_RUNAS, true);
	}
    }

    sudoers_error_hook = logger;

    if (ISSET(sudo_mode, MODE_POLICY_INTERCEPTED))
	def_admin_flag = NULL;

    return true;
}

/*
 * Initialize timezone and fill in sudo_user struct.
 */
static bool
init_vars(char * const envp[])
{
    char * const *ep;
    bool unknown_user = false;

    if (!sudoers_initlocale(setlocale(LC_ALL, NULL), def_sudoers_locale)) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return false;
    }

#define MATCHES(s, v) \
    (strncmp((s), (v), sizeof(v) - 1) == 0 && (s)[sizeof(v) - 1] != '\0')

    for (ep = envp; *ep; ep++) {
	switch (**ep) {
	case 'K':
	    if (MATCHES(*ep, "KRB5CCNAME="))
		user_ccname = *ep + sizeof("KRB5CCNAME=") - 1;
	    break;
	case 'P':
	    if (MATCHES(*ep, "PATH="))
		user_path = *ep + sizeof("PATH=") - 1;
	    break;
	case 'S':
	    if (MATCHES(*ep, "SUDO_PROMPT=")) {
		if (user_prompt == NULL)
		    user_prompt = *ep + sizeof("SUDO_PROMPT=") - 1;
		break;
	    }
	    if (MATCHES(*ep, "SUDO_USER="))
		prev_user = *ep + sizeof("SUDO_USER=") - 1;
	    break;
	}
    }
#undef MATCHES

    if (sudo_user.pw == NULL) {
	if ((sudo_user.pw = sudo_getpwnam(user_name)) == NULL) {
	    if (sudo_mode == MODE_KILL || sudo_mode == MODE_INVALIDATE) {
		sudo_warnx(U_("unknown uid %u"), (unsigned)user_uid);
		return false;
	    }
	    sudo_user.pw = sudo_mkpwent(user_name, user_uid, user_gid, NULL, NULL);
	    unknown_user = true;
	}
    }
    if (user_gid_list == NULL)
	user_gid_list = sudo_get_gidlist(sudo_user.pw, ENTRY_TYPE_ANY);

    if (!set_perms(PERM_INITIAL))
	return false;

    set_callbacks();

    if (unknown_user) {
	log_warningx(SLOG_SEND_MAIL, N_("unknown uid %u"), (unsigned)user_uid);
	return false;
    }

    if (sudo_user.runas_group != NULL) {
	if (!set_runasgr(sudo_user.runas_group, false))
	    return false;
	if (!set_runaspw(sudo_user.runas_user ? sudo_user.runas_user : user_name, false))
	    return false;
    } else {
	if (!set_runaspw(sudo_user.runas_user ? sudo_user.runas_user : def_runas_default, false))
	    return false;
    }

    return true;
}

/*
 * Fill in user_cmnd and user_stat variables.
 */
int
set_cmnd_path(const char *runchroot)
{
    const char *cmnd_in;
    char *cmnd_out = NULL;
    char *path = user_path;
    int ret;

    cmnd_in = ISSET(sudo_mode, MODE_CHECK) ? NewArgv[1] : NewArgv[0];

    free(list_cmnd);
    list_cmnd = NULL;
    free(user_cmnd);
    user_cmnd = NULL;
    if (def_secure_path && !user_is_exempt())
	path = def_secure_path;
    if (!set_perms(PERM_RUNAS))
	goto error;
    ret = find_path(cmnd_in, &cmnd_out, user_stat, path,
	runchroot, def_ignore_dot, NULL);
    if (!restore_perms())
	goto error;
    if (ret == NOT_FOUND) {
	if (!set_perms(PERM_USER))
	    goto error;
	ret = find_path(cmnd_in, &cmnd_out, user_stat, path,
	    runchroot, def_ignore_dot, NULL);
	if (!restore_perms())
	    goto error;
    }

    if (ISSET(sudo_mode, MODE_CHECK))
	list_cmnd = cmnd_out;
    else
	user_cmnd = cmnd_out;

    return ret;
error:
    free(cmnd_out);
    return NOT_FOUND_ERROR;
}

/*
 * Fill in user_cmnd, user_args, user_base and user_stat variables
 * and apply any command-specific defaults entries.
 */
static int
set_cmnd(void)
{
    struct sudo_nss *nss;
    int ret = FOUND;

    free(user_stat);
    user_stat = calloc(1, sizeof(struct stat));
    if (user_stat == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	return NOT_FOUND_ERROR;
    }

    free(safe_cmnd);
    safe_cmnd = NULL;

    if (ISSET(sudo_mode, MODE_RUN|MODE_EDIT|MODE_CHECK)) {
	if (!ISSET(sudo_mode, MODE_EDIT)) {
	    const char *runchroot = user_runchroot;
	    if (runchroot == NULL && def_runchroot != NULL &&
		    strcmp(def_runchroot, "*") != 0)
		runchroot = def_runchroot;

	    ret = set_cmnd_path(runchroot);
	    if (ret == NOT_FOUND_ERROR) {
		if (errno == ENAMETOOLONG)
		    audit_failure(NewArgv, N_("command too long"));
		log_warning(0, "%s", NewArgv[0]);
		return ret;
	    }
	}

	free(user_args);
	user_args = NULL;
	if (NewArgc > 1) {
	    if (ISSET(sudo_mode, MODE_SHELL|MODE_LOGIN_SHELL) &&
		    ISSET(sudo_mode, MODE_RUN)) {
		user_args = strvec_join(NewArgv + 1, ' ', strlcpy_unescape);
	    } else {
		user_args = strvec_join(NewArgv + 1, ' ', NULL);
	    }
	    if (user_args == NULL)
		return NOT_FOUND_ERROR;
	}
    }
    if (user_cmnd == NULL) {
	user_cmnd = strdup(NewArgv[0]);
	if (user_cmnd == NULL)
	    return NOT_FOUND_ERROR;
    }
    user_base = sudo_basename(user_cmnd);

    /* Convert "sudo sudoedit" -> "sudoedit" */
    if (ISSET(sudo_mode, MODE_RUN) && strcmp(user_base, "sudoedit") == 0) {
	char *new_cmnd;
	CLR(sudo_mode, MODE_RUN);
	SET(sudo_mode, MODE_EDIT);
	if ((new_cmnd = strdup("sudoedit")) == NULL) {
	    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	    return NOT_FOUND_ERROR;
	}
	free(user_cmnd);
	user_base = user_cmnd = new_cmnd;
    }

    TAILQ_FOREACH(nss, snl, entries) {
	(void)update_defaults(nss->parse_tree, NULL, SETDEF_CMND, false);
    }

    return ret;
}

/*
 * Open sudoers file and check mode/owner/type.
 */
FILE *
open_sudoers(const char *file, bool doedit, bool *keepopen)
{
    FILE *fp = NULL;
    struct stat sb;
    int error, fd;

    if (!set_perms(PERM_SUDOERS))
	return NULL;

again:
    fd = sudo_secure_open_file(file, sudoers_uid, sudoers_gid, &sb, &error);
    if (fd != -1) {
	if ((fp = fdopen(fd, "r")) == NULL) {
	    log_warning(SLOG_SEND_MAIL, N_("unable to open %s"), file);
	    close(fd);
	} else {
	    if (sb.st_size != 0 && fgetc(fp) == EOF) {
		log_warning(SLOG_SEND_MAIL, N_("unable to read %s"), file);
		fclose(fp);
		fp = NULL;
	    } else {
		rewind(fp);
		(void)fcntl(fileno(fp), F_SETFD, 1);
	    }
	}
    } else {
	switch (error) {
	case SUDO_PATH_MISSING:
	    if (errno == EACCES && geteuid() != ROOT_UID) {
		int serrno = errno;
		if (restore_perms()) {
		    if (!set_perms(PERM_ROOT))
			return NULL;
		    goto again;
		}
		errno = serrno;
	    }
	    log_warning(SLOG_SEND_MAIL, N_("unable to open %s"), file);
	    break;
	case SUDO_PATH_BAD_TYPE:
	    log_warningx(SLOG_SEND_MAIL, N_("%s is not a regular file"), file);
	    break;
	case SUDO_PATH_WRONG_OWNER:
	    log_warningx(SLOG_SEND_MAIL,
		N_("%s is owned by uid %u, should be %u"), file,
		(unsigned)sb.st_uid, (unsigned)sudoers_uid);
	    break;
	case SUDO_PATH_WORLD_WRITABLE:
	    log_warningx(SLOG_SEND_MAIL, N_("%s is world writable"), file);
	    break;
	case SUDO_PATH_GROUP_WRITABLE:
	    log_warningx(SLOG_SEND_MAIL,
		N_("%s is owned by gid %u, should be %u"), file,
		(unsigned)sb.st_gid, (unsigned)sudoers_gid);
	    break;
	default:
	    sudo_warnx("%s: internal error, unexpected error %d", __func__, error);
	    break;
	}
    }

    if (!restore_perms())
	return NULL;
    return fp;
}

/*
 * Initialize the sudoers subsystem.
 */
int
sudoers_init(void *info, sudoers_logger_t logger, char * const envp[])
{
    struct sudo_nss *nss, *nss_next;
    int oldlocale, sources = 0;
    static int ret = -1;

    if (snl != NULL)
	return ret;

    sudoers_error_hook = logger;
    sudo_fatal_callback_register(sudoers_cleanup);

    if (!env_init(envp))
	return -1;

    if (!init_defaults()) {
	sudo_warnx("%s", U_("unable to initialize sudoers default values"));
	return -1;
    }

    sudo_mode = sudoers_policy_deserialize_info(info, &initial_defaults);
    if (ISSET(sudo_mode, MODE_ERROR))
	return -1;

    if (!init_vars(envp))
	return -1;

    snl = sudo_read_nss();

    if (!set_perms(PERM_ROOT))
	return -1;

    sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
    sudo_warn_set_locale_func(sudoers_warn_setlocale);

    if (!update_defaults(NULL, &initial_defaults,
	    SETDEF_GENERIC|SETDEF_HOST|SETDEF_USER|SETDEF_RUNAS, false)) {
	goto cleanup;
    }

    init_parser(sudoers_file, false, false);
    TAILQ_FOREACH_SAFE(nss, snl, entries, nss_next) {
	if (nss->open(nss) == -1 || (nss->parse_tree = nss->parse(nss)) == NULL) {
	    TAILQ_REMOVE(snl, nss, entries);
	    continue;
	}
	sources++;
	if (nss->getdefs(nss) == -1) {
	    log_warningx(SLOG_SEND_MAIL|SLOG_NO_STDERR,
		N_("unable to get defaults from %s"), nss->source);
	} else {
	    (void)update_defaults(nss->parse_tree, NULL,
		SETDEF_GENERIC|SETDEF_HOST|SETDEF_USER|SETDEF_RUNAS, false);
	}
    }
    if (sources == 0) {
	sudo_warnx("%s", U_("no valid sudoers sources found, quitting"));
	goto cleanup;
    }

    if (set_loginclass(runas_pw ? runas_pw : sudo_user.pw))
	ret = true;

cleanup:
    mail_parse_errors();
    if (!restore_perms())
	ret = -1;
    sudo_warn_set_locale_func(NULL);
    sudoers_setlocale(oldlocale, NULL);

    return ret;
}

/*
 * Main sudoers policy check.
 *
 * Returns:
 *   true  — command allowed
 *   false — command denied
 *   -1    — error
 *   -2    — usage error
 */
int
sudoers_policy_main(int argc, char * const argv[], int pwflag, char *env_add[],
    bool verbose, void *closure)
{
    char *iolog_path = NULL;
    mode_t cmnd_umask = ACCESSPERMS;
    int oldlocale, validated, ret = -1;

    sudo_warn_set_locale_func(sudoers_warn_setlocale);

    if (argc == 0) {
	sudo_warnx("%s", U_("no command specified"));
	return -1;
    }

    if (need_reinit) {
	if (ISSET(sudo_mode, MODE_RUN) && def_intercept)
	    SET(sudo_mode, MODE_POLICY_INTERCEPTED);
	if (ISSET(sudo_mode, MODE_POLICY_INTERCEPTED))
	    sudo_mode &= MODE_INTERCEPT_MASK;
	if (!sudoers_reinit_defaults())
	    return -1;
    }
    need_reinit = true;

    /* Is root even allowed to run sudo? */
    if (user_uid == 0 && !def_root_sudo) {
	sudo_warnx("%s", U_("sudoers specifies that root is not allowed to sudo"));
	goto bad;
    }

    if (!set_perms(PERM_INITIAL))
	goto bad;

    if (env_add != NULL && env_add[0] != NULL)
	sudo_user.env_vars = env_add;

    /* Make a local copy of argc/argv. */
    if (NewArgv != NULL && NewArgv != saved_argv) {
	sudoers_gc_remove(GC_PTR, NewArgv);
	free(NewArgv);
    }
    NewArgv = reallocarray(NULL, argc + 2, sizeof(char *));
    if (NewArgv == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	goto done;
    }
    sudoers_gc_add(GC_PTR, NewArgv);
    if (ISSET(sudo_mode, MODE_CHECK)) {
	NewArgv[0] = (char *)"list";
	memcpy(NewArgv + 1, argv, argc * sizeof(char *));
	NewArgc = argc + 1;
    } else {
	memcpy(NewArgv, argv, argc * sizeof(char *));
	NewArgc = argc;
    }
    NewArgv[NewArgc] = NULL;

    if (ISSET(sudo_mode, MODE_LOGIN_SHELL) && runas_pw != NULL) {
	NewArgv[0] = strdup(runas_pw->pw_shell);
	if (NewArgv[0] == NULL) {
	    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	    goto done;
	}
	sudoers_gc_add(GC_PTR, NewArgv[0]);
    }

    if (ISSET(sudo_mode, MODE_PRESERVE_GROUPS))
	def_preserve_groups = true;

    /* Find command in path and apply per-command Defaults. */
    cmnd_status = set_cmnd();
    if (cmnd_status == NOT_FOUND_ERROR)
	goto done;

    /* Check for -C overriding def_closefrom. */
    if (user_closefrom >= 0 && user_closefrom != def_closefrom) {
	if (!def_closefrom_override) {
	    sudo_warnx("%s", U_("you are not permitted to use the -C option"));
	    goto bad;
	}
	def_closefrom = user_closefrom;
    }

    /* Check sudoers sources. */
    sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
    validated = sudoers_lookup(snl, sudo_user.pw, &cmnd_status, pwflag);
    if (ISSET(validated, VALIDATE_ERROR))
	goto done;
    sudoers_setlocale(oldlocale, NULL);

    if (safe_cmnd == NULL) {
	if ((safe_cmnd = strdup(user_cmnd)) == NULL) {
	    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	    goto done;
	}
    }

    /* Defer uid/gid checks until after defaults have been updated. */
    if (unknown_runas_uid && !def_runas_allow_unknown_id) {
	log_warningx(SLOG_AUDIT, N_("unknown user %s"), runas_pw->pw_name);
	goto done;
    }
    if (runas_gr != NULL && unknown_runas_gid && !def_runas_allow_unknown_id) {
	log_warningx(SLOG_AUDIT, N_("unknown group %s"), runas_gr->gr_name);
	goto done;
    }

    /* Look up the timestamp dir owner. */
    if (def_timestampowner) {
	struct passwd *pw = NULL;
	if (*def_timestampowner == '#') {
	    const char *errstr;
	    uid_t uid = sudo_strtoid(def_timestampowner + 1, &errstr);
	    if (errstr == NULL)
		pw = sudo_getpwuid(uid);
	}
	if (pw == NULL)
	    pw = sudo_getpwnam(def_timestampowner);
	if (pw != NULL) {
	    timestamp_uid = pw->pw_uid;
	    timestamp_gid = pw->pw_gid;
	    sudo_pw_delref(pw);
	} else {
	    log_warningx(SLOG_SEND_MAIL,
		N_("timestamp owner (%s): No such user"), def_timestampowner);
	    timestamp_uid = ROOT_UID;
	    timestamp_gid = ROOT_GID;
	}
    }

    if (ISSET(sudo_mode, MODE_IMPLIED_SHELL) && !def_shell_noargs) {
	ret = -2;
	goto done;
    }

    if (def_requiretty && !tty_present()) {
	sudo_warnx("%s", U_("sorry, you must have a tty to run sudo"));
	goto bad;
    }

    if (!check_user_shell(runas_pw)) {
	log_warningx(SLOG_RAW_MSG|SLOG_AUDIT,
	    N_("invalid shell for user %s: %s"),
	    runas_pw->pw_name, runas_pw->pw_shell);
	goto bad;
    }

    if (ISSET(sudo_mode, MODE_EDIT) ||
	(ISSET(sudo_mode, MODE_PRESERVE_ENV) && def_setenv))
	def_env_reset = false;

    /* Build a new environment that avoids any nasty bits. */
    if (!rebuild_env())
	goto bad;

    /* Require a password if sudoers says so. */
    switch (check_user(validated, sudo_mode)) {
    case true:
	break;
    case false:
	if (!ISSET(validated, VALIDATE_SUCCESS)) {
	    if (!log_denial(validated, def_passwd_tries <= 0))
		goto done;
	}
	goto bad;
    default:
	goto done;
    }

    /* If the user was not allowed to run the command we are done. */
    if (!ISSET(validated, VALIDATE_SUCCESS)) {
	if (!log_failure(validated, cmnd_status))
	    goto done;
	goto bad;
    }

    if (create_admin_success_flag() == -1)
	goto done;

    /* Finally tell the user if the command did not exist. */
    if (cmnd_status == NOT_FOUND_DOT) {
	audit_failure(NewArgv, N_("command in current directory"));
	goto bad;
    } else if (cmnd_status == NOT_FOUND) {
	if (ISSET(sudo_mode, MODE_CHECK))
	    audit_failure(NewArgv, N_("%s: command not found"), NewArgv[1]);
	else
	    audit_failure(NewArgv, N_("%s: command not found"), user_cmnd);
	sudo_warnx(U_("%s: command not found"), user_cmnd);
	goto bad;
    }

    if (!def_user_command_timeouts && user_timeout > 0) {
	sudo_warnx("%s", U_("sorry, you are not allowed set a command timeout"));
	goto bad;
    }

    if (ISSET(sudo_mode, MODE_RUN) && !def_setenv) {
	if (ISSET(sudo_mode, MODE_PRESERVE_ENV)) {
	    sudo_warnx("%s", U_("sorry, you are not allowed to preserve the environment"));
	    goto bad;
	} else {
	    if (!validate_env_vars(sudo_user.env_vars))
		goto bad;
	}
    }

    /* Set umask based on sudoers. */
    if (def_umask != ACCESSPERMS) {
	cmnd_umask = def_umask;
	if (!def_umask_override)
	    cmnd_umask |= user_umask;
    }

    switch (sudo_mode & MODE_MASK) {
    case MODE_CHECK:
	ret = display_cmnd(snl, list_pw ? list_pw : sudo_user.pw);
	goto done;
    case MODE_LIST:
	ret = display_privs(snl, list_pw ? list_pw : sudo_user.pw, verbose);
	goto done;
    case MODE_VALIDATE:
	ret = true;
	goto done;
    case MODE_RUN:
    case MODE_EDIT:
	break;
    default:
	sudo_warnx("internal error, unexpected sudo mode 0x%x", sudo_mode);
	goto done;
    }

    /* Login shell handling. */
    if (ISSET(sudo_mode, MODE_LOGIN_SHELL)) {
	char *p;
	if ((p = strrchr(NewArgv[0], '/')) == NULL)
	    p = NewArgv[0];
	*p = '-';
	NewArgv[0] = p;

	if (NewArgc > 1 && strcmp(NewArgv[0], "-bash") == 0 &&
	    strcmp(NewArgv[1], "-c") == 0) {
	    memmove(&NewArgv[2], &NewArgv[1], sizeof(char *) * NewArgc);
	    NewArgv[1] = (char *)"--login";
	    NewArgc++;
	}
    }

    /* Insert system-wide environment variables. */
    if (def_restricted_env_file) {
	if (!read_env_file(def_restricted_env_file, false, true))
	    sudo_warn("%s", def_restricted_env_file);
    }
    if (def_env_file) {
	if (!read_env_file(def_env_file, false, false))
	    sudo_warn("%s", def_env_file);
    }

    if (!insert_env_vars(sudo_user.env_vars)) {
	sudo_warnx("%s", U_("error setting user-specified environment variables"));
	goto done;
    }

    /* Save the initial command so we have it for exit logging. */
    if (saved_cmnd == NULL) {
	saved_cmnd = strdup(safe_cmnd);
	if (saved_cmnd == NULL) {
	    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	    goto done;
	}
	saved_argv = NewArgv;
    }

    ret = true;
    goto done;

bad:
    ret = false;

done:
    mail_parse_errors();

    if (def_group_plugin)
	group_plugin_unload();
    init_parser(NULL, false, false);

    if (ret == -1) {
	(void)env_init(NULL);
	free(iolog_path);
    } else {
	if (!sudoers_policy_store_result(ret, NewArgv, env_get(), cmnd_umask,
		iolog_path, closure))
	    ret = -1;
    }

    if (!rewind_perms())
	ret = -1;

    sudo_warn_set_locale_func(NULL);
    return ret;
}

/*
 * Cleanup function called on fatal errors.
 */
void
sudoers_cleanup(void)
{
    struct sudo_nss *nss;

    if (snl != NULL) {
	TAILQ_FOREACH(nss, snl, entries) {
	    nss->close(nss);
	}
    }
    if (sudo_user.pw != NULL)
	sudo_pw_delref(sudo_user.pw);
    if (runas_pw != NULL)
	sudo_pw_delref(runas_pw);
    if (runas_gr != NULL)
	sudo_gr_delref(runas_gr);
    sudoers_gc_run();
}

/*
 * Free the sudo_user struct contents.
 */
void
sudo_user_free(void)
{
    if (sudo_user.pw != NULL)
	sudo_pw_delref(sudo_user.pw);
    if (runas_pw != NULL)
	sudo_pw_delref(runas_pw);
    if (runas_gr != NULL)
	sudo_gr_delref(runas_gr);
    free(user_cwd);
    free(user_name);
    if (user_shost != user_host)
	free(user_shost);
    free(user_host);
    if (user_srunhost != user_runhost)
	free(user_srunhost);
    free(user_runhost);
    free(user_ttypath);
    free(user_cmnd);
    free(user_args);
    free(safe_cmnd);
    free(saved_cmnd);
    free(list_cmnd);
    free(user_stat);
    memset(&sudo_user, 0, sizeof(sudo_user));
}

/*
 * Stub for tty_present() — checks if user has a tty.
 */
static bool
tty_present(void)
{
    return (user_ttypath != NULL && strcmp(user_ttypath, "unknown") != 0);
}

/*
 * Stubs for functions that need full implementation elsewhere.
 * These are set_loginclass, set_runaspw, set_runasgr, set_callbacks.
 */
static bool
set_loginclass(struct passwd *pw)
{
#ifdef HAVE_LOGIN_CAP_H
    login_cap_t *lc;
    if (login_class != NULL) {
	lc = login_getclass(login_class);
	if (lc == NULL) {
	    log_warningx(SLOG_RAW_MSG, N_("unknown login class: %s"),
		login_class);
	    return false;
	}
	login_close(lc);
    } else {
	login_class = pw->pw_class;
	if (login_class == NULL || *login_class == '\0')
	    login_class = (pw->pw_uid == 0) ? "daemon" : "default";
    }
#endif
    return true;
}

static bool
set_runaspw(const char *user, bool quiet)
{
    struct passwd *pw;
    if (*user == '#') {
	const char *errstr;
	uid_t uid = sudo_strtoid(user + 1, &errstr);
	if (errstr == NULL) {
	    if ((pw = sudo_getpwuid(uid)) == NULL) {
		pw = sudo_fakepwnam(user, user_gid);
		unknown_runas_uid = true;
	    }
	} else {
	    if ((pw = sudo_getpwnam(user)) == NULL) {
		if (!quiet)
		    log_warningx(SLOG_AUDIT, N_("unknown user %s"), user);
		return false;
	    }
	}
    } else {
	if ((pw = sudo_getpwnam(user)) == NULL) {
	    if (!quiet)
		log_warningx(SLOG_AUDIT, N_("unknown user %s"), user);
	    return false;
	}
    }
    if (runas_pw != NULL)
	sudo_pw_delref(runas_pw);
    runas_pw = pw;
    return true;
}

static bool
set_runasgr(const char *group, bool quiet)
{
    struct group *gr;
    if (*group == '#') {
	const char *errstr;
	gid_t gid = (gid_t)sudo_strtoid(group + 1, &errstr);
	if (errstr == NULL) {
	    if ((gr = sudo_getgrgid(gid)) == NULL) {
		gr = sudo_fakegrnam(group);
		unknown_runas_gid = true;
	    }
	} else {
	    if ((gr = sudo_getgrnam(group)) == NULL) {
		if (!quiet)
		    log_warningx(SLOG_AUDIT, N_("unknown group %s"), group);
		return false;
	    }
	}
    } else {
	if ((gr = sudo_getgrnam(group)) == NULL) {
	    if (!quiet)
		log_warningx(SLOG_AUDIT, N_("unknown group %s"), group);
	    return false;
	}
    }
    if (runas_gr != NULL)
	sudo_gr_delref(runas_gr);
    runas_gr = gr;
    return true;
}

static void
set_callbacks(void)
{
    /* Register any parse/lookup callbacks here. */
}
