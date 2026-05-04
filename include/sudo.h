/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1993-1996, 1998-2005, 2007-2023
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
 * This is a consolidated reconstruction of the sudo 1.9.13p2 headers
 * targeting macOS (Darwin) only.  Original structures and constants by
 * Todd C. Miller; reconstruction by the mysudo project.
 * -----------------------------------------------------------------------
 */

#ifndef MYSUDO_H
#define MYSUDO_H

/* ===== Standard POSIX / macOS headers ===== */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/queue.h>      /* TAILQ_*, SLIST_* macros */
#include <sys/resource.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <paths.h>          /* macOS always has paths.h */
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* ===================================================================
 * Path constants -- macOS values derived from Apple's sudo 1.9.13p2
 * =================================================================== */

#define _PATH_SUDO_CONF         "/etc/sudo.conf"
#define _PATH_SUDOERS           "/private/etc/sudoers"
#define _PATH_SUDO_LOGFILE      "/var/log/sudo.log"
#define _PATH_SUDO_TIMEDIR      "/var/db/sudo/ts"
#define _PATH_SUDO_LECTURE_DIR  "/var/db/sudo/lectured"
#define _PATH_SUDO_IO_LOGDIR    "/var/log/sudo-io"
#define _PATH_SUDO_LOGDIR       "/var/log"
#define _PATH_SUDO_SENDMAIL     "/usr/sbin/sendmail"
#define _PATH_SUDO_ASKPASS      NULL
#define _PATH_SUDO_PLUGIN_DIR   "/usr/libexec/sudo/"
#define _PATH_SUDOERS_PLUGIN    "sudoers.so"
#define _PATH_SUDO_INTERCEPT    "/usr/libexec/sudo/sudo_intercept.dylib"
#define _PATH_SUDO_NOEXEC       "/usr/libexec/sudo/sudo_noexec.dylib"
#define _PATH_SUDO_SESH         "/usr/libexec/sudo/sesh"
#define _PATH_SUDO_LOGSRVD_PID  "/var/db/sudo/sudo_logsrvd.pid"
#define _PATH_SUDO_LOGSRVD_CONF "/etc/sudo_logsrvd.conf"
#define _PATH_SUDO_RELAY_DIR    "/var/log/sudo_logsrvd"
#define _PATH_VI                "/usr/bin/vi"
#define _PATH_MV                "/bin/mv"
#define _PATH_SUDO_BSHELL       _PATH_BSHELL   /* /bin/sh on macOS via paths.h */
#define _PATH_SUDO_DEVSEARCH    "/dev/pts:/dev/vt:/dev/term:/dev/pty:/dev/"

/* ===================================================================
 * Compatibility macros
 * =================================================================== */

/* reallocarray may not be available on older macOS */
#ifndef HAVE_REALLOCARRAY
static inline void *
sudo_reallocarray(void *ptr, size_t nmemb, size_t size)
{
    if (size && nmemb > (size_t)-1 / size) { errno = ENOMEM; return NULL; }
    return realloc(ptr, nmemb * size);
}
#define reallocarray sudo_reallocarray
#endif

/* explicit_bzero fallback */
#ifndef HAVE_EXPLICIT_BZERO
#define explicit_bzero(p, n) memset_s((p), (n), 0, (n))
#endif

/* ===================================================================
 * Forward declarations -- event types
 * =================================================================== */

/* Callback type used by the event subsystem */
typedef void (*sudo_ev_callback_t)(int fd, int what, void *closure);

/*
 * Minimal sudo_event definition so it can be used as a struct field.
 * The full implementation is in util/event.c.
 */
struct sudo_event {
    TAILQ_ENTRY(sudo_event) entries;
    TAILQ_ENTRY(sudo_event) active_entries;
    TAILQ_ENTRY(sudo_event) timeouts_entries;
    struct sudo_event_base *base;
    int fd;
    short events;
    short revents;
    short flags;
    short pfd_idx;
    sudo_ev_callback_t callback;
    struct timespec timeout;
    void *closure;
};
TAILQ_HEAD(sudo_event_list, sudo_event);

struct sudo_event_base {
    struct sudo_event_list events;
    struct sudo_event_list active;
    struct sudo_event_list timeouts;
    struct sudo_event signal_event;
    struct sudo_event_list signals[NSIG];
    struct sigaction *orig_handlers[NSIG];
    siginfo_t *siginfo[NSIG];
    sig_atomic_t signal_pending[NSIG];
    sig_atomic_t signal_caught;
    int num_handlers;
    int signal_pipe[2];
    /* select()-backend fields */
    void *readfds_in;
    void *writefds_in;
    void *readfds_out;
    void *writefds_out;
    int maxfd;
    int highfd;
    unsigned int flags;
    bool got_exit;
    bool got_break;
};

/* Magic pointer value to use self pointer as callback arg. */
#define sudo_ev_self_cbarg() ((void *)-1)

/* Siginfo container for signal events */
struct sudo_ev_siginfo_container {
    siginfo_t *siginfo;
    void *closure;
    int signo;
    char si_buf[1]; /* flexible for siginfo storage */
};

/* Terminal control functions (util/util.c) */
bool sudo_term_raw(int fd, int isig);
bool sudo_term_restore(int fd, bool flush);
bool sudo_term_noecho(int fd);
bool sudo_term_cbreak(int fd);
bool sudo_term_copy(int src, int dst);
bool sudo_term_is_raw(int fd);

/* Debug fork stub */
#ifndef sudo_debug_fork
static inline pid_t sudo_debug_fork(void) { return fork(); }
#endif

/* Event loop continue */
void sudo_ev_loopcontinue(struct sudo_event_base *base);

/* Fatal callback */
typedef void (*sudo_fatal_callback_t)(void);
void sudo_fatal_callback_register(sudo_fatal_callback_t func);
void sudo_fatal_callback_deregister(sudo_fatal_callback_t func);

#define FALLTHROUGH __attribute__((fallthrough))
#define SIG2STR_MAX 32

/* Debug file list (used by plugin container) */
struct sudo_debug_file {
    TAILQ_ENTRY(sudo_debug_file) entries;
    char *debug_file;
    char *debug_flags;
};
TAILQ_HEAD(sudo_conf_debug_file_list, sudo_debug_file);

/* closefrom shim for macOS (available since macOS 13, provide fallback) */
#include <dirent.h>
static inline void
mysudo_closefrom(int lowfd)
{
    int fd, maxfd = (int)sysconf(_SC_OPEN_MAX);
    if (maxfd < 0) maxfd = 256;
    for (fd = lowfd; fd < maxfd; fd++)
        close(fd);
}
#define closefrom mysudo_closefrom

/* sig2str fallback */
static inline int
sig2str(int signo, char *str)
{
    if (signo > 0 && signo < NSIG) {
        snprintf(str, SIG2STR_MAX, "%d", signo);
        return 0;
    }
    return -1;
}

/* pipe2 fallback for macOS */
static inline int
mysudo_pipe2(int pipefd[2], int flags)
{
    if (pipe(pipefd) == -1) return -1;
    if (flags & O_CLOEXEC) {
        fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
    }
    if (flags & O_NONBLOCK) {
        fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
        fcntl(pipefd[1], F_SETFL, O_NONBLOCK);
    }
    return 0;
}
#define pipe2 mysudo_pipe2

/* dup3 fallback for macOS */
static inline int
mysudo_dup3(int oldfd, int newfd, int flags)
{
    if (dup2(oldfd, newfd) == -1) return -1;
    if (flags & O_CLOEXEC) fcntl(newfd, F_SETFD, FD_CLOEXEC);
    return newfd;
}
#define dup3 mysudo_dup3

/* sudo_ev_get_base helper */
static inline struct sudo_event_base *
sudo_ev_get_base(struct sudo_event *ev)
{
    return ev ? ev->base : NULL;
}

/* sudo_ev_base_setdef stub */
static inline void
sudo_ev_base_setdef(struct sudo_event_base *base)
{
    (void)base;
}

/* ===================================================================
 * Upstream macro stubs — used throughout consolidated sources
 * =================================================================== */

/* Debug macros — no-op in consolidated build */
#define debug_decl(f, s)            do { } while (0)
#define debug_decl_vars(f, s)
#define debug_return                return
#define debug_return_int(x)         return (x)
#define debug_return_bool(x)        return (x)
#define debug_return_str(x)         return (x)
#define debug_return_ptr(x)         return (x)
#define sudo_debug_printf(...)      do { } while (0)
#define sudo_debug_set_active_instance(x) do { } while (0)
#define sudo_debug_get_active_instance()  0
#define sudo_debug_exit_int(f, fi, l, s, v) do { } while (0)
#define sudo_debug_register(...)    0
#define SUDO_DEBUG_INSTANCE_INITIALIZER 0
#define SUDO_DEBUG_INSTANCE_ERROR   (-1)
#define SUDO_DEBUG_MAIN     0
#define SUDO_DEBUG_UTIL     0
#define SUDO_DEBUG_EXEC     0
#define SUDO_DEBUG_PCOMM    0
#define SUDO_DEBUG_INFO     0
#define SUDO_DEBUG_DEBUG    0
#define SUDO_DEBUG_ERROR    0
#define SUDO_DEBUG_ERRNO    0
static inline int sudo_debug_subsys_dummy(void) { return 0; }
#define sudo_debug_subsys   sudo_debug_subsys_dummy()

/* Gettext stubs */
#define U_(x)   (x)
#define N_(x)   (x)
#define _(x)    (x)

/* Bit manipulation */
#define ISSET(x, y)     ((x) & (y))
#define SET(x, y)       ((x) |= (y))
#define CLR(x, y)       ((x) &= ~(y))

/* Constants */
#define ROOT_UID            0
#define MAX_UID_T_LEN       10
#define PACKAGE_NAME        "sudo"
#define PACKAGE_VERSION     "1.9.13p2"
#define ssizeof(x)          ((ssize_t)sizeof(x))
#define sudo_dso_public     /* nothing */

/* Group source */
#define GROUP_SOURCE_STATIC     0
#define GROUP_SOURCE_DYNAMIC    1
#define GROUP_SOURCE_ADAPTIVE   2

/* sudo_setgroups wrapper */
#define sudo_setgroups  setgroups

/* ===================================================================
 * Plugin API types  (from sudo_plugin.h)
 * =================================================================== */

/* API version */
#define SUDO_API_VERSION_MAJOR  1
#define SUDO_API_VERSION_MINOR  21
#define SUDO_API_MKVERSION(x, y) (((x) << 16) | (y))
#define SUDO_API_VERSION SUDO_API_MKVERSION(SUDO_API_VERSION_MAJOR, SUDO_API_VERSION_MINOR)
#define SUDO_API_VERSION_GET_MAJOR(v) ((v) >> 16)
#define SUDO_API_VERSION_GET_MINOR(v) ((v) & 0xffffU)

/* Plugin type tags */
#define SUDO_FRONT_END          0
#define SUDO_POLICY_PLUGIN      1
#define SUDO_IO_PLUGIN          2
#define SUDO_AUDIT_PLUGIN       3
#define SUDO_APPROVAL_PLUGIN    4

/* Plugin close status types */
#define SUDO_PLUGIN_NO_STATUS       0
#define SUDO_PLUGIN_WAIT_STATUS     1
#define SUDO_PLUGIN_EXEC_ERROR      2
#define SUDO_PLUGIN_SUDO_ERROR      3

/* Conversation message types */
#define SUDO_CONV_PROMPT_ECHO_OFF   0x0001
#define SUDO_CONV_PROMPT_ECHO_ON    0x0002
#define SUDO_CONV_ERROR_MSG         0x0003
#define SUDO_CONV_INFO_MSG          0x0004
#define SUDO_CONV_PROMPT_MASK       0x0005
#define SUDO_CONV_PROMPT_ECHO_OK    0x1000
#define SUDO_CONV_PREFER_TTY        0x2000
#define SUDO_CONV_REPL_MAX          1023

struct sudo_conv_message {
    int msg_type;
    int timeout;
    const char *msg;
};

struct sudo_conv_reply {
    char *reply;
};

/* Conversation callback */
#define SUDO_CONV_CALLBACK_VERSION_MAJOR    1
#define SUDO_CONV_CALLBACK_VERSION_MINOR    0
#define SUDO_CONV_CALLBACK_VERSION \
    SUDO_API_MKVERSION(SUDO_CONV_CALLBACK_VERSION_MAJOR, \
                        SUDO_CONV_CALLBACK_VERSION_MINOR)

typedef int (*sudo_conv_callback_fn_t)(int signo, void *closure);
struct sudo_conv_callback {
    unsigned int version;
    void *closure;
    sudo_conv_callback_fn_t on_suspend;
    sudo_conv_callback_fn_t on_resume;
};

typedef int (*sudo_conv_t)(int num_msgs,
    const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[],
    struct sudo_conv_callback *callback);
typedef int (*sudo_printf_t)(int msg_type, const char *fmt, ...);

/* Hook API */
#define SUDO_HOOK_VERSION_MAJOR 1
#define SUDO_HOOK_VERSION_MINOR 0
#define SUDO_HOOK_VERSION SUDO_API_MKVERSION(SUDO_HOOK_VERSION_MAJOR, SUDO_HOOK_VERSION_MINOR)

#define SUDO_HOOK_RET_ERROR     -1
#define SUDO_HOOK_RET_NEXT       0
#define SUDO_HOOK_RET_STOP       1

#define SUDO_HOOK_SETENV    1
#define SUDO_HOOK_UNSETENV  2
#define SUDO_HOOK_PUTENV    3
#define SUDO_HOOK_GETENV    4

typedef int (*sudo_hook_fn_t)();
typedef int (*sudo_hook_fn_setenv_t)(const char *name, const char *value, int overwrite, void *closure);
typedef int (*sudo_hook_fn_putenv_t)(char *string, void *closure);
typedef int (*sudo_hook_fn_getenv_t)(const char *name, char **value, void *closure);
typedef int (*sudo_hook_fn_unsetenv_t)(const char *name, void *closure);

struct sudo_hook {
    unsigned int hook_version;
    unsigned int hook_type;
    sudo_hook_fn_t hook_fn;
    void *closure;
};

/* Plugin event interface */
typedef void (*sudo_plugin_ev_callback_t)(int fd, int what, void *closure);

#define SUDO_PLUGIN_EV_TIMEOUT  0x01
#define SUDO_PLUGIN_EV_READ     0x02
#define SUDO_PLUGIN_EV_WRITE    0x04
#define SUDO_PLUGIN_EV_PERSIST  0x08
#define SUDO_PLUGIN_EV_SIGNAL   0x10

struct sudo_plugin_event {
    int (*set)(struct sudo_plugin_event *pev, int fd, int events,
        sudo_plugin_ev_callback_t callback, void *closure);
    int (*add)(struct sudo_plugin_event *pev, struct timespec *timeout);
    int (*del)(struct sudo_plugin_event *pev);
    int (*pending)(struct sudo_plugin_event *pev, int events, struct timespec *ts);
    int (*fd)(struct sudo_plugin_event *pev);
    void (*setbase)(struct sudo_plugin_event *pev, void *base);
    void (*loopbreak)(struct sudo_plugin_event *pev);
    void (*free)(struct sudo_plugin_event *pev);
};

/* ----- Policy plugin ----- */
struct policy_plugin {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], char * const user_env[],
        char * const plugin_options[], const char **errstr);
    void (*close)(int exit_status, int error);
    int (*show_version)(int verbose);
    int (*check_policy)(int argc, char * const argv[],
        char *env_add[], char **command_info[],
        char **argv_out[], char **user_env_out[], const char **errstr);
    int (*list)(int argc, char * const argv[], int verbose,
        const char *user, const char **errstr);
    int (*validate)(const char **errstr);
    void (*invalidate)(int rmcred);
    int (*init_session)(struct passwd *pwd, char **user_env_out[],
        const char **errstr);
    void (*register_hooks)(int version,
        int (*register_hook)(struct sudo_hook *hook));
    void (*deregister_hooks)(int version,
        int (*deregister_hook)(struct sudo_hook *hook));
    struct sudo_plugin_event * (*event_alloc)(void);
};

/* ----- I/O plugin ----- */
struct io_plugin {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], char * const command_info[],
        int argc, char * const argv[], char * const user_env[],
        char * const plugin_options[], const char **errstr);
    void (*close)(int exit_status, int error);
    int (*show_version)(int verbose);
    int (*log_ttyin)(const char *buf, unsigned int len, const char **errstr);
    int (*log_ttyout)(const char *buf, unsigned int len, const char **errstr);
    int (*log_stdin)(const char *buf, unsigned int len, const char **errstr);
    int (*log_stdout)(const char *buf, unsigned int len, const char **errstr);
    int (*log_stderr)(const char *buf, unsigned int len, const char **errstr);
    void (*register_hooks)(int version,
        int (*register_hook)(struct sudo_hook *hook));
    void (*deregister_hooks)(int version,
        int (*deregister_hook)(struct sudo_hook *hook));
    int (*change_winsize)(unsigned int line, unsigned int cols,
        const char **errstr);
    int (*log_suspend)(int signo, const char **errstr);
    struct sudo_plugin_event * (*event_alloc)(void);
};

/* ----- Audit plugin ----- */
struct audit_plugin {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], int submit_optind,
        char * const submit_argv[], char * const submit_envp[],
        char * const plugin_options[], const char **errstr);
    void (*close)(int status_type, int status);
    int (*accept)(const char *plugin_name, unsigned int plugin_type,
        char * const command_info[], char * const run_argv[],
        char * const run_envp[], const char **errstr);
    int (*reject)(const char *plugin_name, unsigned int plugin_type,
        const char *audit_msg, char * const command_info[],
        const char **errstr);
    int (*error)(const char *plugin_name, unsigned int plugin_type,
        const char *audit_msg, char * const command_info[],
        const char **errstr);
    int (*show_version)(int verbose);
    void (*register_hooks)(int version,
        int (*register_hook)(struct sudo_hook *hook));
    void (*deregister_hooks)(int version,
        int (*deregister_hook)(struct sudo_hook *hook));
    struct sudo_plugin_event * (*event_alloc)(void);
};

/* ----- Approval plugin ----- */
struct approval_plugin {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], int submit_optind,
        char * const submit_argv[], char * const submit_envp[],
        char * const plugin_options[], const char **errstr);
    void (*close)(void);
    int (*check)(char * const command_info[], char * const run_argv[],
        char * const run_envp[], const char **errstr);
    int (*show_version)(int verbose);
};

/* ----- Sudoers group plugin ----- */
#define GROUP_API_VERSION_MAJOR 1
#define GROUP_API_VERSION_MINOR 0
#define GROUP_API_VERSION SUDO_API_MKVERSION(GROUP_API_VERSION_MAJOR, GROUP_API_VERSION_MINOR)

struct sudoers_group_plugin {
    unsigned int version;
    int (*init)(int version, sudo_printf_t sudo_plugin_printf,
        char *const argv[]);
    void (*cleanup)(void);
    int (*query)(const char *user, const char *group,
        const struct passwd *pwd);
};

/* ===================================================================
 * Backwards-compatible plugin structs (from sudo_plugin_int.h)
 * =================================================================== */

typedef int (*sudo_conv_1_7_t)(int num_msgs,
    const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[]);

struct generic_plugin {
    unsigned int type;
    unsigned int version;
};

struct policy_plugin_1_0 {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_1_7_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], char * const user_env[]);
    void (*close)(int exit_status, int error);
    int (*show_version)(int verbose);
    int (*check_policy)(int argc, char * const argv[],
        char *env_add[], char **command_info[],
        char **argv_out[], char **user_env_out[]);
    int (*list)(int argc, char * const argv[], int verbose,
        const char *user);
    int (*validate)(void);
    void (*invalidate)(int rmcred);
    int (*init_session)(struct passwd *pwd);
};

struct io_plugin_1_0 {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_1_7_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], int argc, char * const argv[],
        char * const user_env[]);
    void (*close)(int exit_status, int error);
    int (*show_version)(int verbose);
    int (*log_ttyin)(const char *buf, unsigned int len);
    int (*log_ttyout)(const char *buf, unsigned int len);
    int (*log_stdin)(const char *buf, unsigned int len);
    int (*log_stdout)(const char *buf, unsigned int len);
    int (*log_stderr)(const char *buf, unsigned int len);
};

struct io_plugin_1_1 {
    unsigned int type;
    unsigned int version;
    int (*open)(unsigned int version, sudo_conv_1_7_t conversation,
        sudo_printf_t sudo_plugin_printf, char * const settings[],
        char * const user_info[], char * const command_info[],
        int argc, char * const argv[], char * const user_env[]);
    void (*close)(int exit_status, int error);
    int (*show_version)(int verbose);
    int (*log_ttyin)(const char *buf, unsigned int len);
    int (*log_ttyout)(const char *buf, unsigned int len);
    int (*log_stdin)(const char *buf, unsigned int len);
    int (*log_stdout)(const char *buf, unsigned int len);
    int (*log_stderr)(const char *buf, unsigned int len);
};

/* ===================================================================
 * Plugin container (from sudo_plugin_int.h)
 * =================================================================== */

/* Forward-declare; we do not pull in sudo_conf internals */
struct sudo_conf_debug_file_list;

struct plugin_container {
    TAILQ_ENTRY(plugin_container) entries;
    struct sudo_conf_debug_file_list *debug_files;
    char *name;
    char *path;
    char **options;
    void *handle;
    int debug_instance;
    union {
        struct generic_plugin *generic;
        struct policy_plugin *policy;
        struct policy_plugin_1_0 *policy_1_0;
        struct io_plugin *io;
        struct io_plugin_1_0 *io_1_0;
        struct io_plugin_1_1 *io_1_1;
        struct audit_plugin *audit;
        struct approval_plugin *approval;
    } u;
};
TAILQ_HEAD(plugin_container_list, plugin_container);

/* ===================================================================
 * Mode flags (from sudo.h / sudoers.h)
 * =================================================================== */

/* Various modes sudo can be in (based on arguments) */
#define MODE_RUN                0x00000001
#define MODE_EDIT               0x00000002
#define MODE_VALIDATE           0x00000004
#define MODE_INVALIDATE         0x00000008
#define MODE_KILL               0x00000010
#define MODE_VERSION            0x00000020
#define MODE_HELP               0x00000040
#define MODE_LIST               0x00000080
#define MODE_CHECK              0x00000100
#define MODE_ERROR              0x00000200  /* sudoers only */
#define MODE_MASK               0x0000ffff

/* Mode flags */
#define MODE_BACKGROUND         0x00010000
#define MODE_SHELL              0x00020000
#define MODE_LOGIN_SHELL        0x00040000
#define MODE_IMPLIED_SHELL      0x00080000
#define MODE_RESET_HOME         0x00100000
#define MODE_PRESERVE_GROUPS    0x00200000
#define MODE_PRESERVE_ENV       0x00400000
#define MODE_NONINTERACTIVE     0x00800000
#define MODE_LONG_LIST          0x01000000
#define MODE_ASKPASS            0x00010000  /* sudoers alias for MODE_BACKGROUND slot */

/* ===================================================================
 * Indexes into sudo_settings[] -- must match parse_args.c
 * =================================================================== */

#define ARG_BSDAUTH_TYPE         0
#define ARG_LOGIN_CLASS          1
#define ARG_PRESERVE_ENVIRONMENT 2
#define ARG_RUNAS_GROUP          3
#define ARG_SET_HOME             4
#define ARG_USER_SHELL           5
#define ARG_LOGIN_SHELL          6
#define ARG_IGNORE_TICKET        7
#define ARG_UPDATE_TICKET        8
#define ARG_PROMPT               9
#define ARG_SELINUX_ROLE        10
#define ARG_SELINUX_TYPE        11
#define ARG_RUNAS_USER          12
#define ARG_PROGNAME            13
#define ARG_IMPLIED_SHELL       14
#define ARG_PRESERVE_GROUPS     15
#define ARG_NONINTERACTIVE      16
#define ARG_SUDOEDIT            17
#define ARG_CLOSEFROM           18
#define ARG_NET_ADDRS           19
#define ARG_MAX_GROUPS          20
#define ARG_PLUGIN_DIR          21
#define ARG_REMOTE_HOST         22
#define ARG_TIMEOUT             23
#define ARG_CHROOT              24
#define ARG_CWD                 25
#define ARG_ASKPASS             26
#define ARG_INTERCEPT_SETID     27
#define ARG_INTERCEPT_PTRACE    28
#define ARG_APPARMOR_PROFILE    29

/* ===================================================================
 * Flags for tgetpass()
 * =================================================================== */

#define TGP_NOECHO      0x00    /* turn echo off reading pw (default) */
#define TGP_ECHO        0x01    /* leave echo on when reading passwd */
#define TGP_STDIN       0x02    /* read from stdin, not /dev/tty */
#define TGP_ASKPASS     0x04    /* read from askpass helper program */
#define TGP_MASK        0x08    /* mask user input when reading */
#define TGP_NOECHO_TRY  0x10   /* turn off echo if possible */
#define TGP_BELL        0x20   /* bell on password prompt */

/* ===================================================================
 * Core structures (from sudo.h)
 * =================================================================== */

/* name/value pairs for command line settings */
struct sudo_settings {
    const char *name;
    const char *value;
};

/* Sudo user credentials */
struct sudo_cred {
    uid_t uid;
    uid_t euid;
    gid_t gid;
    gid_t egid;
    int ngroups;
    gid_t *groups;
};

struct user_details {
    struct sudo_cred cred;
    pid_t pid;
    pid_t ppid;
    pid_t pgid;
    pid_t tcpgid;
    pid_t sid;
    const char *username;
    const char *cwd;
    const char *tty;
    const char *host;
    const char *shell;
    int ts_rows;
    int ts_cols;
};

/* command_details flags */
#define CD_SET_UID              0x00000001
#define CD_SET_EUID             0x00000002
#define CD_SET_GID              0x00000004
#define CD_SET_EGID             0x00000008
#define CD_PRESERVE_GROUPS      0x00000010
#define CD_INTERCEPT            0x00000020
#define CD_NOEXEC               0x00000040
#define CD_SET_PRIORITY         0x00000080
#define CD_SET_UMASK            0x00000100
#define CD_SET_TIMEOUT          0x00000200
#define CD_SUDOEDIT             0x00000400
#define CD_BACKGROUND           0x00000800
#define CD_RBAC_ENABLED         0x00001000
#define CD_USE_PTY              0x00002000
#define CD_SET_UTMP             0x00004000
#define CD_EXEC_BG              0x00008000
#define CD_SUDOEDIT_FOLLOW      0x00010000
#define CD_SUDOEDIT_CHECKDIR    0x00020000
#define CD_SET_GROUPS           0x00040000
#define CD_LOGIN_SHELL          0x00080000
#define CD_OVERRIDE_UMASK       0x00100000
#define CD_LOG_SUBCMDS          0x00200000
#define CD_USE_PTRACE           0x00400000
#define CD_FEXECVE              0x00800000
#define CD_INTERCEPT_VERIFY     0x01000000
#define CD_RBAC_SET_CWD         0x02000000
#define CD_CWD_OPTIONAL         0x04000000

struct preserved_fd {
    TAILQ_ENTRY(preserved_fd) entries;
    int lowfd;
    int highfd;
    int flags;
};
TAILQ_HEAD(preserved_fd_list, preserved_fd);

struct command_details {
    struct sudo_cred cred;
    mode_t umask;
    int argc;
    int priority;
    int timeout;
    int closefrom;
    int flags;
    int execfd;
    int nfiles;
    struct preserved_fd_list preserved_fds;
    struct passwd *pw;
    const char *command;
    const char *runas_user;
    const char *cwd;
    const char *login_class;
    const char *chroot;
    const char *selinux_role;
    const char *selinux_type;
    const char *apparmor_profile;
    const char *utmp_user;
    const char *tty;
    char **argv;
    char **envp;
    struct sudo_event_base *evbase;
    char * const *info;
};

/* Status passed between parent and child via socketpair */
struct command_status {
#define CMD_INVALID     0
#define CMD_ERRNO       1
#define CMD_WSTATUS     2
#define CMD_SIGNO       3
#define CMD_PID         4
#define CMD_TTYWINCH    5
    int type;
    int val;
};

/* Garbage collector data types */
enum sudo_gc_types {
    GC_UNKNOWN,
    GC_VECTOR,
    GC_PTR
};

/* ===================================================================
 * Exec structures (from sudo_exec.h)
 * =================================================================== */

/* Values for ttymode */
#define TERM_COOKED     0
#define TERM_RAW        1

/* SI_USER helper (macOS always has SI_USER) */
#define USER_SIGNALED(_info) ((_info) != NULL && (_info)->si_code == SI_USER)

/* Closure passed to I/O event callbacks */
struct exec_closure {
    struct command_details *details;
    struct sudo_event_base *evbase;
    struct sudo_event *backchannel_event;
    struct sudo_event *fwdchannel_event;
    struct sudo_event *sigint_event;
    struct sudo_event *sigquit_event;
    struct sudo_event *sigtstp_event;
    struct sudo_event *sigterm_event;
    struct sudo_event *sighup_event;
    struct sudo_event *sigalrm_event;
    struct sudo_event *sigpipe_event;
    struct sudo_event *sigusr1_event;
    struct sudo_event *sigusr2_event;
    struct sudo_event *sigchld_event;
    struct sudo_event *sigcont_event;
    struct sudo_event *siginfo_event;
    struct sudo_event *sigwinch_event;
    struct command_status *cstat;
    void *intercept;
    pid_t sudo_pid;
    pid_t monitor_pid;
    pid_t cmnd_pid;
    pid_t ppgrp;
    short rows;
    short cols;
};

/* I/O buffer with associated read/write events and a logging action */
struct io_buffer;
typedef bool (*sudo_io_action_t)(const char *, unsigned int, struct io_buffer *);
struct io_buffer {
    SLIST_ENTRY(io_buffer) entries;
    struct exec_closure *ec;
    struct sudo_event *revent;
    struct sudo_event *wevent;
    sudo_io_action_t action;
    int len;    /* buffer length (how much produced) */
    int off;    /* write position (how much already consumed) */
    char buf[64 * 1024];
};
SLIST_HEAD(io_buffer_list, io_buffer);

/* Indices into io_fds[] when logging I/O */
#define SFD_STDIN       0
#define SFD_STDOUT      1
#define SFD_STDERR      2
#define SFD_LEADER      3
#define SFD_FOLLOWER    4
#define SFD_USERTTY     5

/* Evaluates to true if the event has /dev/tty as its fd */
#define USERTTY_EVENT(_ev)  (sudo_ev_get_fd((_ev)) == io_fds[SFD_USERTTY])

/* Special values for foreground/background continue */
#define SIGCONT_FG      -2
#define SIGCONT_BG      -3

/* Positions in saved_signals[] */
#define SAVED_SIGALRM    0
#define SAVED_SIGCHLD    1
#define SAVED_SIGCONT    2
#define SAVED_SIGHUP     3
#define SAVED_SIGINT     4
#define SAVED_SIGPIPE    5
#define SAVED_SIGQUIT    6
#define SAVED_SIGTERM    7
#define SAVED_SIGTSTP    8
#define SAVED_SIGTTIN    9
#define SAVED_SIGTTOU   10
#define SAVED_SIGUSR1   11
#define SAVED_SIGUSR2   12

/* Error codes for sesh */
#define SESH_SUCCESS        0
#define SESH_ERR_FAILURE    1
#define SESH_ERR_KILLED     2
#define SESH_ERR_INVALID    30
#define SESH_ERR_BAD_PATHS  31
#define SESH_ERR_NO_FILES   32
#define SESH_ERR_SOME_FILES 33

#define INTERCEPT_FD_MIN    64          /* minimum fd so shell won't close it */
#define MESSAGE_SIZE_MAX    2097152     /* 2MiB max intercept message size */

union sudo_token_un {
    unsigned char u8[16];
    unsigned int u32[4];
    unsigned long long u64[2];
};

#define sudo_token_isset(_t) ((_t).u64[0] || (_t).u64[1])

/* ===================================================================
 * Sudoers structures (from sudoers.h)
 * -- gid_list, group_list, sudo_user defined below in full section --
 * =================================================================== */

/* gid_list, group_list, sudo_user: full definitions in sudoers section below */

/* sudo_get_gidlist() type values */
#define ENTRY_TYPE_ANY          0x00
#define ENTRY_TYPE_QUERIED      0x01
#define ENTRY_TYPE_FRONTEND     0x02

/* sudo_user flag values */
#define RUNAS_USER_SPECIFIED    0x01
#define RUNAS_GROUP_SPECIFIED   0x02
#define CAN_INTERCEPT_SETID     0x04
#define HAVE_INTERCEPT_PTRACE   0x08
#define USER_INTERCEPT_SETID    0x10

/* Return values for sudoers_lookup() */
#define VALIDATE_ERROR          0x001
#define VALIDATE_SUCCESS        0x002
#define VALIDATE_FAILURE        0x004
#define FLAG_CHECK_USER         0x010
#define FLAG_NO_USER            0x020
#define FLAG_NO_HOST            0x040
#define FLAG_NO_CHECK           0x080
#define FLAG_NO_USER_INPUT      0x100
#define FLAG_BAD_PASSWORD       0x200

/* find_path()/set_cmnd() return values */
#define FOUND                   0
#define NOT_FOUND               1
#define NOT_FOUND_DOT           2
#define NOT_FOUND_ERROR         3
#define NOT_FOUND_PATH          4

/* sudoers_open_info */
struct sudoers_open_info {
    char * const *settings;
    char * const *user_info;
    char * const *plugin_args;
};

/* ===================================================================
 * Global variables
 * =================================================================== */

extern const char *list_user;
extern struct user_details user_details;
extern int sudo_debug_instance;
extern int tgetpass_flags;
extern struct io_buffer_list iobufs;
extern int ttymode;
extern int io_fds[6];

extern struct plugin_container policy_plugin;
extern struct plugin_container_list io_plugins;
extern struct plugin_container_list audit_plugins;
extern struct plugin_container_list approval_plugins;

/* ===================================================================
 * Function prototypes -- grouped by source file
 * =================================================================== */

/* ----- main.c / sudo.c ----- */
void cleanup(int gotsignal);
int policy_init_session(struct command_details *details);
int run_command(struct command_details *details);
int os_init_common(int argc, char *argv[], char *envp[]);
bool gc_add(enum sudo_gc_types type, void *v);
bool set_user_groups(struct command_details *details);
struct sudo_plugin_event *sudo_plugin_event_alloc(void);
bool audit_accept(const char *plugin_name, unsigned int plugin_type,
    char * const command_info[], char * const run_argv[],
    char * const run_envp[]);
bool audit_reject(const char *plugin_name, unsigned int plugin_type,
    const char *audit_msg, char * const command_info[]);
bool audit_error(const char *plugin_name, unsigned int plugin_type,
    const char *audit_msg, char * const command_info[]);
bool approval_check(char * const command_info[], char * const run_argv[],
    char * const run_envp[]);

/* ----- parse_args.c ----- */
int parse_args(int argc, char **argv, int *old_optind, int *nargc,
    char ***nargv, struct sudo_settings **settingsp, char ***env_addp);
_Noreturn void usage(void);

/* ----- tgetpass.c ----- */
char *tgetpass(const char *prompt, int timeout, int flags,
    struct sudo_conv_callback *callback);

/* ----- exec/exec.c ----- */
int sudo_execute(struct command_details *details, struct command_status *cstat);
void exec_cmnd(struct command_details *details, sigset_t *mask,
    int intercept_fd, int errfd);
void terminate_command(pid_t pid, bool use_pgrp);
bool sudo_terminated(struct command_status *cstat);
void free_exec_closure(struct exec_closure *ec);

/* ----- exec/exec_common.c ----- */
int sudo_execve(int fd, const char *path, char *const argv[],
    char *envp[], int intercept_fd, int flags);
char **disable_execute(char *envp[], const char *dso);
char **enable_monitor(char *envp[], const char *dso);

/* ----- exec/exec_intercept.c ----- */
void *intercept_setup(int fd, struct sudo_event_base *evbase,
    struct command_details *details);
void intercept_cleanup(void);

/* ----- exec/exec_iolog.c ----- */
bool log_ttyin(const char *buf, unsigned int n, struct io_buffer *iob);
bool log_stdin(const char *buf, unsigned int n, struct io_buffer *iob);
bool log_ttyout(const char *buf, unsigned int n, struct io_buffer *iob);
bool log_stdout(const char *buf, unsigned int n, struct io_buffer *iob);
bool log_stderr(const char *buf, unsigned int n, struct io_buffer *iob);
void log_suspend(struct exec_closure *ec, int signo);
void log_winchange(struct exec_closure *ec, unsigned int rows,
    unsigned int cols);
void io_buf_new(int rfd, int wfd,
    bool (*action)(const char *, unsigned int, struct io_buffer *),
    void (*read_cb)(int fd, int what, void *v),
    void (*write_cb)(int fd, int what, void *v),
    struct exec_closure *ec, struct io_buffer_list *head);
int safe_close(int fd);
void ev_free_by_fd(struct sudo_event_base *evbase, int fd);
void free_io_bufs(void);
void add_io_events(struct sudo_event_base *evbase);
void del_io_events(bool nonblocking);
void init_ttyblock(void);

/* ----- exec/exec_nopty.c ----- */
void exec_nopty(struct command_details *details, struct command_status *cstat);

/* ----- exec/exec_pty.c ----- */
bool exec_pty(struct command_details *details, struct command_status *cstat);
void pty_cleanup(void);
int pty_make_controlling(void);

/* ----- exec/exec_monitor.c ----- */
int exec_monitor(struct command_details *details, sigset_t *omask,
    bool foreground, int backchannel, int intercept_fd);

/* ----- exec/exec_preload.c ----- */
char **sudo_preload_dso(char *const envp[], const char *dso_file,
    int intercept_fd);
char **sudo_preload_dso_mmap(char *const envp[], const char *dso_file,
    int intercept_fd);

/* ----- exec/exec_ptrace.c ----- */
void exec_ptrace_fix_flags(struct command_details *details);
bool exec_ptrace_intercept_supported(void);
bool exec_ptrace_subcmds_supported(void);
bool exec_ptrace_stopped(pid_t pid, int status, void *intercept);
bool set_exec_filter(void);
int exec_ptrace_seize(pid_t child);

/* ----- exec/suspend_nopty.c ----- */
void suspend_sudo_nopty(struct exec_closure *ec, int signo,
    pid_t my_pid, pid_t my_pgrp, pid_t cmnd_pid);

/* ----- get_pty.c ----- */
bool get_pty(int *leader, int *follower, char *name, size_t namesz,
    uid_t uid);

/* ----- sudo_edit.c ----- */
int sudo_edit(struct command_details *details);

/* ----- hooks.c ----- */
int register_hook(struct sudo_hook *hook);
int deregister_hook(struct sudo_hook *hook);
int process_hooks_getenv(const char *name, char **val);
int process_hooks_setenv(const char *name, const char *value, int overwrite);
int process_hooks_putenv(char *string);
int process_hooks_unsetenv(const char *name);

/* ----- env_hooks.c ----- */
char *getenv_unhooked(const char *name);

/* ----- interfaces.c ----- */
int get_net_ifs(char **addrinfo);

/* ----- ttyname.c ----- */
char *get_process_ttyname(char *name, size_t namelen);

/* ----- signal.c ----- */
int sudo_sigaction(int signo, struct sigaction *sa, struct sigaction *osa);
void init_signals(void);
void restore_signals(void);
void save_signals(void);
bool signal_pending(int signo);

/* ----- preload.c ----- */
void preload_static_symbols(void);

/* ----- preserve_fds.c ----- */
int add_preserved_fd(struct preserved_fd_list *pfds, int fd);
void closefrom_except(int startfd, struct preserved_fd_list *pfds);
void parse_preserved_fds(struct preserved_fd_list *pfds, const char *fdstr);

/* ----- setpgrp_nobg.c ----- */
int tcsetpgrp_nobg(int fd, pid_t pgrp_id);

/* ----- limits.c ----- */
void disable_coredump(void);
void restore_limits(void);
void restore_nproc(void);
void set_policy_rlimits(void);
void unlimit_nproc(void);
void unlimit_sudo(void);
int serialize_rlimits(char **info, size_t info_max);
bool parse_policy_rlimit(const char *str);

/* ----- utmp.c ----- */
bool utmp_login(const char *from_line, const char *to_line, int ttyfd,
    const char *user);
bool utmp_logout(const char *line, int status);

/* ----- conversation.c / sudo_plugin_int ----- */
int sudo_conversation(int num_msgs, const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[], struct sudo_conv_callback *callback);
int sudo_conversation_1_7(int num_msgs,
    const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[]);
int sudo_conversation_printf(int msg_type, const char *fmt, ...);

/* ----- load_plugins.c ----- */
bool sudo_load_plugins(void);

/* ----- auth/pam.c ----- */
int sudo_pam_init(struct passwd *pw, sudo_conv_t conv);
int sudo_pam_verify(struct passwd *pw, const char *prompt, sudo_conv_t conv);
int sudo_pam_cleanup(struct passwd *pw, sudo_conv_t conv);
int sudo_pam_begin_session(struct passwd *pw);
int sudo_pam_end_session(struct passwd *pw);

/* ----- util/util.c error handling ----- */
void sudo_fatal(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void sudo_fatalx(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void sudo_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void sudo_warnx(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* ----- util/util.c string/parsing utilities ----- */
int sudo_strtobool(const char *str);
long long sudo_strtonum(const char *str, long long minval, long long maxval, const char **errstrp);
id_t sudo_strtoid(const char *str, const char **errstrp);
mode_t sudo_strtomode(const char *str, const char **errstrp);
char *sudo_new_key_val(const char *key, const char *val);
const char *sudo_strsplit(const char *str, const char *endstr, const char *sep, const char **last);
int sudo_parse_gids(const char *gidstr, const gid_t *basegid, gid_t **gidsp);
void sudo_get_ttysize(int *rows, int *cols);
char *sudo_gethostname(void);

/* ----- util/util.c conf ----- */
int sudo_conf_read(const char *path, int conf_types);
#define SUDO_CONF_ALL       0x00ff
#define SUDO_CONF_DEBUG     0x0001
#define SUDO_CONF_PLUGINS   0x0002
#define SUDO_CONF_SETTINGS  0x0004
#define SUDO_CONF_PATHS     0x0008

/* ----- util/event.c ----- */
struct sudo_event_base *sudo_ev_base_alloc(void);
void sudo_ev_base_free(struct sudo_event_base *base);
struct sudo_event *sudo_ev_alloc(int fd, int events, sudo_ev_callback_t callback, void *closure);
void sudo_ev_free(struct sudo_event *ev);
int sudo_ev_add(struct sudo_event_base *base, struct sudo_event *ev, const struct timespec *timeout, bool tohead);
int sudo_ev_del(struct sudo_event_base *base, struct sudo_event *ev);
int sudo_ev_dispatch(struct sudo_event_base *base);
int sudo_ev_loop(struct sudo_event_base *base, int flags);
void sudo_ev_loopbreak(struct sudo_event_base *base);
void sudo_ev_loopexit(struct sudo_event_base *base);
bool sudo_ev_got_break(struct sudo_event_base *base);
bool sudo_ev_got_exit(struct sudo_event_base *base);
int sudo_ev_get_fd(struct sudo_event *ev);

/* Event flags */
#define SUDO_EV_READ       0x02
#define SUDO_EV_WRITE      0x04
#define SUDO_EV_PERSIST     0x10
#define SUDO_EV_SIGNAL      0x20
#define SUDO_EV_SIGINFO     0x40

#define SUDO_EVQ_INSERTED   0x01
#define SUDO_EVQ_TIMEOUTS   0x02

/* Loop flags */
#define SUDO_EVLOOP_ONCE    0x01
#define SUDO_EVLOOP_NONBLOCK 0x02

/* ===================================================================
 * Sudoers plugin types (from parse.h, defaults.h, check.h, sudoers.h)
 * =================================================================== */

/* Red-black tree (opaque) */
struct rbtree;

/* Comment list */
struct sudoers_comment {
    STAILQ_ENTRY(sudoers_comment) entries;
    char *str;
};
STAILQ_HEAD(comment_list, sudoers_comment);

/* Forward declare member and member_list before defaults_binding uses it */
struct member {
    TAILQ_ENTRY(member) entries;
    char *name;
    short type;
    short negated;
};
TAILQ_HEAD(member_list, member);

/* Default binding (uses member_list) */
struct defaults_binding {
    TAILQ_ENTRY(defaults_binding) entries;
    struct member_list members;
    unsigned int refcnt;
};

/* Defaults entry */
struct defaults {
    TAILQ_ENTRY(defaults) entries;
    char *var;
    char *val;
    struct defaults_binding *binding;
    char *file;
    short type;
    char op;
    char error;
    int line;
    int column;
};
TAILQ_HEAD(defaults_list, defaults);

/* Command digest */
struct command_digest {
    TAILQ_ENTRY(command_digest) entries;
    unsigned int digest_type;
    char *digest_str;
};
TAILQ_HEAD(command_digest_list, command_digest);

/* (member and member_list declared above, before defaults_binding) */

/* sudo_command embedded in member->name for command members */
struct sudo_command {
    char *cmnd;
    char *args;
    struct command_digest_list digests;
};

/* Command tag */
struct cmndtag {
    signed int follow: 3;
    signed int intercept: 3;
    signed int log_input: 3;
    signed int log_output: 3;
    signed int noexec: 3;
    signed int nopasswd: 3;
    signed int send_mail: 3;
    signed int setenv: 3;
};

/* Command options */
struct command_options {
    time_t notbefore;
    time_t notafter;
    int timeout;
    char *runcwd;
    char *runchroot;
};

/* Cmndspec */
struct cmndspec {
    TAILQ_ENTRY(cmndspec) entries;
    struct member_list *runasuserlist;
    struct member_list *runasgrouplist;
    struct member *cmnd;
    struct cmndtag tags;
    int timeout;
    time_t notbefore;
    time_t notafter;
    char *runcwd;
    char *runchroot;
};
TAILQ_HEAD(cmndspec_list, cmndspec);

/* Privilege */
struct privilege {
    TAILQ_ENTRY(privilege) entries;
    char *ldap_role;
    struct member_list hostlist;
    struct cmndspec_list cmndlist;
    struct defaults_list defaults;
};
TAILQ_HEAD(privilege_list, privilege);

/* Userspec */
struct userspec {
    TAILQ_ENTRY(userspec) entries;
    struct member_list users;
    struct privilege_list privileges;
    struct comment_list comments;
    int line;
    int column;
    char *file;
};
TAILQ_HEAD(userspec_list, userspec);

/* Parse tree */
struct sudoers_parse_tree {
    TAILQ_ENTRY(sudoers_parse_tree) entries;
    struct userspec_list userspecs;
    struct defaults_list defaults;
    struct rbtree *aliases;
    char *shost, *lhost;
};
TAILQ_HEAD(sudoers_parse_tree_list, sudoers_parse_tree);

/* Constants */
#define UNSPEC  -1
#define DENY     0
#define ALLOW    1
#define IMPLIED  2

/* --- Defaults system (defaults.h) --- */

enum def_tuple {
    never, once, always, any, all, digest_only,
    global, ppid, tty, kernel, sudo_val, json_val, dso, trace_val
};

struct def_values {
    const char *sval;
    enum def_tuple nval;
};

struct list_member {
    SLIST_ENTRY(list_member) entries;
    char *value;
};
SLIST_HEAD(list_members, list_member);

union sudo_defs_val {
    int flag;
    int ival;
    unsigned int uival;
    enum def_tuple tuple;
    char *str;
    mode_t mode;
    struct timespec tspec;
    struct list_members list;
};

struct sudo_defs_types {
    const char *name;
    int type;
    const char *desc;
    struct def_values *values;
    bool (*callback)(const char *file, int line, int column,
        const union sudo_defs_val *, int op);
    union sudo_defs_val sd_un;
};

/* Defaults type flags */
#define T_INT       0x001
#define T_UINT      0x002
#define T_STR       0x003
#define T_FLAG      0x004
#define T_MODE      0x005
#define T_LIST      0x006
#define T_LOGFAC    0x007
#define T_LOGPRI    0x008
#define T_TUPLE     0x009
#define T_TIMESPEC  0x010
#define T_TIMEOUT   0x011
#define T_RLIMIT    0x012
#define T_MASK      0x0FF
#define T_BOOL      0x100
#define T_PATH      0x200
#define T_CHPATH    0x400
#define T_SPACE     0x800

#define SETDEF_GENERIC  0x01
#define SETDEF_HOST     0x02
#define SETDEF_USER     0x04
#define SETDEF_RUNAS    0x08
#define SETDEF_CMND     0x10
#define SETDEF_ALL      (SETDEF_GENERIC|SETDEF_HOST|SETDEF_USER|SETDEF_RUNAS|SETDEF_CMND)

/* --- Timestamp types (check.h) --- */

#define TS_CURRENT      0
#define TS_OLD          1
#define TS_MISSING      2
#define TS_ERROR        3
#define TS_FATAL        4
#define TS_VERSION      2
#define TS_GLOBAL       0x01
#define TS_TTY          0x02
#define TS_PPID         0x03
#define TS_LOCKEXCL     0x04
#define TS_DISABLED     0x01
#define TS_ANYUID       0x02

struct timestamp_entry {
    unsigned short version;
    unsigned short size;
    unsigned short type;
    unsigned short flags;
    uid_t auth_uid;
    pid_t sid;
    struct timespec start_time;
    struct timespec ts;
    union {
        dev_t ttydev;
        pid_t ppid;
    } u;
};

/* --- Permission levels (sudoers.h) --- */

#define PERM_INITIAL    0x00
#define PERM_ROOT       0x01
#define PERM_USER       0x02
#define PERM_FULL_USER  0x03
#define PERM_SUDOERS    0x04
#define PERM_RUNAS      0x05
#define PERM_TIMESTAMP  0x06
#define PERM_IOLOG      0x07

/* --- sudo_user global and accessor macros --- */

struct sudo_user {
    struct timespec submit_time;
    struct passwd *pw;
    struct passwd *_runas_pw;
    struct group *_runas_gr;
    struct stat *cmnd_stat;
    char *cwd;
    char *name;
    char *runas_user;
    char *runas_group;
    char *path;
    char *tty;
    char *ttypath;
    char *host;
    char *shost;
    char *runhost;
    char *srunhost;
    char *runchroot;
    char *runcwd;
    char *prompt;
    char *cmnd;
    char *cmnd_args;
    char *cmnd_base;
    char *cmnd_list;
    char *cmnd_safe;
    char *cmnd_saved;
    char *class_name;
    char *krb5_ccname;
    struct gid_list *gid_list;
    char * const *env_vars;
    char *iolog_file;
    char *iolog_path;
    gid_t *gids;
    int execfd;
    int ngids;
    int closefrom;
    int lines;
    int cols;
    int flags;
    int max_groups;
    int timeout;
    mode_t umask;
    uid_t uid;
    uid_t gid;
    pid_t sid;
    pid_t tcpgid;
    char uuid_str[37];
};

extern struct sudo_user sudo_user;
extern struct passwd *list_pw;
extern sudo_conv_t sudo_conv;
extern sudo_printf_t sudo_printf;
extern uid_t timestamp_uid;
extern gid_t timestamp_gid;

#define user_name       (sudo_user.name)
#define user_uid        (sudo_user.uid)
#define user_gid        (sudo_user.gid)
#define user_sid        (sudo_user.sid)
#define user_tcpgid     (sudo_user.tcpgid)
#define user_umask      (sudo_user.umask)
#define user_passwd     (sudo_user.pw->pw_passwd)
#define user_dir        (sudo_user.pw->pw_dir)
#define user_gids       (sudo_user.gids)
#define user_ngids      (sudo_user.ngids)
#define user_gid_list   (sudo_user.gid_list)
#define user_tty        (sudo_user.tty)
#define user_ttypath    (sudo_user.ttypath)
#define user_cwd        (sudo_user.cwd)
#define user_cmnd       (sudo_user.cmnd)
#define user_args       (sudo_user.cmnd_args)
#define user_base       (sudo_user.cmnd_base)
#define user_stat       (sudo_user.cmnd_stat)
#define user_path       (sudo_user.path)
#define user_prompt     (sudo_user.prompt)
#define user_host       (sudo_user.host)
#define user_shost      (sudo_user.shost)
#define user_runhost    (sudo_user.runhost)
#define user_srunhost   (sudo_user.srunhost)
#define user_ccname     (sudo_user.krb5_ccname)
#define list_cmnd       (sudo_user.cmnd_list)
#define safe_cmnd       (sudo_user.cmnd_safe)
#define saved_cmnd      (sudo_user.cmnd_saved)
#define cmnd_fd         (sudo_user.execfd)
/* login_class macro removed — conflicts with command_details.login_class field.
 * Use sudo_user.class_name directly instead. */
#define runas_pw        (sudo_user._runas_pw)
#define runas_gr        (sudo_user._runas_gr)
#define user_closefrom  (sudo_user.closefrom)
#define user_timeout    (sudo_user.timeout)
#define user_runchroot  (sudo_user.runchroot)
#define user_runcwd     (sudo_user.runcwd)

/* Logger typedef */
typedef int (*sudoers_logger_t)(int argc, char *const argv[], int pwflag,
    char *env_add[], bool verbose, void *closure);

/* set_perms / restore_perms */
bool set_perms(int perm);
bool restore_perms(void);

/* sudoers utility functions */
void sudo_gidlist_addref(struct gid_list *gidlist);
void sudo_gidlist_delref(struct gid_list *gidlist);
void sudo_pw_addref(struct passwd *pw);
void sudo_pw_delref(struct passwd *pw);
void sudo_gr_addref(struct group *gr);
void sudo_gr_delref(struct group *gr);

/* Timespec comparison */
#define sudo_timespeccmp(a, b, op) \
    (((a)->tv_sec == (b)->tv_sec) ? \
     ((a)->tv_nsec op (b)->tv_nsec) : \
     ((a)->tv_sec op (b)->tv_sec))

/* LDAP paths (stubs) */
#define _PATH_LDAP_CONF     "/etc/ldap.conf"
#define _PATH_LDAP_SECRET   "/etc/ldap.secret"

/* --- Alias / red-black tree types (alias.c, redblack.c) --- */

struct rbnode {
    struct rbnode *left, *right, *parent;
    void *data;
    int color;
};

struct alias {
    char *name;
    unsigned short type;
    bool used;
    int line;
    int column;
    char *file;
    struct member_list members;
};

/* HLTQ_TO_TAILQ — convert a singly-linked list to a TAILQ (simplified) */
#define HLTQ_TO_TAILQ(hd, first, field) do { \
    TAILQ_INIT((hd)); \
    if ((first) != NULL) { \
        TAILQ_INSERT_HEAD((hd), (first), field); \
    } \
} while (0)

/* HLTQ_FOREACH — iterate a list; simplified to TAILQ_FOREACH */
#define HLTQ_FOREACH(var, head, field) TAILQ_FOREACH(var, head, field)

/* alloc_aliases */
struct rbtree *alloc_aliases(void);

/* RB tree helpers */
int rbisempty(struct rbtree *tree);
void rbapply(struct rbtree *tree, int (*func)(void *, void *), void *cookie, int order);
#define inorder 0

/* Grammar token constants (from gram.h) */
#define COMMAND         258
#define ALIAS           259
#define WORD            264
#define DEFAULTS        268
#define DEFAULTS_HOST   269
#define DEFAULTS_USER   270
#define DEFAULTS_RUNAS  271
#define DEFAULTS_CMND   272
#define ALL             289
#define HOSTALIAS       290
#define CMNDALIAS       291
#define USERALIAS       292
#define RUNASALIAS      293

/* free_members helper */
void free_members(struct member_list *members);

/* Sudoers lexer globals */
extern const char *sudoers;
extern int sudolineno;
extern int sudoerschar;

/* Parse tree functions */
void init_parse_tree(struct sudoers_parse_tree *tree, const char *shost,
    const char *lhost);
void free_parse_tree(struct sudoers_parse_tree *tree);
void free_userspecs(struct userspec_list *usl);
void free_defaults(struct defaults_list *dl);
void free_aliases(struct rbtree *aliases);

/* --- Additional def_* defaults accessors --- */
#define def_log_allowed             (sudo_defs_table[13].sd_un.flag)
#define def_log_denied              (sudo_defs_table[14].sd_un.flag)
#define def_sudoedit_checkdir       (sudo_defs_table[15].sd_un.flag)
#define def_pam_setcred             (sudo_defs_table[16].sd_un.flag)
#define def_pam_session             (sudo_defs_table[17].sd_un.flag)
#define def_pam_acct_mgmt           (sudo_defs_table[18].sd_un.flag)
#define def_use_netgroups           (sudo_defs_table[19].sd_un.flag)
#define def_pam_ruser               (sudo_defs_table[20].sd_un.flag)
#define def_log_passwords           (sudo_defs_table[21].sd_un.flag)
#define def_runas_default           (sudo_defs_table[22].sd_un.str)
#define def_editor                  (sudo_defs_table[23].sd_un.str)
#define def_lecture_status_dir      (sudo_defs_table[24].sd_un.str)
#define def_admin_flag              (sudo_defs_table[25].sd_un.str)
#define def_mail_always             (sudo_defs_table[26].sd_un.flag)
#define def_timestamp_type          (sudo_defs_table[27].sd_un.tuple)

/* Logging functions */
#define SLOG_NO_LOG     0x00
bool log_denial(int status, bool inform_user);
bool log_failure(int status, int flags);
bool log_auth_failure(int status, unsigned int tries);
struct eventlog;
bool log_allowed(struct eventlog *evlog);

/* mtim_get helper for stat */
#define mtim_get(sb) ((sb)->st_mtimespec)

/* Lock types */
#define SUDO_LOCK       1
#define SUDO_TLOCK      2
#define SUDO_UNLOCK     4
bool sudo_lock_file(int fd, int type);
bool sudo_lock_region(int fd, int type, off_t len);

/* timespec math */
#define sudo_timespecsub(a, b, res) do { \
    (res)->tv_sec = (a)->tv_sec - (b)->tv_sec; \
    (res)->tv_nsec = (a)->tv_nsec - (b)->tv_nsec; \
    if ((res)->tv_nsec < 0) { (res)->tv_sec--; (res)->tv_nsec += 1000000000L; } \
} while (0)

/* sudo log format enum val */
#define sudo_logfmt json_val

/* Red-black tree operations (stubs/externs) */
struct rbnode *rbfind(struct rbtree *tree, void *key);
int rbinsert(struct rbtree *tree, void *data, struct rbnode **node);
void *rbdelete(struct rbtree *tree, struct rbnode *node);
struct rbtree *rbcreate(int (*compar)(const void *, const void *));
void rbdestroy(struct rbtree *tree, void (*destroy)(void *));

/* --- Missing sudoers globals --- */

extern uid_t sudoers_uid;
extern gid_t sudoers_gid;
extern mode_t sudoers_mode;

/* --- Missing utility functions --- */

static inline bool
sudo_goodpath(const char *path, const char *runchroot, struct stat *sbp)
{
    struct stat sb_local;
    if (sbp == NULL) sbp = &sb_local;
    (void)runchroot; /* simplified — no chroot path resolution */
    if (stat(path, sbp) != 0) return false;
    return S_ISREG(sbp->st_mode) && (sbp->st_mode & 0111);
}

static inline const char *
sudo_basename(const char *path)
{
    const char *cp = strrchr(path, '/');
    return cp ? cp + 1 : path;
}

/* Secure path return values */
#define SUDO_PATH_SECURE        0
#define SUDO_PATH_MISSING       -1
#define SUDO_PATH_BAD_TYPE      -2
#define SUDO_PATH_WRONG_OWNER   -3
#define SUDO_PATH_WORLD_WRITABLE -4
#define SUDO_PATH_GROUP_WRITABLE -5

/* Logging flags */
#define SLOG_SYSLOG     0x01
#define SLOG_FILE       0x02
#define SLOG_BOTH       0x03
#define SLOG_SEND_MAIL  0x04

/* sudo_rcstr functions */
char *sudo_rcstr_alloc(size_t len);
char *sudo_rcstr_dup(const char *src);
char *sudo_rcstr_addref(const char *s);
void sudo_rcstr_delref(const char *s);

/* Time helpers */
int sudo_gettime_real(struct timespec *ts);
int sudo_gettime_mono(struct timespec *ts);
int sudo_gettime_awake(struct timespec *ts);
#define sudo_timespecisset(ts) ((ts)->tv_sec || (ts)->tv_nsec)

/* open_parent_dir / secure_open */
int sudo_open_parent_dir(const char *path, uid_t uid, gid_t gid, mode_t mode, bool quiet);
int sudo_secure_open_dir(const char *path, uid_t uid, gid_t gid, struct stat *sb, int *error);
int sudo_secure_open_file(const char *path, uid_t uid, gid_t gid, struct stat *sb, int *error);

/* Process start time */
int get_starttime(pid_t pid, struct timespec *ts);
int get_boottime(struct timespec *ts);

/* Logging helpers */
void log_warning(int flags, const char *fmt, ...);

/* sudo_vwarnx_nodebug */
void sudo_vwarnx_nodebug(const char *fmt, va_list ap);

/* def_* variables — these are indices into a global defaults array.
 * In the real build they're generated by def_data.h.
 * Here we declare them as externs. */
extern struct sudo_defs_types sudo_defs_table[];

/* Early default indices (from def_data.h) */
#define I_IGNORE_UNKNOWN_DEFAULTS  0
#define I_FQDN                     1
#define I_MATCH_GROUP_BY_GID       2
#define I_GROUP_PLUGIN             3
#define I_RUNAS_DEFAULT            4
#define I_SUDOERS_LOCALE           5

/* Accessors for common defaults values */
#define def_authenticate           (sudo_defs_table[6].sd_un.flag)
#define def_root_sudo              (sudo_defs_table[7].sd_un.flag)
#define def_set_logname            (sudo_defs_table[8].sd_un.flag)
#define def_env_reset              (sudo_defs_table[9].sd_un.flag)
#define def_path_info              (sudo_defs_table[10].sd_un.flag)
#define def_ignore_unknown_defaults (sudo_defs_table[I_IGNORE_UNKNOWN_DEFAULTS].sd_un.flag)
#define def_timestamp_timeout      (sudo_defs_table[11].sd_un.tspec)
#define def_timestampdir           (sudo_defs_table[12].sd_un.str)

/* early_default struct */
struct early_default {
    short idx;
    short run_callback;
    short line;
    short column;
    char *file;
};

/* --- gid_list / group_list (sudoers.h) --- */

struct gid_list {
    int ngids;
    gid_t *gids;
};

struct group_list {
    int ngroups;
    char **groups;
};

/* --- eventlog stub (eventlog.h) --- */

struct eventlog {
    struct timespec submit_time;
    struct timespec run_time;
    char *command;
    char *cwd;
    char *runuser;
    char *rungroup;
    char *submituser;
    char *submithost;
    char *ttyname;
    char *runchroot;
    char *runcwd;
    char *source;
    char *uuid_str;
    char **argv;
    char **envp;
    char **env_add;
    int lines;
    int columns;
};

/* --- cache_item (pwutil.h) --- */

struct cache_item {
    unsigned int refcnt;
    enum { CACHE_TYPE_PW, CACHE_TYPE_GR, CACHE_TYPE_GIDLIST, CACHE_TYPE_GRLIST } type;
    union {
        struct passwd *pw;
        struct group *gr;
        struct gid_list *gidlist;
        struct group_list *grlist;
    } d;
};

/* --- pwutil backend typedefs --- */

typedef struct cache_item *(*sudo_make_pwitem_t)(uid_t uid, const char *name);
typedef struct cache_item *(*sudo_make_gritem_t)(gid_t gid, const char *name);
typedef struct cache_item *(*sudo_make_gidlist_item_t)(const struct passwd *pw,
    char * const *unused, unsigned int type);
typedef struct cache_item *(*sudo_make_grlist_item_t)(const struct passwd *pw,
    char * const *unused);

/* Default make_*item stubs */
static inline struct cache_item *
sudo_make_pwitem(uid_t uid, const char *name)
{
    (void)uid; (void)name;
    return NULL;
}
static inline struct cache_item *
sudo_make_gritem(gid_t gid, const char *name)
{
    (void)gid; (void)name;
    return NULL;
}
static inline struct cache_item *
sudo_make_gidlist_item(const struct passwd *pw, char * const *unused, unsigned int type)
{
    (void)pw; (void)unused; (void)type;
    return NULL;
}
static inline struct cache_item *
sudo_make_grlist_item(const struct passwd *pw, char * const *unused)
{
    (void)pw; (void)unused;
    return NULL;
}

/* --- Additional def_* accessors (missing from earlier block) --- */

#define def_mail_no_user            (sudo_defs_table[28].sd_un.flag)
#define def_mail_no_host            (sudo_defs_table[29].sd_un.flag)
#define def_mail_no_perms           (sudo_defs_table[30].sd_un.flag)
#define def_mail_badpass            (sudo_defs_table[31].sd_un.flag)

/* --- Eventlog flags --- */

#define EVLOG_MAIL          0x01
#define EVLOG_MAIL_ONLY     0x02

/* --- Mode flag for intercepted policy --- */

#define MODE_POLICY_INTERCEPTED 0x02000000

/* --- Sudoers locale constants --- */

#define SUDOERS_LOCALE_SUDOERS  0
#define SUDOERS_LOCALE_USER     1

/* --- Global sudo_mode variable --- */

extern int sudo_mode;

/* --- NewArgv global --- */

extern int NewArgc;
extern char **NewArgv;

#endif /* MYSUDO_H */
