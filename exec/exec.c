/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2009-2023 Todd C. Miller <Todd.Miller@sudo.ws>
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
 */

/*
 * Consolidated execution dispatcher for mysudo (macOS only).
 * Merges: exec.c, exec_common.c, signal.c, get_pty.c
 *
 * Provides:
 *   - sudo_execute()        main dispatch (pty vs nopty vs direct)
 *   - exec_cmnd()           fork/exec the command
 *   - sudo_execve()         execve wrapper with ENOEXEC fallback
 *   - terminate_command()    escalating kill sequence
 *   - disable_execute()     LD_PRELOAD noexec wrapper
 *   - get_pty()             PTY allocation via openpty(3)
 *   - Signal save/restore   init_signals(), save_signals(), restore_signals()
 *   - sudo_sigaction()      sigaction wrapper that tracks restore flags
 *   - signal_pending()      check for pending caught signals
 *   - free_exec_closure()   cleanup exec closure resources
 */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

/* macOS: openpty lives in <util.h> */
#include <util.h>

/* login_cap.h not available on macOS — stub login class support */
typedef void *login_cap_t;
#define LOGIN_SETENV    0
#define LOGIN_SETGROUP  0
#define LOGIN_SETLOGIN  0
#define LOGIN_SETPRIORITY 0
#define LOGIN_SETRESOURCES 0
#define LOGIN_SETUMASK  0
#define LOGIN_SETUSER   0
#define LOGIN_SETPATH   0
static inline login_cap_t *login_getclass(const char *c) { (void)c; return NULL; }
static inline int setusercontext(login_cap_t *l, struct passwd *p, uid_t u, unsigned int f)
    { (void)l; (void)p; (void)u; (void)f; return 0; }
#define LOGIN_SETALL (LOGIN_SETENV|LOGIN_SETGROUP|LOGIN_SETLOGIN|LOGIN_SETPRIORITY|LOGIN_SETRESOURCES|LOGIN_SETUMASK|LOGIN_SETUSER|LOGIN_SETPATH)
static inline void login_close(login_cap_t *l) { (void)l; }

/* Missing function stubs for consolidated build */
#define sudo_debug_execve(a, b, c, d)   do { } while (0)
static inline const char *sudo_conf_noexec_path(void) { return "/usr/libexec/sudo/sudo_noexec.dylib"; }
static inline const char *sudo_conf_intercept_path(void) { return "/usr/libexec/sudo/sudo_intercept.dylib"; }

/* macOS doesn't have setresuid — use seteuid + setuid */
static inline int setresuid(uid_t r, uid_t e, uid_t s) {
    (void)s;
    if (e != (uid_t)-1 && seteuid(e) == -1) return -1;
    if (r != (uid_t)-1 && setuid(r) == -1) return -1;
    return 0;
}
#define fexecve(fd, argv, envp)  execve("/dev/fd/" #fd, argv, envp)
static inline int sudo_debug_get_fds(void **p) { if (p) *p = NULL; return -1; }
#define sudo_isset(set, n)  0
/* sudo_fatal_callback_register, sudo_debug_fork, sudo_term_copy provided by header/util */

#include "../include/sudo.h"

/* ======================================================================
 * Signal save/restore subsystem  (from signal.c)
 * ====================================================================== */

/*
 * Table of signals whose handlers we save at startup and optionally
 * restore before execve().  The 'restore' flag is set when we change
 * a handler and need to put the original back before running the command.
 */
static struct signal_state {
    int signo;
    int restore;
    struct sigaction sa;
} saved_signals[] = {
    { SIGALRM },       /* SAVED_SIGALRM */
    { SIGCHLD },       /* SAVED_SIGCHLD */
    { SIGCONT },       /* SAVED_SIGCONT */
    { SIGHUP },        /* SAVED_SIGHUP  */
    { SIGINT },        /* SAVED_SIGINT  */
    { SIGPIPE },       /* SAVED_SIGPIPE */
    { SIGQUIT },       /* SAVED_SIGQUIT */
    { SIGTERM },       /* SAVED_SIGTERM */
    { SIGTSTP },       /* SAVED_SIGTSTP */
    { SIGTTIN },       /* SAVED_SIGTTIN */
    { SIGTTOU },       /* SAVED_SIGTTOU */
    { SIGUSR1 },       /* SAVED_SIGUSR1 */
    { SIGUSR2 },       /* SAVED_SIGUSR2 */
    { -1 }
};

/*
 * Pending signals array -- set by sudo_handler(), checked by
 * signal_pending() and sudo_terminated().
 */
static sig_atomic_t pending_signals[NSIG];

/*
 * Simple signal handler that just marks a signal as pending.
 */
static void
sudo_handler(int signo)
{
    pending_signals[signo] = 1;
}

/*
 * Return true if signal signo is pending.
 */
bool
signal_pending(int signo)
{
    return pending_signals[signo] == 1;
}

/*
 * Save signal handler state so it can be restored before exec.
 */
void
save_signals(void)
{
    struct signal_state *ss;
    debug_decl(save_signals, SUDO_DEBUG_MAIN);

    for (ss = saved_signals; ss->signo != -1; ss++) {
        if (sigaction(ss->signo, NULL, &ss->sa) != 0)
            sudo_warn(U_("unable to save handler for signal %d"), ss->signo);
    }

    debug_return;
}

/*
 * Restore signal handlers to initial state for exec.
 */
void
restore_signals(void)
{
    struct signal_state *ss;
    debug_decl(restore_signals, SUDO_DEBUG_MAIN);

    for (ss = saved_signals; ss->signo != -1; ss++) {
        if (ss->restore) {
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "restoring handler for signal %d: %s", ss->signo,
                ss->sa.sa_handler == SIG_IGN ? "SIG_IGN" :
                ss->sa.sa_handler == SIG_DFL ? "SIG_DFL" : "???");
            if (sigaction(ss->signo, &ss->sa, NULL) != 0) {
                sudo_warn(U_("unable to restore handler for signal %d"),
                    ss->signo);
            }
        }
    }

    debug_return;
}

/*
 * Trap tty-generated (and other) signals so we can't be killed before
 * calling the policy close function.  The signal pipe will be drained
 * in sudo_execute() before running the command and new handlers will
 * be installed in the parent.
 */
void
init_signals(void)
{
    struct sigaction sa;
    struct signal_state *ss;
    debug_decl(init_signals, SUDO_DEBUG_MAIN);

    memset(&sa, 0, sizeof(sa));
    sigfillset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sa.sa_handler = sudo_handler;

    for (ss = saved_signals; ss->signo > 0; ss++) {
        switch (ss->signo) {
        case SIGCONT:
        case SIGPIPE:
        case SIGTTIN:
        case SIGTTOU:
            /* Don't install these until exec time. */
            break;
        case SIGCHLD:
            /* Sudo needs to be able to catch SIGCHLD. */
            if (ss->sa.sa_handler == SIG_IGN) {
                sudo_debug_printf(SUDO_DEBUG_INFO,
                    "will restore signal %d on exec", SIGCHLD);
                ss->restore = true;
            }
            if (sigaction(SIGCHLD, &sa, NULL) != 0) {
                sudo_warn(U_("unable to set handler for signal %d"),
                    SIGCHLD);
            }
            break;
        default:
            if (ss->sa.sa_handler != SIG_IGN) {
                if (sigaction(ss->signo, &sa, NULL) != 0) {
                    sudo_warn(U_("unable to set handler for signal %d"),
                        ss->signo);
                }
            }
            break;
        }
    }
    /* Ignore SIGPIPE until exec. */
    if (saved_signals[SAVED_SIGPIPE].sa.sa_handler != SIG_IGN) {
        sudo_debug_printf(SUDO_DEBUG_INFO,
            "will restore signal %d on exec", SIGPIPE);
        saved_signals[SAVED_SIGPIPE].restore = true;
        sa.sa_handler = SIG_IGN;
        if (sigaction(SIGPIPE, &sa, NULL) != 0)
            sudo_warn(U_("unable to set handler for signal %d"), SIGPIPE);
    }

    debug_return;
}

/*
 * Like sigaction() but sets restore flag in saved_signals[]
 * if needed.
 */
int
sudo_sigaction(int signo, struct sigaction *sa, struct sigaction *osa)
{
    struct signal_state *ss;
    int ret;
    debug_decl(sudo_sigaction, SUDO_DEBUG_MAIN);

    for (ss = saved_signals; ss->signo > 0; ss++) {
        if (ss->signo == signo) {
            /* If signal was or now is ignored, restore old handler on exec. */
            if (ss->sa.sa_handler == SIG_IGN || sa->sa_handler == SIG_IGN) {
                sudo_debug_printf(SUDO_DEBUG_INFO,
                    "will restore signal %d on exec", signo);
                ss->restore = true;
            }
            break;
        }
    }
    ret = sigaction(signo, sa, osa);

    debug_return_int(ret);
}

/* ======================================================================
 * PTY allocation  (from get_pty.c -- macOS openpty path)
 * ====================================================================== */

/*
 * Allocate a pty using openpty(3).
 * Sets leader/follower fds and copies the pty name.
 * Chowns the pty to ttyuid.
 */
bool
get_pty(int *leader, int *follower, char *name, size_t namesz, uid_t ttyuid)
{
    struct group *gr;
    gid_t ttygid = (gid_t)-1;
    bool ret = false;
    debug_decl(get_pty, SUDO_DEBUG_PTY);

    if ((gr = getgrnam("tty")) != NULL)
        ttygid = gr->gr_gid;

    if (openpty(leader, follower, name, NULL, NULL) == 0) {
        if (chown(name, ttyuid, ttygid) == 0)
            ret = true;
    }

    debug_return_bool(ret);
}

/* ======================================================================
 * exec_common: disable_execute(), sudo_execve()  (from exec_common.c)
 * ====================================================================== */

/*
 * Disable execution of child processes in the command we are about
 * to run.  On macOS we use DYLD_INSERT_LIBRARIES (RTLD_PRELOAD_VAR).
 */
char **
disable_execute(char *envp[], const char *dso)
{
    debug_decl(disable_execute, SUDO_DEBUG_UTIL);

#ifdef RTLD_PRELOAD_VAR
    if (dso != NULL)
        envp = sudo_preload_dso(envp, dso, -1);
#endif

    debug_return_ptr(envp);
}

/*
 * Trap execution of child processes in the command we are about to run.
 * Uses DYLD_INSERT_LIBRARIES to perform a policy check on child commands.
 */
static char **
enable_intercept(char *envp[], const char *dso, int intercept_fd)
{
    debug_decl(enable_intercept, SUDO_DEBUG_UTIL);

    if (dso != NULL) {
#ifdef RTLD_PRELOAD_VAR
        if (intercept_fd == -1)
            sudo_fatalx("%s: no intercept fd", __func__);
        envp = sudo_preload_dso(envp, dso, intercept_fd);
#else
        /* Intercept not supported, envp unchanged. */
        if (intercept_fd != -1)
            close(intercept_fd);
#endif
    }

    debug_return_ptr(envp);
}

/*
 * Like execve(2) but falls back to running through /bin/sh
 * ala execvp(3) if we get ENOEXEC.
 */
int
sudo_execve(int fd, const char *path, char *const argv[], char *envp[],
    int intercept_fd, int flags)
{
    debug_decl(sudo_execve, SUDO_DEBUG_UTIL);

    sudo_debug_execve(SUDO_DEBUG_INFO, path, argv, envp);

    /* Modify the environment as needed to trap execve(). */
    if (ISSET(flags, CD_NOEXEC))
        envp = disable_execute(envp, sudo_conf_noexec_path());
    if (ISSET(flags, CD_INTERCEPT|CD_LOG_SUBCMDS)) {
        if (!ISSET(flags, CD_USE_PTRACE)) {
            envp = enable_intercept(envp, sudo_conf_intercept_path(),
                intercept_fd);
        }
    }

    /* Try fexecve first if we have a valid fd. */
    if (fd != -1)
        fexecve(fd, argv, envp);
    else
        execve(path, argv, envp);

    if (fd == -1 && errno == ENOEXEC) {
        int argc;
        const char **nargv;

        for (argc = 0; argv[argc] != NULL; argc++)
            continue;
        nargv = reallocarray(NULL, argc + 2, sizeof(char *));
        if (nargv != NULL) {
            nargv[0] = "sh";
            nargv[1] = path;
            memcpy(nargv + 2, argv + 1, argc * sizeof(char *));
            execve(_PATH_SUDO_BSHELL, (char **)nargv, envp);
            free(nargv);
        }
    }
    debug_return_int(-1);
}

/* ======================================================================
 * Exec setup and dispatch  (from exec.c)
 * ====================================================================== */

/*
 * Close file descriptors >= closefrom, preserving those in the
 * preserved_fds list, debug fds, and the error/intercept pipes.
 */
static void
close_fds(struct command_details *details, int errfd, int intercept_fd)
{
    int fd, maxfd;
    unsigned char *debug_fds;
    debug_decl(close_fds, SUDO_DEBUG_EXEC);

    if (details->closefrom < 0)
        debug_return;

    /* Preserve debug fds and error pipe as needed. */
    maxfd = sudo_debug_get_fds(&debug_fds);
    for (fd = 0; fd <= maxfd; fd++) {
        if (sudo_isset(debug_fds, fd))
            add_preserved_fd(&details->preserved_fds, fd);
    }
    if (errfd != -1)
        add_preserved_fd(&details->preserved_fds, errfd);
    if (intercept_fd != -1)
        add_preserved_fd(&details->preserved_fds, intercept_fd);

    /* Close all fds except those explicitly preserved. */
    closefrom_except(details->closefrom, &details->preserved_fds);

    debug_return;
}

/*
 * Setup the execution environment immediately prior to the call to execve().
 * Group setup is performed by policy_init_session(), called earlier.
 * Returns true on success and false on failure.
 */
static bool
exec_setup(struct command_details *details, int intercept_fd, int errfd)
{
    bool ret = false;
    debug_decl(exec_setup, SUDO_DEBUG_EXEC);

    if (details->pw != NULL) {
        /* macOS login capabilities */
        if (details->login_class) {
            int flags;
            login_cap_t *lc;

            /*
             * We only use setusercontext() to set the nice value, rlimits
             * and umask unless this is a login shell (sudo -i).
             */
            lc = login_getclass((char *)details->login_class);
            if (!lc) {
                sudo_warnx(U_("unknown login class %s"), details->login_class);
                errno = ENOENT;
                goto done;
            }
            if (ISSET(details->flags, CD_LOGIN_SHELL)) {
                /* Set everything except user, group and login name. */
                flags = LOGIN_SETALL;
                CLR(flags, LOGIN_SETGROUP|LOGIN_SETLOGIN|LOGIN_SETUSER|LOGIN_SETENV|LOGIN_SETPATH);
            } else {
                flags = LOGIN_SETRESOURCES|LOGIN_SETPRIORITY|LOGIN_SETUMASK;
            }
            if (setusercontext(lc, details->pw, details->pw->pw_uid, flags)) {
                sudo_warn("%s", U_("unable to set user context"));
                if (details->pw->pw_uid != ROOT_UID)
                    goto done;
            }
        }
    }

    if (ISSET(details->flags, CD_SET_GROUPS)) {
        /* set_user_groups() prints error message on failure. */
        if (!set_user_groups(details))
            goto done;
    }

    if (ISSET(details->flags, CD_SET_PRIORITY)) {
        if (setpriority(PRIO_PROCESS, 0, details->priority) != 0) {
            sudo_warn("%s", U_("unable to set process priority"));
            goto done;
        }
    }

    /* Policy may override umask in PAM or login.conf. */
    if (ISSET(details->flags, CD_OVERRIDE_UMASK))
        (void)umask(details->umask);

    /* Apply resource limits specified by the policy, if any. */
    set_policy_rlimits();

    /* Close fds before chroot (need /dev) or uid change. */
    close_fds(details, errfd, intercept_fd);

    if (details->chroot) {
        if (chroot(details->chroot) != 0 || chdir("/") != 0) {
            sudo_warn(U_("unable to change root to %s"), details->chroot);
            goto done;
        }
    }

    /*
     * Unlimit the number of processes since macOS's setuid() will
     * return EAGAIN if RLIMIT_NPROC would be exceeded by the uid switch.
     */
    unlimit_nproc();

    if (setresuid(details->cred.uid, details->cred.euid, details->cred.euid) != 0) {
        sudo_warn(U_("unable to change to runas uid (%u, %u)"),
            (unsigned int)details->cred.uid, (unsigned int)details->cred.euid);
        goto done;
    }

    /* Restore previous value of RLIMIT_NPROC. */
    restore_nproc();

    /*
     * Only change cwd if we have chroot()ed or the policy modules
     * specifies a different cwd.  Must be done after uid change.
     */
    if (details->cwd != NULL) {
        if (details->chroot != NULL || user_details.cwd == NULL ||
            strcmp(details->cwd, user_details.cwd) != 0) {
            /* Note: cwd is relative to the new root, if any. */
            if (chdir(details->cwd) == -1) {
                sudo_warn(U_("unable to change directory to %s"),
                    details->cwd);
                if (!ISSET(details->flags, CD_CWD_OPTIONAL))
                    goto done;
                if (details->chroot != NULL)
                    sudo_warnx(U_("starting from %s"), "/");
            }
        }
    }

    ret = true;

done:
    debug_return_bool(ret);
}

/*
 * Setup the execution environment and execute the command.
 * If the exec fails, cstat is filled in with the value of errno.
 */
void
exec_cmnd(struct command_details *details, sigset_t *mask,
    int intercept_fd, int errfd)
{
    debug_decl(exec_cmnd, SUDO_DEBUG_EXEC);

    if (mask != NULL)
        sigprocmask(SIG_SETMASK, mask, NULL);
    restore_signals();
    if (exec_setup(details, intercept_fd, errfd) == true) {
        /* headed for execve() */
        sudo_execve(details->execfd, details->command, details->argv,
            details->envp, intercept_fd, details->flags);
    }
    sudo_debug_printf(SUDO_DEBUG_ERROR, "unable to exec %s: %s",
        details->command, strerror(errno));
    debug_return;
}

/*
 * Check for caught signals sent to sudo before command execution.
 * Also suspends the process if SIGTSTP was caught.
 * Returns true if we should terminate, else false.
 */
bool
sudo_terminated(struct command_status *cstat)
{
    int signo;
    bool sigtstp = false;
    debug_decl(sudo_terminated, SUDO_DEBUG_EXEC);

    for (signo = 0; signo < NSIG; signo++) {
        if (signal_pending(signo)) {
            switch (signo) {
            case SIGCHLD:
                /* Ignore. */
                break;
            case SIGTSTP:
                /* Suspend below if not terminated. */
                sigtstp = true;
                break;
            default:
                /* Terminal signal, do not exec command. */
                cstat->type = CMD_WSTATUS;
                cstat->val = signo + 128;
                debug_return_bool(true);
                break;
            }
        }
    }
    if (sigtstp) {
        struct sigaction sa;
        sigset_t set, oset;

        /* Send SIGTSTP to ourselves, unblocking it if needed. */
        memset(&sa, 0, sizeof(sa));
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        sa.sa_handler = SIG_DFL;
        if (sudo_sigaction(SIGTSTP, &sa, NULL) != 0)
            sudo_warn(U_("unable to set handler for signal %d"), SIGTSTP);
        sigemptyset(&set);
        sigaddset(&set, SIGTSTP);
        sigprocmask(SIG_UNBLOCK, &set, &oset);
        if (kill(getpid(), SIGTSTP) != 0)
            sudo_warn("kill(%d, SIGTSTP)", (int)getpid());
        sigprocmask(SIG_SETMASK, &oset, NULL);
        /* No need to restore old SIGTSTP handler. */
    }
    debug_return_bool(false);
}

/*
 * Check whether we need a pty -- if CD_USE_PTY is set or any
 * I/O plugin wants tty logging.
 */
static bool
sudo_needs_pty(struct command_details *details)
{
    struct plugin_container *plugin;

    if (ISSET(details->flags, CD_USE_PTY))
        return true;

    TAILQ_FOREACH(plugin, &io_plugins, entries) {
        if (plugin->u.io->log_ttyin != NULL ||
            plugin->u.io->log_ttyout != NULL)
            return true;
    }
    return false;
}

/*
 * If we are not running the command in a pty, we were not invoked as
 * sudoedit, there is no command timeout and there is no close function,
 * sudo can exec the command directly (and not wait).
 */
static bool
direct_exec_allowed(struct command_details *details)
{
    struct plugin_container *plugin;
    debug_decl(direct_exec_allowed, SUDO_DEBUG_EXEC);

    /* Assumes sudo_needs_pty() was already checked. */
    if (ISSET(details->flags, CD_SET_TIMEOUT|CD_SUDOEDIT) ||
            policy_plugin.u.policy->close != NULL)
        debug_return_bool(false);

    TAILQ_FOREACH(plugin, &audit_plugins, entries) {
        if (plugin->u.audit->close != NULL)
            debug_return_bool(false);
    }

    debug_return_bool(true);
}

/*
 * Execute a command, potentially in a pty with I/O logging, and
 * wait for it to finish.
 *
 * This is a little bit tricky due to how POSIX job control works and
 * the fact that we have two different controlling terminals to deal with.
 */
int
sudo_execute(struct command_details *details, struct command_status *cstat)
{
    debug_decl(sudo_execute, SUDO_DEBUG_EXEC);

    /* If running in background mode, fork and exit. */
    if (ISSET(details->flags, CD_BACKGROUND)) {
        switch (sudo_debug_fork()) {
        case -1:
            cstat->type = CMD_ERRNO;
            cstat->val = errno;
            debug_return_int(-1);
        case 0:
            /* child continues without controlling terminal */
            (void)setpgid(0, 0);
            break;
        default:
            /* parent exits (but does not flush buffers) */
            sudo_debug_exit_int(__func__, __FILE__, __LINE__,
                sudo_debug_subsys, 0);
            _exit(EXIT_SUCCESS);
        }
    }

    /*
     * Restore resource limits before running.
     * We must do this *before* calling the PAM session module.
     */
    restore_limits();

    /*
     * Run the command in a new pty if there is an I/O plugin or the policy
     * has requested a pty.  If /dev/tty is unavailable and no I/O plugin
     * is configured, this returns false and we run the command without a pty.
     */
    if (sudo_needs_pty(details)) {
        if (exec_pty(details, cstat))
            goto done;
    }

    /*
     * If we are not running the command in a pty, we may be able to
     * exec directly, depending on the plugins used.
     */
    if (direct_exec_allowed(details)) {
        if (!sudo_terminated(cstat)) {
            exec_cmnd(details, NULL, -1, -1);
            cstat->type = CMD_ERRNO;
            cstat->val = errno;
        }
        goto done;
    }

    /*
     * Run the command in the existing tty (if any) and wait for it to finish.
     */
    exec_nopty(details, cstat);

done:
    /* The caller will run any plugin close functions. */
    debug_return_int(cstat->type == CMD_ERRNO ? -1 : 0);
}

/*
 * Kill command with increasing urgency.
 */
void
terminate_command(pid_t pid, bool use_pgrp)
{
    debug_decl(terminate_command, SUDO_DEBUG_EXEC);

    /* Avoid killing more than a single process or process group. */
    if (pid <= 0)
        debug_return;

    /*
     * Note that SIGCHLD will interrupt the sleep()
     */
    if (use_pgrp) {
        sudo_debug_printf(SUDO_DEBUG_INFO, "killpg %d SIGHUP", (int)pid);
        killpg(pid, SIGHUP);
        sudo_debug_printf(SUDO_DEBUG_INFO, "killpg %d SIGTERM", (int)pid);
        killpg(pid, SIGTERM);
        sleep(2);
        sudo_debug_printf(SUDO_DEBUG_INFO, "killpg %d SIGKILL", (int)pid);
        killpg(pid, SIGKILL);
    } else {
        sudo_debug_printf(SUDO_DEBUG_INFO, "kill %d SIGHUP", (int)pid);
        kill(pid, SIGHUP);
        sudo_debug_printf(SUDO_DEBUG_INFO, "kill %d SIGTERM", (int)pid);
        kill(pid, SIGTERM);
        sleep(2);
        sudo_debug_printf(SUDO_DEBUG_INFO, "kill %d SIGKILL", (int)pid);
        kill(pid, SIGKILL);
    }

    debug_return;
}

/*
 * Free the dynamically-allocated contents of the exec closure.
 */
void
free_exec_closure(struct exec_closure *ec)
{
    debug_decl(free_exec_closure, SUDO_DEBUG_EXEC);

    /* Free any remaining intercept resources. */
    intercept_cleanup();

    sudo_ev_base_free(ec->evbase);
    sudo_ev_free(ec->backchannel_event);
    sudo_ev_free(ec->fwdchannel_event);
    sudo_ev_free(ec->sigint_event);
    sudo_ev_free(ec->sigquit_event);
    sudo_ev_free(ec->sigtstp_event);
    sudo_ev_free(ec->sigterm_event);
    sudo_ev_free(ec->sighup_event);
    sudo_ev_free(ec->sigalrm_event);
    sudo_ev_free(ec->sigpipe_event);
    sudo_ev_free(ec->sigusr1_event);
    sudo_ev_free(ec->sigusr2_event);
    sudo_ev_free(ec->sigchld_event);
    sudo_ev_free(ec->sigcont_event);
    sudo_ev_free(ec->siginfo_event);
    sudo_ev_free(ec->sigwinch_event);

    debug_return;
}
