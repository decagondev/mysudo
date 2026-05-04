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
 * No-PTY mode execution + monitor process for mysudo (macOS only).
 * Merges: exec_nopty.c, exec_monitor.c, suspend_nopty.c
 *
 * Provides:
 *   - exec_nopty()           pipe-based execution without a PTY
 *   - exec_monitor()         monitor process (PTY mode child)
 *   - suspend_sudo_nopty()   suspend/resume in no-PTY mode
 *   - Signal callbacks for no-PTY mode
 *   - I/O buffer read/write callbacks for no-PTY mode
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ioctl.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <termios.h>

#include "../include/sudo.h"

/* ======================================================================
 * suspend_sudo_nopty  (from suspend_nopty.c)
 * ====================================================================== */

/*
 * Suspend sudo when the command is suspended in no-PTY mode.
 * Saves/restores the controlling terminal's process group so shells
 * like pdksh can resume properly.
 */
void
suspend_sudo_nopty(struct exec_closure *ec, int signo, pid_t my_pid,
    pid_t my_pgrp, pid_t cmnd_pid)
{
    struct sigaction sa, osa;
    pid_t saved_pgrp = -1;
    int fd;
    debug_decl(suspend_sudo_nopty, SUDO_DEBUG_EXEC);

    /*
     * Save the controlling terminal's process group so we can restore
     * it after we resume, if needed.  Most well-behaved shells change
     * the pgrp back to its original value before suspending so we must
     * not try to restore in that case, lest we race with the command
     * upon resume, potentially stopping sudo with SIGTTOU while the
     * command continues to run.
     */
    fd = open(_PATH_TTY, O_RDWR);
    if (fd != -1) {
        saved_pgrp = tcgetpgrp(fd);
        if (saved_pgrp == -1) {
            close(fd);
            fd = -1;
        }
    }

    if (saved_pgrp != -1) {
        /*
         * Command was stopped trying to access the controlling
         * terminal.  If the command has a different pgrp and we
         * own the controlling terminal, give it to the command's
         * pgrp and let it continue.
         */
        if (signo == SIGTTOU || signo == SIGTTIN) {
            if (saved_pgrp == my_pgrp) {
                pid_t cmnd_pgrp = getpgid(cmnd_pid);
                if (cmnd_pgrp != my_pgrp) {
                    if (tcsetpgrp_nobg(fd, cmnd_pgrp) == 0) {
                        if (killpg(cmnd_pgrp, SIGCONT) != 0)
                            sudo_warn("kill(%d, SIGCONT)", (int)cmnd_pgrp);
                        close(fd);
                        debug_return;
                    }
                }
            }
        }
    }

    /* Log the suspend event. */
    log_suspend(ec, signo);

    if (signo == SIGTSTP) {
        memset(&sa, 0, sizeof(sa));
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        sa.sa_handler = SIG_DFL;
        if (sudo_sigaction(SIGTSTP, &sa, &osa) != 0)
            sudo_warn(U_("unable to set handler for signal %d"), SIGTSTP);
    }
    if (kill(my_pid, signo) != 0)
        sudo_warn("kill(%d, %d)", (int)my_pid, signo);
    if (signo == SIGTSTP) {
        if (sudo_sigaction(SIGTSTP, &osa, NULL) != 0)
            sudo_warn(U_("unable to restore handler for signal %d"), SIGTSTP);
    }

    /* Log the resume event. */
    log_suspend(ec, SIGCONT);

    if (saved_pgrp != -1) {
        /*
         * On resume, restore foreground process group, if different.
         * Otherwise, we cannot resume some shells (pdksh).
         *
         * It is possible that we are no longer the foreground process,
         * use tcsetpgrp_nobg() to prevent sudo from receiving SIGTTOU.
         */
        if (saved_pgrp != my_pgrp)
            tcsetpgrp_nobg(fd, saved_pgrp);
        close(fd);
    }

    debug_return;
}

/* ======================================================================
 * No-PTY mode: callbacks and helpers
 * ====================================================================== */

static void handle_sigchld_nopty(struct exec_closure *ec);

/*
 * Handle window size change events (no-PTY mode).
 */
static void
handle_sigwinch(struct exec_closure *ec, int fd)
{
    struct winsize wsize;
    debug_decl(handle_sigwinch, SUDO_DEBUG_EXEC);

    if (fd != -1 && ioctl(fd, TIOCGWINSZ, &wsize) == 0) {
        if (wsize.ws_row != ec->rows || wsize.ws_col != ec->cols) {
            /* Log window change event. */
            log_winchange(ec, wsize.ws_row, wsize.ws_col);

            /* Update rows/cols. */
            ec->rows = wsize.ws_row;
            ec->cols = wsize.ws_col;
        }
    }
}

/*
 * Error pipe callback -- read errno from child or EOF when command executes.
 * Note: this is basically the same as mon_errpipe_cb() in the monitor.
 */
static void
errpipe_cb(int fd, int what, void *v)
{
    struct exec_closure *ec = v;
    ssize_t nread;
    int errval;
    debug_decl(errpipe_cb, SUDO_DEBUG_EXEC);

    /*
     * Read errno from child or EOF when command is executed.
     * Note that the error pipe is *blocking*.
     */
    nread = read(fd, &errval, sizeof(errval));
    switch (nread) {
    case -1:
        if (errno != EAGAIN && errno != EINTR) {
            if (ec->cstat->val == CMD_INVALID) {
                ec->cstat->type = CMD_ERRNO;
                ec->cstat->val = errno;
            }
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: failed to read error pipe", __func__);
            sudo_ev_loopbreak(ec->evbase);
        }
        break;
    default:
        if (nread == 0) {
            /* The error pipe closes when the command is executed. */
            sudo_debug_printf(SUDO_DEBUG_INFO, "EOF on error pipe");
        } else {
            /* Errno value when child is unable to execute command. */
            sudo_debug_printf(SUDO_DEBUG_INFO, "errno from child: %s",
                strerror(errval));
            ec->cstat->type = CMD_ERRNO;
            ec->cstat->val = errval;
        }
        sudo_ev_del(ec->evbase, ec->backchannel_event);
        close(fd);
        break;
    }
    debug_return;
}

/*
 * Signal callback for no-PTY mode.
 */
static void
signal_cb_nopty(int signo, int what, void *v)
{
    struct sudo_ev_siginfo_container *sc = v;
    struct exec_closure *ec = sc->closure;
    char signame[SIG2STR_MAX];
    pid_t si_pgrp;
    debug_decl(signal_cb_nopty, SUDO_DEBUG_EXEC);

    if (ec->cmnd_pid == -1)
        debug_return;

    if (sig2str(signo, signame) == -1)
        (void)snprintf(signame, sizeof(signame), "%d", signo);
    sudo_debug_printf(SUDO_DEBUG_DIAG,
        "%s: evbase %p, command: %d, signo %s(%d), cstat %p",
        __func__, ec->evbase, (int)ec->cmnd_pid, signame, signo, ec->cstat);

    switch (signo) {
    case SIGCHLD:
        handle_sigchld_nopty(ec);
        if (ec->cmnd_pid == -1) {
            /* Command exited or was killed, exit event loop. */
            sudo_ev_loopexit(ec->evbase);
        }
        debug_return;
    case SIGWINCH:
        handle_sigwinch(ec, io_fds[SFD_USERTTY]);
        FALLTHROUGH;
#ifdef SIGINFO
    case SIGINFO:
#endif
    case SIGINT:
    case SIGQUIT:
    case SIGTSTP:
        /*
         * Only forward user-generated signals not sent by a process other than
         * the command itself or a member of the command's process group (but
         * only when either sudo or the command is the process group leader).
         * Signals sent by the kernel may include SIGTSTP when the user presses
         * ^Z.  Curses programs often trap ^Z and send SIGTSTP to their own
         * process group, so we don't want to send an extra SIGTSTP.
         */
        if (!USER_SIGNALED(sc->siginfo))
            debug_return;
        if (sc->siginfo->si_pid != 0) {
            if (sc->siginfo->si_pid == ec->cmnd_pid)
                debug_return;
            si_pgrp = getpgid(sc->siginfo->si_pid);
            if (si_pgrp != -1) {
                if (si_pgrp == ec->cmnd_pid || si_pgrp == ec->sudo_pid)
                    debug_return;
            }
        }
        break;
    default:
        /*
         * Do not forward signals sent by the command itself or a member of the
         * command's process group (but only when either sudo or the command is
         * the process group leader).  We don't want the command to indirectly
         * kill itself.
         */
        if (USER_SIGNALED(sc->siginfo) && sc->siginfo->si_pid != 0) {
            if (sc->siginfo->si_pid == ec->cmnd_pid)
                debug_return;
            si_pgrp = getpgid(sc->siginfo->si_pid);
            if (si_pgrp != -1) {
                if (si_pgrp == ec->cmnd_pid || si_pgrp == ec->sudo_pid)
                    debug_return;
            }
        }
        break;
    }

    /* Send signal to command. */
    if (signo == SIGALRM) {
        terminate_command(ec->cmnd_pid, false);
    } else if (kill(ec->cmnd_pid, signo) != 0) {
        sudo_warn("kill(%d, SIG%s)", (int)ec->cmnd_pid, signame);
    }

    debug_return;
}

/* ======================================================================
 * I/O buffer callbacks for no-PTY mode  (simpler than PTY versions)
 * ====================================================================== */

/*
 * Read an iobuf that is ready (no-PTY mode -- no SIGTTIN handling needed).
 */
static void
read_callback(int fd, int what, void *v)
{
    struct io_buffer *iob = v;
    struct sudo_event_base *evbase = sudo_ev_get_base(iob->revent);
    ssize_t n;
    debug_decl(read_callback, SUDO_DEBUG_EXEC);

    n = read(fd, iob->buf + iob->len, sizeof(iob->buf) - iob->len);
    switch (n) {
    case -1:
        if (errno == EAGAIN || errno == EINTR) {
            /* Not an error, retry later. */
            break;
        }
        /* Treat read error as fatal and close the fd. */
        sudo_debug_printf(SUDO_DEBUG_ERROR,
            "error reading fd %d: %s", fd, strerror(errno));
        FALLTHROUGH;
    case 0:
        /* got EOF */
        if (n == 0) {
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "read EOF from fd %d", fd);
        }
        safe_close(fd);
        ev_free_by_fd(evbase, fd);
        /* If writer already consumed the buffer, close it too. */
        if (iob->wevent != NULL && iob->off == iob->len) {
            safe_close(sudo_ev_get_fd(iob->wevent));
            ev_free_by_fd(evbase, sudo_ev_get_fd(iob->wevent));
            iob->off = iob->len = 0;
        }
        break;
    default:
        sudo_debug_printf(SUDO_DEBUG_INFO,
            "read %zd bytes from fd %d", n, fd);
        if (!iob->action(iob->buf + iob->len, n, iob)) {
            terminate_command(iob->ec->cmnd_pid, false);
            iob->ec->cmnd_pid = -1;
        }
        iob->len += n;
        /* Disable reader if buffer is full. */
        if (iob->len == sizeof(iob->buf))
            sudo_ev_del(evbase, iob->revent);
        /* Enable writer now that there is new data in the buffer. */
        if (iob->wevent != NULL) {
            if (sudo_ev_add(evbase, iob->wevent, NULL, false) == -1)
                sudo_fatal("%s", U_("unable to add event to queue"));
        }
        break;
    }

    debug_return;
}

/*
 * Write an iobuf that is ready (no-PTY mode).
 */
static void
write_callback(int fd, int what, void *v)
{
    struct io_buffer *iob = v;
    struct sudo_event_base *evbase = sudo_ev_get_base(iob->wevent);
    ssize_t n;
    debug_decl(write_callback, SUDO_DEBUG_EXEC);

    n = write(fd, iob->buf + iob->off, iob->len - iob->off);
    if (n == -1) {
        switch (errno) {
        case EPIPE:
        case EBADF:
            /* other end of pipe closed */
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "unable to write %d bytes to fd %d",
                iob->len - iob->off, fd);
            /* Close reader if there is one. */
            if (iob->revent != NULL) {
                safe_close(sudo_ev_get_fd(iob->revent));
                ev_free_by_fd(evbase, sudo_ev_get_fd(iob->revent));
            }
            safe_close(fd);
            ev_free_by_fd(evbase, fd);
            break;
        case EINTR:
        case EAGAIN:
            /* Not an error, retry later. */
            break;
        default:
            iob->ec->cstat->type = CMD_ERRNO;
            iob->ec->cstat->val = errno;
            sudo_debug_printf(SUDO_DEBUG_ERROR,
                "error writing fd %d: %s", fd, strerror(errno));
            sudo_ev_loopbreak(evbase);
            break;
        }
    } else {
        sudo_debug_printf(SUDO_DEBUG_INFO,
            "wrote %zd bytes to fd %d", n, fd);
        iob->off += n;
        /* Disable writer and reset the buffer if fully consumed. */
        if (iob->off == iob->len) {
            iob->off = iob->len = 0;
            sudo_ev_del(evbase, iob->wevent);
            /* Forward the EOF from reader to writer. */
            if (iob->revent == NULL) {
                safe_close(fd);
                ev_free_by_fd(evbase, fd);
            }
        }
        /* Enable reader if buffer is not full. */
        if (iob->revent != NULL && iob->len != sizeof(iob->buf)) {
            if (sudo_ev_add(evbase, iob->revent, NULL, false) == -1)
                sudo_fatal("%s", U_("unable to add event to queue"));
        }
    }

    debug_return;
}

/* ======================================================================
 * fill_exec_closure for no-PTY mode
 * ====================================================================== */

/*
 * Fill in the exec closure and setup initial exec events for no-PTY mode.
 * Allocates events for the signal pipe and error pipe.
 */
static void
fill_exec_closure_nopty(struct exec_closure *ec,
    struct command_status *cstat, struct command_details *details, int errfd)
{
    debug_decl(fill_exec_closure_nopty, SUDO_DEBUG_EXEC);

    /* Fill in the non-event part of the closure. */
    ec->sudo_pid = getpid();
    ec->ppgrp = getpgrp();
    ec->cstat = cstat;
    ec->details = details;
    ec->rows = user_details.ts_rows;
    ec->cols = user_details.ts_cols;

    /* Setup event base and events. */
    ec->evbase = details->evbase;
    details->evbase = NULL;

    /* Event for command status via errfd. */
    ec->backchannel_event = sudo_ev_alloc(errfd,
        SUDO_EV_READ|SUDO_EV_PERSIST, errpipe_cb, ec);
    if (ec->backchannel_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->backchannel_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));
    sudo_debug_printf(SUDO_DEBUG_INFO, "error pipe fd %d\n", errfd);

    /* Events for local signals. */
    ec->sigint_event = sudo_ev_alloc(SIGINT,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigint_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigint_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigquit_event = sudo_ev_alloc(SIGQUIT,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigquit_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigquit_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigtstp_event = sudo_ev_alloc(SIGTSTP,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigtstp_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigtstp_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigterm_event = sudo_ev_alloc(SIGTERM,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigterm_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigterm_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sighup_event = sudo_ev_alloc(SIGHUP,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sighup_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sighup_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigalrm_event = sudo_ev_alloc(SIGALRM,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigalrm_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigalrm_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigpipe_event = sudo_ev_alloc(SIGPIPE,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigpipe_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigpipe_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigusr1_event = sudo_ev_alloc(SIGUSR1,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigusr1_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigusr1_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigusr2_event = sudo_ev_alloc(SIGUSR2,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigusr2_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigusr2_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigchld_event = sudo_ev_alloc(SIGCHLD,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigchld_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigchld_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    ec->sigcont_event = sudo_ev_alloc(SIGCONT,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigcont_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigcont_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

#ifdef SIGINFO
    ec->siginfo_event = sudo_ev_alloc(SIGINFO,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->siginfo_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->siginfo_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));
#endif

    ec->sigwinch_event = sudo_ev_alloc(SIGWINCH,
        SUDO_EV_SIGINFO, signal_cb_nopty, ec);
    if (ec->sigwinch_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(ec->evbase, ec->sigwinch_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    /* Set the default event base. */
    sudo_ev_base_setdef(ec->evbase);

    debug_return;
}

/* ======================================================================
 * Pipe interposition for I/O logging (no-PTY mode)
 * ====================================================================== */

/*
 * If std{in,out,err} are not connected to a terminal, interpose
 * ourselves using a pipe.  Fills in io_pipe[][].
 */
static void
interpose_pipes(struct exec_closure *ec, int io_pipe[3][2])
{
    bool interpose[3] = { false, false, false };
    struct plugin_container *plugin;
    bool want_winch = false;
    debug_decl(interpose_pipes, SUDO_DEBUG_EXEC);

    /*
     * Determine whether any of std{in,out,err} or window size changes
     * should be logged.
     */
    TAILQ_FOREACH(plugin, &io_plugins, entries) {
        if (plugin->u.io->log_stdin)
            interpose[STDIN_FILENO] = true;
        if (plugin->u.io->log_stdout)
            interpose[STDOUT_FILENO] = true;
        if (plugin->u.io->log_stderr)
            interpose[STDERR_FILENO] = true;
        if (plugin->u.io->version >= SUDO_API_MKVERSION(1, 12)) {
            if (plugin->u.io->change_winsize)
                want_winch = true;
        }
    }

    /*
     * If stdin, stdout or stderr is not a tty and logging is enabled,
     * use a pipe to interpose ourselves.
     */
    if (interpose[STDIN_FILENO]) {
        if (!isatty(STDIN_FILENO)) {
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "stdin not a tty, creating a pipe");
            if (pipe2(io_pipe[STDIN_FILENO], O_CLOEXEC) != 0)
                sudo_fatal("%s", U_("unable to create pipe"));
            io_buf_new(STDIN_FILENO, io_pipe[STDIN_FILENO][1],
                log_stdin, read_callback, write_callback, ec, &iobufs);
        }
    }
    if (interpose[STDOUT_FILENO]) {
        if (!isatty(STDOUT_FILENO)) {
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "stdout not a tty, creating a pipe");
            if (pipe2(io_pipe[STDOUT_FILENO], O_CLOEXEC) != 0)
                sudo_fatal("%s", U_("unable to create pipe"));
            io_buf_new(io_pipe[STDOUT_FILENO][0], STDOUT_FILENO,
                log_stdout, read_callback, write_callback, ec, &iobufs);
        }
    }
    if (interpose[STDERR_FILENO]) {
        if (!isatty(STDERR_FILENO)) {
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "stderr not a tty, creating a pipe");
            if (pipe2(io_pipe[STDERR_FILENO], O_CLOEXEC) != 0)
                sudo_fatal("%s", U_("unable to create pipe"));
            io_buf_new(io_pipe[STDERR_FILENO][0], STDERR_FILENO,
                log_stderr, read_callback, write_callback, ec, &iobufs);
        }
    }
    if (want_winch) {
        /* Need /dev/tty for SIGWINCH handling. */
        io_fds[SFD_USERTTY] = open(_PATH_TTY, O_RDWR);
    }
}

/* ======================================================================
 * handle_sigchld_nopty
 * ====================================================================== */

/*
 * Wait for command status after receiving SIGCHLD.
 * If the command exits, fill in cstat and stop the event loop.
 * If the command stops, save the tty pgrp, suspend sudo, then restore
 * the tty pgrp when sudo resumes.
 */
static void
handle_sigchld_nopty(struct exec_closure *ec)
{
    pid_t pid;
    int status;
    char signame[SIG2STR_MAX];
    debug_decl(handle_sigchld_nopty, SUDO_DEBUG_EXEC);

    /* There may be multiple children in intercept mode. */
    for (;;) {
        do {
            pid = waitpid(-1, &status, WUNTRACED|WNOHANG);
        } while (pid == -1 && errno == EINTR);
        switch (pid) {
        case -1:
            if (errno != ECHILD) {
                sudo_warn(U_("%s: %s"), __func__, "waitpid");
                debug_return;
            }
            FALLTHROUGH;
        case 0:
            /* Nothing left to wait for. */
            debug_return;
        }

        if (WIFSTOPPED(status)) {
            const int signo = WSTOPSIG(status);

            if (sig2str(signo, signame) == -1)
                (void)snprintf(signame, sizeof(signame), "%d", signo);
            sudo_debug_printf(SUDO_DEBUG_INFO,
                "%s: process %d stopped, SIG%s", __func__, (int)pid, signame);

            /* If the main command is suspended, suspend sudo too. */
            if (pid == ec->cmnd_pid) {
                suspend_sudo_nopty(ec, signo, ec->sudo_pid, ec->ppgrp,
                    ec->cmnd_pid);
            }
        } else {
            if (WIFSIGNALED(status)) {
                if (sig2str(WTERMSIG(status), signame) == -1) {
                    (void)snprintf(signame, sizeof(signame), "%d",
                        WTERMSIG(status));
                }
                sudo_debug_printf(SUDO_DEBUG_INFO,
                    "%s: process %d killed, SIG%s", __func__,
                    (int)pid, signame);
            } else if (WIFEXITED(status)) {
                sudo_debug_printf(SUDO_DEBUG_INFO,
                    "%s: process %d exited: %d", __func__,
                    (int)pid, WEXITSTATUS(status));
            } else {
                sudo_debug_printf(SUDO_DEBUG_WARN,
                    "%s: unexpected wait status 0x%x for process %d",
                    __func__, status, (int)pid);
            }

            /* Only store exit status of the main command. */
            if (pid != ec->cmnd_pid)
                continue;

            /* Don't overwrite execve() failure with command exit status. */
            if (ec->cstat->type == CMD_INVALID) {
                ec->cstat->type = CMD_WSTATUS;
                ec->cstat->val = status;
            } else {
                sudo_debug_printf(SUDO_DEBUG_WARN,
                    "%s: not overwriting command status %d,%d with %d,%d",
                    __func__, ec->cstat->type, ec->cstat->val,
                    CMD_WSTATUS, status);
            }
            ec->cmnd_pid = -1;
        }
    }
}

/* ======================================================================
 * exec_nopty -- main no-PTY mode entry point
 * ====================================================================== */

/*
 * Execute a command and wait for it to finish (no PTY).
 */
void
exec_nopty(struct command_details *details, struct command_status *cstat)
{
    int io_pipe[3][2] = { { -1, -1 }, { -1, -1 }, { -1, -1 } };
    int errpipe[2], intercept_sv[2] = { -1, -1 };
    struct exec_closure ec = { 0 };
    sigset_t set, oset;
    debug_decl(exec_nopty, SUDO_DEBUG_EXEC);

    /*
     * The policy plugin's session init must be run before we fork
     * or certain pam modules won't be able to track their state.
     */
    if (policy_init_session(details) != true)
        sudo_fatalx("%s", U_("policy plugin failed session initialization"));

    /*
     * We use a pipe to get errno if execve(2) fails in the child.
     */
    if (pipe2(errpipe, O_CLOEXEC) != 0)
        sudo_fatal("%s", U_("unable to create pipe"));

    if (ISSET(details->flags, CD_INTERCEPT|CD_LOG_SUBCMDS)) {
        if (!ISSET(details->flags, CD_USE_PTRACE)) {
            /*
             * Allocate a socketpair for communicating with sudo_intercept.so.
             * This must be inherited across exec, hence no FD_CLOEXEC.
             */
            if (socketpair(PF_UNIX, SOCK_STREAM, 0, intercept_sv) == -1)
                sudo_fatal("%s", U_("unable to create sockets"));
        }
    }

    /* Interpose std{in,out,err} with pipes if logging I/O. */
    interpose_pipes(&ec, io_pipe);

    /*
     * Block signals until we have our handlers setup in the parent so
     * we don't miss SIGCHLD if the command exits immediately.
     */
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, &oset);

    /* Check for early termination or suspend signals before we fork. */
    if (sudo_terminated(cstat)) {
        sigprocmask(SIG_SETMASK, &oset, NULL);
        debug_return;
    }

    ec.cmnd_pid = sudo_debug_fork();
    switch (ec.cmnd_pid) {
    case -1:
        sudo_fatal("%s", U_("unable to fork"));
        break;
    case 0:
        /* child */
        close(errpipe[0]);
        if (intercept_sv[0] != -1)
            close(intercept_sv[0]);
        /* Replace stdin/stdout/stderr with pipes as needed and exec. */
        if (io_pipe[STDIN_FILENO][0] != -1) {
            if (dup3(io_pipe[STDIN_FILENO][0], STDIN_FILENO, 0) == -1)
                sudo_fatal("dup3");
            close(io_pipe[STDIN_FILENO][0]);
            close(io_pipe[STDIN_FILENO][1]);
        }
        if (io_pipe[STDOUT_FILENO][0] != -1) {
            if (dup3(io_pipe[STDOUT_FILENO][1], STDOUT_FILENO, 0) == -1)
                sudo_fatal("dup3");
            close(io_pipe[STDOUT_FILENO][0]);
            close(io_pipe[STDOUT_FILENO][1]);
        }
        if (io_pipe[STDERR_FILENO][0] != -1) {
            if (dup3(io_pipe[STDERR_FILENO][1], STDERR_FILENO, 0) == -1)
                sudo_fatal("dup3");
            close(io_pipe[STDERR_FILENO][0]);
            close(io_pipe[STDERR_FILENO][1]);
        }
        exec_cmnd(details, &oset, intercept_sv[1], errpipe[1]);
        while (write(errpipe[1], &errno, sizeof(int)) == -1) {
            if (errno != EINTR)
                break;
        }
        sudo_debug_exit_int(__func__, __FILE__, __LINE__, sudo_debug_subsys, 1);
        _exit(EXIT_FAILURE);
    }
    sudo_debug_printf(SUDO_DEBUG_INFO, "executed %s, pid %d", details->command,
        (int)ec.cmnd_pid);
    /* Close the other end of the pipes and socketpairs. */
    if (io_pipe[STDIN_FILENO][0] != -1)
        close(io_pipe[STDIN_FILENO][0]);
    if (io_pipe[STDOUT_FILENO][1] != -1)
        close(io_pipe[STDOUT_FILENO][1]);
    if (io_pipe[STDERR_FILENO][1] != -1)
        close(io_pipe[STDERR_FILENO][1]);
    close(errpipe[1]);
    if (intercept_sv[1] != -1)
        close(intercept_sv[1]);

    /* No longer need execfd. */
    if (details->execfd != -1) {
        close(details->execfd);
        details->execfd = -1;
    }

    /* Set command timeout if specified. */
    if (ISSET(details->flags, CD_SET_TIMEOUT))
        alarm(details->timeout);

    /*
     * Fill in exec closure, allocate event base, signal events and
     * the error pipe event.
     */
    fill_exec_closure_nopty(&ec, cstat, details, errpipe[0]);

    if (ISSET(details->flags, CD_INTERCEPT|CD_LOG_SUBCMDS)) {
        int rc = 1;

        /* Create event and closure for intercept mode. */
        ec.intercept = intercept_setup(intercept_sv[0], ec.evbase, details);
        if (ec.intercept == NULL) {
            rc = -1;
        }
        if (rc == -1)
            terminate_command(ec.cmnd_pid, false);
    }

    /* Enable any I/O log events. */
    add_io_events(ec.evbase);

    /* Restore signal mask now that signal handlers are setup. */
    sigprocmask(SIG_SETMASK, &oset, NULL);

    /*
     * Non-pty event loop.
     * Wait for command to exit, handles signals and the error pipe.
     */
    if (sudo_ev_dispatch(ec.evbase) == -1)
        sudo_warn("%s", U_("error in event loop"));
    if (sudo_ev_got_break(ec.evbase)) {
        /* error from callback */
        sudo_debug_printf(SUDO_DEBUG_ERROR, "event loop exited prematurely");
        /* kill command */
        terminate_command(ec.cmnd_pid, false);
        ec.cmnd_pid = -1;
    }

    /* Flush any remaining output. */
    del_io_events(true);

    /* Free things up. */
    free_io_bufs();
    free_exec_closure(&ec);

    debug_return;
}

/* ======================================================================
 * Monitor process  (from exec_monitor.c)
 * ====================================================================== */

/*
 * Monitor closure -- private to the monitor process.
 */
struct monitor_closure {
    struct command_details *details;
    struct sudo_event_base *evbase;
    struct sudo_event *errpipe_event;
    struct sudo_event *backchannel_event;
    struct sudo_event *sigint_event;
    struct sudo_event *sigquit_event;
    struct sudo_event *sigtstp_event;
    struct sudo_event *sigterm_event;
    struct sudo_event *sighup_event;
    struct sudo_event *sigusr1_event;
    struct sudo_event *sigusr2_event;
    struct sudo_event *sigchld_event;
    struct command_status *cstat;
    pid_t cmnd_pid;
    pid_t cmnd_pgrp;
    pid_t mon_pgrp;
    int backchannel;
};

static bool tty_initialized;

/*
 * Deliver a signal to the running command.
 * The signal was either forwarded to us by the parent sudo process
 * or was received by the monitor itself.
 *
 * There are two "special" signals, SIGCONT_FG and SIGCONT_BG that
 * also specify whether the command should have the controlling tty.
 */
static void
deliver_signal(struct monitor_closure *mc, int signo, bool from_parent)
{
    char signame[SIG2STR_MAX];
    debug_decl(deliver_signal, SUDO_DEBUG_EXEC);

    /* Avoid killing more than a single process or process group. */
    if (mc->cmnd_pid <= 0)
        debug_return;

    if (signo == SIGCONT_FG)
        (void)strlcpy(signame, "CONT_FG", sizeof(signame));
    else if (signo == SIGCONT_BG)
        (void)strlcpy(signame, "CONT_BG", sizeof(signame));
    else if (sig2str(signo, signame) == -1)
        (void)snprintf(signame, sizeof(signame), "%d", signo);

    /* Handle signal from parent or monitor. */
    sudo_debug_printf(SUDO_DEBUG_INFO, "received SIG%s%s",
        signame, from_parent ? " from parent" : "");
    switch (signo) {
    case SIGALRM:
        terminate_command(mc->cmnd_pid, true);
        break;
    case SIGCONT_FG:
        /* Continue in foreground, grant it controlling tty. */
        if (tcsetpgrp(io_fds[SFD_FOLLOWER], mc->cmnd_pgrp) == -1) {
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: unable to set foreground pgrp to %d (command)",
                __func__, (int)mc->cmnd_pgrp);
        }
        /* Lazily initialize the pty if needed. */
        if (!tty_initialized) {
            if (sudo_term_copy(io_fds[SFD_USERTTY], io_fds[SFD_FOLLOWER]))
                tty_initialized = true;
        }
        killpg(mc->cmnd_pid, SIGCONT);
        break;
    case SIGCONT_BG:
        /* Continue in background, I take controlling tty. */
        if (tcsetpgrp(io_fds[SFD_FOLLOWER], mc->mon_pgrp) == -1) {
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: unable to set foreground pgrp to %d (monitor)",
                __func__, (int)mc->mon_pgrp);
        }
        killpg(mc->cmnd_pid, SIGCONT);
        break;
    case SIGKILL:
        _exit(EXIT_FAILURE); /* XXX */
        /* NOTREACHED */
    default:
        /* Relay signal to command. */
        killpg(mc->cmnd_pid, signo);
        break;
    }
    debug_return;
}

/*
 * Unpack rows and cols from a CMD_TTYWINCH value, set the new window
 * size on the pty follower and inform the command of the change.
 */
static void
handle_winch(struct monitor_closure *mc, unsigned int wsize_packed)
{
    struct winsize wsize, owsize;
    debug_decl(handle_winch, SUDO_DEBUG_EXEC);

    /* Rows and columns are stored as two shorts packed into a single int. */
    wsize.ws_row = wsize_packed & 0xffff;
    wsize.ws_col = (wsize_packed >> 16) & 0xffff;

    if (ioctl(io_fds[SFD_FOLLOWER], TIOCGWINSZ, &owsize) == 0 &&
        (wsize.ws_row != owsize.ws_row || wsize.ws_col != owsize.ws_col)) {

        sudo_debug_printf(SUDO_DEBUG_INFO,
            "window size change %dx%d -> %dx%d",
            owsize.ws_col, owsize.ws_row, wsize.ws_col, wsize.ws_row);

        (void)ioctl(io_fds[SFD_FOLLOWER], TIOCSWINSZ, &wsize);
        deliver_signal(mc, SIGWINCH, true);
    }

    debug_return;
}

/*
 * Send status to parent over socketpair.
 * Return value is the same as send(2).
 */
static int
send_status(int fd, struct command_status *cstat)
{
    int n = -1;
    debug_decl(send_status, SUDO_DEBUG_EXEC);

    if (cstat->type != CMD_INVALID) {
        sudo_debug_printf(SUDO_DEBUG_INFO,
            "sending status message to parent: [%d, %d]",
            cstat->type, cstat->val);
        n = send(fd, cstat, sizeof(*cstat), 0);
        if (n != sizeof(*cstat)) {
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: unable to send status to parent", __func__);
        }
        cstat->type = CMD_INVALID; /* prevent re-sending */
    }
    debug_return_int(n);
}

/*
 * Wait for command status after receiving SIGCHLD in the monitor.
 * If the command was stopped, the status is sent back to the parent.
 * Otherwise, cstat is filled in but not sent.
 */
static void
mon_handle_sigchld(struct monitor_closure *mc)
{
    char signame[SIG2STR_MAX];
    int status;
    pid_t pid;
    debug_decl(mon_handle_sigchld, SUDO_DEBUG_EXEC);

    /* Read command status. */
    do {
        pid = waitpid(mc->cmnd_pid, &status, WUNTRACED|WNOHANG);
    } while (pid == -1 && errno == EINTR);
    switch (pid) {
    case -1:
        if (errno != ECHILD) {
            sudo_warn(U_("%s: %s"), __func__, "waitpid");
            debug_return;
        }
        FALLTHROUGH;
    case 0:
        /* Nothing to wait for. */
        sudo_debug_printf(SUDO_DEBUG_INFO, "%s: no process to wait for",
            __func__);
        debug_return;
    }

    if (WIFSTOPPED(status)) {
        if (sig2str(WSTOPSIG(status), signame) == -1)
            (void)snprintf(signame, sizeof(signame), "%d", WSTOPSIG(status));
        sudo_debug_printf(SUDO_DEBUG_INFO, "%s: command (%d) stopped, SIG%s",
            __func__, (int)mc->cmnd_pid, signame);
    } else if (WIFSIGNALED(status)) {
        if (sig2str(WTERMSIG(status), signame) == -1)
            (void)snprintf(signame, sizeof(signame), "%d", WTERMSIG(status));
        sudo_debug_printf(SUDO_DEBUG_INFO, "%s: command (%d) killed, SIG%s",
            __func__, (int)mc->cmnd_pid, signame);
        mc->cmnd_pid = -1;
    } else if (WIFEXITED(status)) {
        sudo_debug_printf(SUDO_DEBUG_INFO, "%s: command (%d) exited: %d",
            __func__, (int)mc->cmnd_pid, WEXITSTATUS(status));
        mc->cmnd_pid = -1;
    } else {
        sudo_debug_printf(SUDO_DEBUG_WARN,
            "%s: unexpected wait status 0x%x for command (%d)",
            __func__, status, (int)mc->cmnd_pid);
    }

    /* Don't overwrite execve() failure with child exit status. */
    if (mc->cstat->type == CMD_INVALID) {
        /*
         * Store wait status in cstat and forward to parent if stopped.
         */
        mc->cstat->type = CMD_WSTATUS;
        mc->cstat->val = status;
        if (WIFSTOPPED(status)) {
            /* Save the foreground pgid so we can restore it later. */
            pid = tcgetpgrp(io_fds[SFD_FOLLOWER]);
            if (pid != mc->mon_pgrp)
                mc->cmnd_pgrp = pid;
            send_status(mc->backchannel, mc->cstat);
        }
    } else {
        sudo_debug_printf(SUDO_DEBUG_WARN,
            "%s: not overwriting command status %d,%d with %d,%d",
            __func__, mc->cstat->type, mc->cstat->val, CMD_WSTATUS, status);
    }

    debug_return;
}

/*
 * Monitor signal callback -- handle SIGCHLD specially and deliver
 * other signals directly to the command.
 */
static void
mon_signal_cb(int signo, int what, void *v)
{
    struct sudo_ev_siginfo_container *sc = v;
    struct monitor_closure *mc = sc->closure;
    debug_decl(mon_signal_cb, SUDO_DEBUG_EXEC);

    if (signo == SIGCHLD) {
        mon_handle_sigchld(mc);
        if (mc->cmnd_pid == -1) {
            /* Command exited or was killed, exit event loop. */
            sudo_ev_loopexit(mc->evbase);
        }
    } else {
        /*
         * If the signal came from the process group of the command we ran,
         * do not forward it as we don't want the child to indirectly kill
         * itself.
         */
        if (USER_SIGNALED(sc->siginfo) && sc->siginfo->si_pid != 0) {
            pid_t si_pgrp;

            if (sc->siginfo->si_pid == mc->cmnd_pid)
                debug_return;
            si_pgrp = getpgid(sc->siginfo->si_pid);
            if (si_pgrp != -1) {
                if (si_pgrp == mc->cmnd_pgrp)
                    debug_return;
            }
        }
        deliver_signal(mc, signo, false);
    }
    debug_return;
}

/*
 * Monitor error pipe callback.
 * Note: this is basically the same as errpipe_cb() in exec_nopty.
 */
static void
mon_errpipe_cb(int fd, int what, void *v)
{
    struct monitor_closure *mc = v;
    ssize_t nread;
    int errval;
    debug_decl(mon_errpipe_cb, SUDO_DEBUG_EXEC);

    nread = read(fd, &errval, sizeof(errval));
    switch (nread) {
    case -1:
        if (errno != EAGAIN && errno != EINTR) {
            if (mc->cstat->val == CMD_INVALID) {
                mc->cstat->type = CMD_ERRNO;
                mc->cstat->val = errno;
            }
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: failed to read error pipe", __func__);
            sudo_ev_loopbreak(mc->evbase);
        }
        break;
    default:
        if (nread == 0) {
            /* The error pipe closes when the command is executed. */
            sudo_debug_printf(SUDO_DEBUG_INFO, "EOF on error pipe");
        } else {
            /* Errno value when child is unable to execute command. */
            sudo_debug_printf(SUDO_DEBUG_INFO, "errno from child: %s",
                strerror(errval));
            mc->cstat->type = CMD_ERRNO;
            mc->cstat->val = errval;
        }
        sudo_ev_del(mc->evbase, mc->errpipe_event);
        close(fd);
        break;
    }
    debug_return;
}

/*
 * Monitor backchannel callback -- read commands from parent.
 */
static void
mon_backchannel_cb(int fd, int what, void *v)
{
    struct monitor_closure *mc = v;
    struct command_status cstmp;
    ssize_t n;
    debug_decl(mon_backchannel_cb, SUDO_DEBUG_EXEC);

    /*
     * Read command from backchannel, should be a signal.
     * Note that the backchannel is a *blocking* socket.
     */
    n = recv(fd, &cstmp, sizeof(cstmp), MSG_WAITALL);
    if (n != sizeof(cstmp)) {
        if (n == -1) {
            if (errno == EINTR || errno == EAGAIN)
                debug_return;
            sudo_warn("%s", U_("error reading from socketpair"));
        } else {
            /* short read or EOF, parent process died? */
        }
        mc->cstat->type = CMD_ERRNO;
        mc->cstat->val = n ? EIO : ECONNRESET;
        sudo_ev_loopbreak(mc->evbase);
    } else {
        switch (cstmp.type) {
        case CMD_TTYWINCH:
            handle_winch(mc, cstmp.val);
            break;
        case CMD_SIGNO:
            deliver_signal(mc, cstmp.val, true);
            break;
        default:
            sudo_warnx(U_("unexpected reply type on backchannel: %d"),
                cstmp.type);
            break;
        }
    }
    debug_return;
}

/*
 * Sets up std{in,out,err} and executes the actual command in the PTY.
 * Returns only if execve() fails.
 */
static void
exec_cmnd_pty(struct command_details *details, sigset_t *mask,
    bool foreground, int intercept_fd, int errfd)
{
    volatile pid_t self = getpid();
    debug_decl(exec_cmnd_pty, SUDO_DEBUG_EXEC);

    /* Register cleanup function */
    sudo_fatal_callback_register(pty_cleanup);

    /* Set command process group here too to avoid a race. */
    setpgid(0, self);

    /* Wire up standard fds, note that stdout/stderr may be pipes. */
    if (dup3(io_fds[SFD_STDIN], STDIN_FILENO, 0) == -1)
        sudo_fatal("dup3");
    if (io_fds[SFD_STDIN] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDIN]);
    if (dup3(io_fds[SFD_STDOUT], STDOUT_FILENO, 0) == -1)
        sudo_fatal("dup3");
    if (io_fds[SFD_STDOUT] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDOUT]);
    if (dup3(io_fds[SFD_STDERR], STDERR_FILENO, 0) == -1)
        sudo_fatal("dup3");
    if (io_fds[SFD_STDERR] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDERR]);

    /* Wait for parent to grant us the tty if we are foreground. */
    if (foreground && !ISSET(details->flags, CD_EXEC_BG)) {
        struct timespec ts = { 0, 1000 };  /* 1us */
        sudo_debug_printf(SUDO_DEBUG_DEBUG, "%s: waiting for controlling tty",
            __func__);
        while (tcgetpgrp(io_fds[SFD_FOLLOWER]) != self)
            nanosleep(&ts, NULL);
        sudo_debug_printf(SUDO_DEBUG_DEBUG, "%s: got controlling tty",
            __func__);
    }

    /* Done with the pty follower, don't leak it. */
    if (io_fds[SFD_FOLLOWER] != -1)
        close(io_fds[SFD_FOLLOWER]);

    /* Execute command; only returns on error. */
    sudo_debug_printf(SUDO_DEBUG_INFO, "executing %s in the %s",
        details->command, foreground ? "foreground" : "background");
    exec_cmnd(details, mask, intercept_fd, errfd);

    debug_return;
}

/*
 * Fill in the monitor closure and setup initial events.
 * Allocates read events for the signal pipe, error pipe and backchannel.
 */
static void
fill_exec_closure_monitor(struct monitor_closure *mc,
    struct command_details *details, struct command_status *cstat,
    int errfd, int backchannel)
{
    debug_decl(fill_exec_closure_monitor, SUDO_DEBUG_EXEC);

    /* Fill in the non-event part of the closure. */
    mc->details = details;
    mc->cstat = cstat;
    mc->backchannel = backchannel;
    mc->mon_pgrp = getpgrp();

    /* Setup event base and events. */
    mc->evbase = sudo_ev_base_alloc();
    if (mc->evbase == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));

    /* Event for command status via errfd. */
    mc->errpipe_event = sudo_ev_alloc(errfd,
        SUDO_EV_READ|SUDO_EV_PERSIST, mon_errpipe_cb, mc);
    if (mc->errpipe_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->errpipe_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    /* Event for forwarded signals via backchannel. */
    mc->backchannel_event = sudo_ev_alloc(backchannel,
        SUDO_EV_READ|SUDO_EV_PERSIST, mon_backchannel_cb, mc);
    if (mc->backchannel_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->backchannel_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    /* Events for local signals. */
    mc->sigint_event = sudo_ev_alloc(SIGINT,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigint_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigint_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigquit_event = sudo_ev_alloc(SIGQUIT,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigquit_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigquit_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigtstp_event = sudo_ev_alloc(SIGTSTP,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigtstp_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigtstp_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigterm_event = sudo_ev_alloc(SIGTERM,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigterm_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigterm_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sighup_event = sudo_ev_alloc(SIGHUP,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sighup_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sighup_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigusr1_event = sudo_ev_alloc(SIGUSR1,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigusr1_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigusr1_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigusr2_event = sudo_ev_alloc(SIGUSR2,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigusr2_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigusr2_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    mc->sigchld_event = sudo_ev_alloc(SIGCHLD,
        SUDO_EV_SIGINFO, mon_signal_cb, mc);
    if (mc->sigchld_event == NULL)
        sudo_fatalx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    if (sudo_ev_add(mc->evbase, mc->sigchld_event, NULL, false) == -1)
        sudo_fatal("%s", U_("unable to add event to queue"));

    /* Clear the default event base. */
    sudo_ev_base_setdef(NULL);

    debug_return;
}

/* ======================================================================
 * exec_monitor -- monitor process entry point (PTY mode)
 * ====================================================================== */

/*
 * Monitor process that creates a new session with the controlling tty,
 * resets signal handlers and forks a child to call exec_cmnd_pty().
 * Waits for status changes from the command and relays them to the
 * parent and relays signals from the parent to the command.
 * Must be called with signals blocked and the old signal mask in oset.
 * Returns an error if fork(2) fails, else calls _exit(2).
 */
int
exec_monitor(struct command_details *details, sigset_t *oset,
    bool foreground, int backchannel, int intercept_fd)
{
    struct monitor_closure mc = { 0 };
    struct command_status cstat;
    struct sigaction sa;
    int errpipe[2];
    debug_decl(exec_monitor, SUDO_DEBUG_EXEC);

    /* The pty leader is not used by the monitor. */
    if (io_fds[SFD_LEADER] != -1)
        close(io_fds[SFD_LEADER]);

    /* Ignore any SIGTTIN or SIGTTOU we receive (shouldn't be possible). */
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sa.sa_handler = SIG_IGN;
    if (sudo_sigaction(SIGTTIN, &sa, NULL) != 0)
        sudo_warn(U_("unable to set handler for signal %d"), SIGTTIN);
    if (sudo_sigaction(SIGTTOU, &sa, NULL) != 0)
        sudo_warn(U_("unable to set handler for signal %d"), SIGTTOU);

    /* If we are starting in the foreground, the pty was already initialized. */
    if (foreground)
        tty_initialized = true;

    /*
     * Start a new session with the parent as the session leader
     * and the follower device as the controlling terminal.
     * This allows us to be notified when the command has been suspended.
     */
    if (setsid() == -1) {
        sudo_warn("setsid");
        goto bad;
    }
    if (pty_make_controlling() == -1) {
        sudo_warn("%s", U_("unable to set controlling tty"));
        goto bad;
    }

    /*
     * We use a pipe to get errno if execve(2) fails in the child.
     */
    if (pipe2(errpipe, O_CLOEXEC) != 0) {
        sudo_warn("%s", U_("unable to create pipe"));
        goto bad;
    }

    /*
     * Before forking, wait for the main sudo process to tell us to go.
     * Avoids race conditions when the command exits quickly.
     */
    while (recv(backchannel, &cstat, sizeof(cstat), MSG_WAITALL) == -1) {
        if (errno != EINTR && errno != EAGAIN) {
            sudo_warn("%s", U_("unable to receive message from parent"));
            goto bad;
        }
    }

    mc.cmnd_pid = sudo_debug_fork();
    switch (mc.cmnd_pid) {
    case -1:
        sudo_warn("%s", U_("unable to fork"));
        goto bad;
    case 0:
        /* child */
        close(backchannel);
        close(errpipe[0]);
        if (io_fds[SFD_USERTTY] != -1)
            close(io_fds[SFD_USERTTY]);
        /* setup tty and exec command */
        exec_cmnd_pty(details, oset, foreground, intercept_fd, errpipe[1]);
        if (write(errpipe[1], &errno, sizeof(int)) == -1)
            sudo_warn(U_("unable to execute %s"), details->command);
        _exit(EXIT_FAILURE);
    }
    close(errpipe[1]);
    if (intercept_fd != -1)
        close(intercept_fd);

    /* No longer need execfd. */
    if (details->execfd != -1) {
        close(details->execfd);
        details->execfd = -1;
    }

    /* Send the command's pid to main sudo process. */
    cstat.type = CMD_PID;
    cstat.val = mc.cmnd_pid;
    send_status(backchannel, &cstat);

    /*
     * Create new event base and register read events for the
     * signal pipe, error pipe, and backchannel.
     */
    fill_exec_closure_monitor(&mc, details, &cstat, errpipe[0], backchannel);

    /* Restore signal mask now that signal handlers are setup. */
    sigprocmask(SIG_SETMASK, oset, NULL);

    /* If any of stdin/stdout/stderr are pipes, close them in parent. */
    if (io_fds[SFD_STDIN] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDIN]);
    if (io_fds[SFD_STDOUT] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDOUT]);
    if (io_fds[SFD_STDERR] != io_fds[SFD_FOLLOWER])
        close(io_fds[SFD_STDERR]);

    /* Put command in its own process group. */
    mc.cmnd_pgrp = mc.cmnd_pid;
    setpgid(mc.cmnd_pid, mc.cmnd_pgrp);

    /* Make the command the foreground process for the pty follower. */
    if (foreground && !ISSET(details->flags, CD_EXEC_BG)) {
        if (tcsetpgrp(io_fds[SFD_FOLLOWER], mc.cmnd_pgrp) == -1) {
            sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
                "%s: unable to set foreground pgrp to %d (command)",
                __func__, (int)mc.cmnd_pgrp);
        }
    }

    /*
     * Wait for errno on pipe, signal on backchannel or for SIGCHLD.
     * The event loop ends when the child is no longer running and
     * the error pipe is closed.
     */
    cstat.type = CMD_INVALID;
    cstat.val = 0;
    (void)sudo_ev_dispatch(mc.evbase);
    if (mc.cmnd_pid != -1) {
        pid_t pid;

        /* Command still running, did the parent die? */
        sudo_debug_printf(SUDO_DEBUG_ERROR,
            "Command still running after event loop exit, terminating");
        terminate_command(mc.cmnd_pid, true);
        do {
            pid = waitpid(mc.cmnd_pid, NULL, 0);
        } while (pid == -1 && errno == EINTR);
    }

    /*
     * Take the controlling tty.  This prevents processes spawned by the
     * command from receiving SIGHUP when the session leader (us) exits.
     */
    if (tcsetpgrp(io_fds[SFD_FOLLOWER], mc.mon_pgrp) == -1) {
        sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO,
            "%s: unable to set foreground pgrp to %d (monitor)",
            __func__, (int)mc.mon_pgrp);
    }

    /* Send parent status. */
    send_status(backchannel, &cstat);

    sudo_debug_exit_int(__func__, __FILE__, __LINE__, sudo_debug_subsys, 1);
    _exit(EXIT_FAILURE);

bad:
    debug_return_int(-1);
}
