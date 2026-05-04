/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1996, 1998-2005, 2007-2021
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
 */

/*
 * Consolidated sudo reconstruction -- password input subsystem.
 * Derived from sudo 1.9.x src/tgetpass.c, targeting macOS only.
 */

#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <termios.h>
#include <paths.h>      /* _PATH_TTY on macOS */

#include "../include/sudo.h"

/*
 * Maximum reply length (matches SUDO_CONV_REPL_MAX from sudo_plugin.h).
 */
#ifndef SUDO_CONV_REPL_MAX
# define SUDO_CONV_REPL_MAX	1023
#endif

/*
 * Flags for tgetpass() -- duplicated from sudo.h for self-containment.
 */
#ifndef TGP_NOECHO
# define TGP_NOECHO	0x00	/* turn echo off reading pw (default) */
# define TGP_ECHO	0x01	/* leave echo on when reading passwd */
# define TGP_STDIN	0x02	/* read from stdin, not /dev/tty */
# define TGP_ASKPASS	0x04	/* read from askpass helper program */
# define TGP_MASK	0x08	/* mask user input when reading */
# define TGP_NOECHO_TRY	0x10	/* turn off echo if possible */
# define TGP_BELL	0x20	/* bell on password prompt */
#endif

/* Bit-manipulation helpers (match sudo_compat.h) */
#ifndef ISSET
# define ISSET(t, f)	((t) & (f))
#endif
#ifndef SET
# define SET(t, f)	((t) |= (f))
#endif
#ifndef CLR
# define CLR(t, f)	((t) &= ~(f))
#endif

/* Compiler fallthrough annotation */
#ifndef FALLTHROUGH
# if defined(__has_attribute)
#  if __has_attribute(__fallthrough__)
#   define FALLTHROUGH	__attribute__((__fallthrough__))
#  else
#   define FALLTHROUGH	do { } while (0)
#  endif
# else
#  define FALLTHROUGH	do { } while (0)
# endif
#endif

/* Suppress "unused result" warnings for intentional fire-and-forget writes. */
#ifndef ignore_result
# define ignore_result(x)	do { if (x) {} } while (0)
#endif

/* Error codes returned from getln() */
enum tgetpass_errval {
    TGP_ERRVAL_NOERROR,
    TGP_ERRVAL_TIMEOUT,
    TGP_ERRVAL_NOPASSWORD,
    TGP_ERRVAL_READERROR
};

/* ------------------------------------------------------------------ */
/* Signal bookkeeping                                                 */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t signo[NSIG];

static void tgetpass_handler(int);
static char *getln(int, char *, size_t, bool, enum tgetpass_errval *);
static char *sudo_askpass(const char *, const char *);

/* ------------------------------------------------------------------ */
/* Terminal helpers (thin wrappers around termios)                     */
/* ------------------------------------------------------------------ */

static struct termios oterm;
static bool term_changed;

/*
 * Save current terminal state and turn echo off.
 * Returns true on success.
 */
/* These override the versions in util/util.c with tgetpass-specific ones */
bool
sudo_term_noecho(int fd)
{
    struct termios tio;

    if (tcgetattr(fd, &oterm) == -1)
	return false;
    tio = oterm;
    tio.c_lflag &= ~(ECHO | ECHONL);
    if (tcsetattr(fd, TCSAFLUSH, &tio) == -1)
	return false;
    term_changed = true;
    return true;
}

/*
 * Save current terminal state and put the terminal into cbreak mode
 * (character-at-a-time, no echo) for password masking feedback.
 * Returns true on success.
 */
bool
sudo_term_cbreak(int fd)
{
    struct termios tio;

    if (tcgetattr(fd, &oterm) == -1)
	return false;
    tio = oterm;
    tio.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG);
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSAFLUSH, &tio) == -1)
	return false;
    term_changed = true;
    return true;
}

/*
 * Restore terminal to its original state.
 * If flush is set, discard pending input.
 * Returns true on success.
 */
bool
sudo_term_restore(int fd, bool flush)
{
    if (!term_changed)
	return true;
    term_changed = false;
    return tcsetattr(fd, flush ? TCSAFLUSH : TCSADRAIN, &oterm) == 0;
}

/* Export terminal editing characters for getln() feedback mode. */
int sudo_term_eof   = VEOF;
int sudo_term_erase = VERASE;
int sudo_term_kill  = VKILL;

/*
 * Resolve the actual cc values from the saved terminal state.
 * Called once we have a valid oterm.
 */
static void
sudo_term_init_editchars(void)
{
    sudo_term_eof   = oterm.c_cc[VEOF];
    sudo_term_erase = oterm.c_cc[VERASE];
    sudo_term_kill  = oterm.c_cc[VKILL];
}

/* ------------------------------------------------------------------ */
/* Suspend helper -- bracket with optional callbacks                   */
/* ------------------------------------------------------------------ */

static int
suspend(int sig, struct sudo_conv_callback *callback)
{
    int ret = 0;

    if (callback != NULL && callback->on_suspend != NULL) {
	if (callback->on_suspend(sig, callback->closure) == -1)
	    ret = -1;
    }
    kill(getpid(), sig);
    if (callback != NULL && callback->on_resume != NULL) {
	if (callback->on_resume(sig, callback->closure) == -1)
	    ret = -1;
    }
    return ret;
}

/* ------------------------------------------------------------------ */
/* tgetpass_display_error() -- report password-read failures           */
/* ------------------------------------------------------------------ */

void
tgetpass_display_error(enum tgetpass_errval errval)
{
    switch (errval) {
    case TGP_ERRVAL_NOERROR:
	break;
    case TGP_ERRVAL_TIMEOUT:
	fprintf(stderr, "mysudo: timed out reading password\n");
	break;
    case TGP_ERRVAL_NOPASSWORD:
	fprintf(stderr, "mysudo: no password was provided\n");
	break;
    case TGP_ERRVAL_READERROR:
	fprintf(stderr, "mysudo: unable to read password: %s\n", strerror(errno));
	break;
    }
}

/* ------------------------------------------------------------------ */
/* getln() -- read one line from fd into buf, with optional feedback   */
/* ------------------------------------------------------------------ */

static char *
getln(int fd, char *buf, size_t bufsiz, bool feedback,
    enum tgetpass_errval *errval)
{
    size_t left = bufsiz;
    ssize_t nr = -1;
    char *cp = buf;
    char c = '\0';

    *errval = TGP_ERRVAL_NOERROR;

    if (left == 0) {
	*errval = TGP_ERRVAL_READERROR;
	errno = EINVAL;
	return NULL;
    }

    while (--left) {
	nr = read(fd, &c, 1);
	if (nr != 1 || c == '\n' || c == '\r')
	    break;
	if (feedback) {
	    if (c == sudo_term_eof) {
		nr = 0;
		break;
	    } else if (c == sudo_term_kill) {
		while (cp > buf) {
		    if (write(fd, "\b \b", 3) == -1)
			break;
		    cp--;
		}
		cp = buf;
		left = bufsiz;
		continue;
	    } else if (c == sudo_term_erase) {
		if (cp > buf) {
		    ignore_result(write(fd, "\b \b", 3));
		    cp--;
		    left++;
		}
		continue;
	    }
	    ignore_result(write(fd, "*", 1));
	}
	*cp++ = c;
    }
    *cp = '\0';

    /* Erase any stars we printed. */
    if (feedback) {
	while (cp > buf) {
	    if (write(fd, "\b \b", 3) == -1)
		break;
	    --cp;
	}
    }

    switch (nr) {
    case -1:
	/* Read error. */
	if (errno == EINTR) {
	    if (signo[SIGALRM] == 1)
		*errval = TGP_ERRVAL_TIMEOUT;
	} else {
	    *errval = TGP_ERRVAL_READERROR;
	}
	return NULL;
    case 0:
	/* EOF is only an error if no bytes were read. */
	if (left == bufsiz - 1) {
	    *errval = TGP_ERRVAL_NOPASSWORD;
	    return NULL;
	}
	FALLTHROUGH;
    default:
	return buf;
    }
}

/* ------------------------------------------------------------------ */
/* sudo_askpass() -- fork/exec a helper program to collect password    */
/* ------------------------------------------------------------------ */

static char *
sudo_askpass(const char *askpass, const char *prompt)
{
    static char buf[SUDO_CONV_REPL_MAX + 1];
    char *pass;
    sigset_t chldmask;
    enum tgetpass_errval errval;
    int pfd[2], status;
    pid_t child;

    /* Block SIGCHLD while we waitpid(). */
    sigemptyset(&chldmask);
    sigaddset(&chldmask, SIGCHLD);
    (void)sigprocmask(SIG_BLOCK, &chldmask, NULL);

    if (pipe(pfd) == -1) {
	fprintf(stderr, "mysudo: unable to create pipe: %s\n", strerror(errno));
	(void)sigprocmask(SIG_UNBLOCK, &chldmask, NULL);
	return NULL;
    }

    child = fork();
    if (child == -1) {
	fprintf(stderr, "mysudo: unable to fork: %s\n", strerror(errno));
	(void)close(pfd[0]);
	(void)close(pfd[1]);
	(void)sigprocmask(SIG_UNBLOCK, &chldmask, NULL);
	return NULL;
    }

    if (child == 0) {
	/* Child: set stdout to write side of the pipe. */
	if (dup2(pfd[1], STDOUT_FILENO) == -1) {
	    perror("dup2");
	    _exit(255);
	}
	(void)close(pfd[0]);
	(void)close(pfd[1]);

	/*
	 * Drop back to the invoking user's credentials before
	 * executing the askpass helper.
	 */
	execl(askpass, askpass, prompt, (char *)NULL);
	fprintf(stderr, "mysudo: unable to run %s: %s\n",
	    askpass, strerror(errno));
	_exit(255);
    }

    /* Parent: read response from child. */
    (void)close(pfd[1]);
    pass = getln(pfd[0], buf, sizeof(buf), false, &errval);
    (void)close(pfd[0]);

    tgetpass_display_error(errval);

    /* Wait for child to exit. */
    for (;;) {
	pid_t rv = waitpid(child, &status, 0);
	if (rv == -1 && errno != EINTR)
	    break;
	if (rv != -1 && !WIFSTOPPED(status))
	    break;
    }

    if (pass == NULL)
	errno = EINTR;	/* make cancel button simulate ^C */

    /* Unblock SIGCHLD. */
    (void)sigprocmask(SIG_UNBLOCK, &chldmask, NULL);

    return pass;
}

/* ------------------------------------------------------------------ */
/* tgetpass() -- like getpass(3) but with timeout and echo flags       */
/* ------------------------------------------------------------------ */

char *
tgetpass(const char *prompt, int timeout, int flags,
    struct sudo_conv_callback *callback)
{
    struct sigaction sa, savealrm, saveint, savehup, savequit, saveterm;
    struct sigaction savetstp, savettin, savettou;
    char *pass;
    static const char *askpass_path;
    static char buf[SUDO_CONV_REPL_MAX + 1];
    int i, input, output, save_errno, ttyfd;
    bool feedback, need_restart, neednl;
    enum tgetpass_errval errval;

    (void)fflush(stdout);

    /* Resolve the askpass helper once. */
    if (askpass_path == NULL) {
	askpass_path = getenv("SUDO_ASKPASS");
	if (askpass_path == NULL || *askpass_path == '\0')
	    askpass_path = NULL;	/* no askpass configured */
    }

restart:
    /*
     * Try to open /dev/tty if we are going to be using it for I/O.
     */
    ttyfd = -1;
    if (!ISSET(flags, TGP_STDIN | TGP_ASKPASS)) {
	ttyfd = open(_PATH_TTY, O_RDWR);
	if (ttyfd == -1 && !ISSET(flags, TGP_ECHO | TGP_NOECHO_TRY)) {
	    if (askpass_path == NULL || getenv("DISPLAY") == NULL) {
		fprintf(stderr,
		    "mysudo: a terminal is required to read the password; "
		    "either use the -S option to read from standard input "
		    "or configure an askpass helper\n");
		return NULL;
	    }
	    SET(flags, TGP_ASKPASS);
	}
    }

    /* If using a helper program to get the password, run it instead. */
    if (ISSET(flags, TGP_ASKPASS)) {
	if (askpass_path == NULL || *askpass_path == '\0') {
	    fprintf(stderr,
		"mysudo: no askpass program specified, try setting SUDO_ASKPASS\n");
	    return NULL;
	}
	return sudo_askpass(askpass_path, prompt);
    }

    /* Reset state. */
    for (i = 0; i < NSIG; i++)
	signo[i] = 0;
    pass = NULL;
    save_errno = 0;
    neednl = false;
    need_restart = false;
    feedback = false;

    /* Use tty for reading/writing if available, else stdin/stderr. */
    if (ttyfd == -1) {
	input = STDIN_FILENO;
	output = STDERR_FILENO;
	/* Don't try to mask password if /dev/tty is not available. */
	CLR(flags, TGP_MASK);
    } else {
	input = ttyfd;
	output = ttyfd;
    }

    /*
     * If we are using a tty but are not the foreground pgrp this will
     * return EINTR.  We send ourself SIGTTOU bracketed by callbacks.
     */
    if (!ISSET(flags, TGP_ECHO)) {
	for (;;) {
	    if (ISSET(flags, TGP_MASK))
		neednl = feedback = sudo_term_cbreak(input);
	    else
		neednl = sudo_term_noecho(input);
	    if (neednl || errno != EINTR)
		break;
	    /* Received SIGTTOU, suspend the process. */
	    if (suspend(SIGTTOU, callback) == -1) {
		if (ttyfd != -1)
		    (void)close(ttyfd);
		return NULL;
	    }
	}
	/* Resolve editing chars from the saved terminal state. */
	if (neednl)
	    sudo_term_init_editchars();
    }

    /*
     * Catch signals that would otherwise cause the user to end
     * up with echo turned off in the shell.
     */
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;	/* don't restart system calls */
    sa.sa_handler = tgetpass_handler;
    (void)sigaction(SIGALRM, &sa, &savealrm);
    (void)sigaction(SIGINT,  &sa, &saveint);
    (void)sigaction(SIGHUP,  &sa, &savehup);
    (void)sigaction(SIGQUIT, &sa, &savequit);
    (void)sigaction(SIGTERM, &sa, &saveterm);
    (void)sigaction(SIGTSTP, &sa, &savetstp);
    (void)sigaction(SIGTTIN, &sa, &savettin);
    (void)sigaction(SIGTTOU, &sa, &savettou);

    /* Ring the bell if requested and there is a tty. */
    if (ISSET(flags, TGP_BELL) && output != STDERR_FILENO) {
	if (write(output, "\a", 1) == -1)
	    goto restore;
    }
    if (prompt) {
	if (write(output, prompt, strlen(prompt)) == -1)
	    goto restore;
    }

    if (timeout > 0)
	alarm(timeout);
    pass = getln(input, buf, sizeof(buf), feedback, &errval);
    alarm(0);
    save_errno = errno;

    if (neednl || pass == NULL) {
	if (write(output, "\n", 1) == -1)
	    goto restore;
    }
    tgetpass_display_error(errval);

restore:
    /* Restore old signal handlers. */
    (void)sigaction(SIGALRM, &savealrm, NULL);
    (void)sigaction(SIGINT,  &saveint,  NULL);
    (void)sigaction(SIGHUP,  &savehup,  NULL);
    (void)sigaction(SIGQUIT, &savequit, NULL);
    (void)sigaction(SIGTERM, &saveterm, NULL);
    (void)sigaction(SIGTSTP, &savetstp, NULL);
    (void)sigaction(SIGTTIN, &savettin, NULL);
    (void)sigaction(SIGTTOU, &savettou, NULL);

    /* Restore old tty settings. */
    if (!ISSET(flags, TGP_ECHO)) {
	if (!sudo_term_restore(input, true))
	    fprintf(stderr, "mysudo: unable to restore terminal settings\n");
    }
    if (ttyfd != -1)
	(void)close(ttyfd);

    /*
     * If we were interrupted by a signal, resend it to ourselves
     * now that we have restored the signal handlers.
     */
    for (i = 0; i < NSIG; i++) {
	if (signo[i]) {
	    switch (i) {
	    case SIGALRM:
		break;
	    case SIGTSTP:
	    case SIGTTIN:
	    case SIGTTOU:
		if (suspend(i, callback) == 0)
		    need_restart = true;
		break;
	    default:
		kill(getpid(), i);
		break;
	    }
	}
    }
    if (need_restart)
	goto restart;

    if (save_errno)
	errno = save_errno;

    return pass;
}

/* ------------------------------------------------------------------ */
/* Signal handler -- just records which signal was received            */
/* ------------------------------------------------------------------ */

static void
tgetpass_handler(int s)
{
    signo[s] = 1;
}
