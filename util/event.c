/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2013-2018 Todd C. Miller <Todd.Miller@sudo.ws>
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
 * Consolidated event loop for mysudo.
 * Merges event.c (core event framework) and event_select.c (select() backend).
 * macOS only -- uses select()/pselect() as the I/O multiplexer.
 * This is the heart of the exec_pty I/O relay loop.
 */

#include "../include/sudo.h"

#include <sys/param.h>      /* for howmany(), NFDBITS */
#include <sys/time.h>
#include <sys/select.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

/*
 * ============================================================
 * Type definitions and constants
 * ============================================================
 */

/* Event types -- only define what's not already in sudo.h */
#ifndef SUDO_EV_TIMEOUT
#define SUDO_EV_TIMEOUT     0x01
#endif
#ifndef SUDO_EV_READ
#define SUDO_EV_READ        0x02
#endif
#ifndef SUDO_EV_WRITE
#define SUDO_EV_WRITE       0x04
#endif
#ifndef SUDO_EV_PERSIST
#define SUDO_EV_PERSIST     0x10
#endif
#ifndef SUDO_EV_SIGNAL
#define SUDO_EV_SIGNAL      0x20
#endif
#ifndef SUDO_EV_SIGINFO
#define SUDO_EV_SIGINFO     0x40
#endif
#ifndef SUDO_EV_MASK
#define SUDO_EV_MASK        (SUDO_EV_READ|SUDO_EV_WRITE|SUDO_EV_PERSIST|SUDO_EV_SIGNAL|SUDO_EV_SIGINFO)
#endif

/* Event queue flags (internal) */
#ifndef SUDO_EVQ_INSERTED
#define SUDO_EVQ_INSERTED   0x01
#endif
#ifndef SUDO_EVQ_ACTIVE
#define SUDO_EVQ_ACTIVE     0x02
#endif
#ifndef SUDO_EVQ_TIMEOUTS
#define SUDO_EVQ_TIMEOUTS   0x02
#endif

/* Event loop flags */
#ifndef SUDO_EVLOOP_ONCE
#define SUDO_EVLOOP_ONCE    0x01
#endif
#ifndef SUDO_EVLOOP_NONBLOCK
#define SUDO_EVLOOP_NONBLOCK 0x02
#endif

/* Event base flags (internal) */
#ifndef SUDO_EVBASE_LOOPONCE
#define SUDO_EVBASE_LOOPONCE   SUDO_EVLOOP_ONCE
#endif
#ifndef SUDO_EVBASE_LOOPEXIT
#define SUDO_EVBASE_LOOPEXIT   0x02
#endif
#ifndef SUDO_EVBASE_LOOPBREAK
#define SUDO_EVBASE_LOOPBREAK  0x04
#endif
#ifndef SUDO_EVBASE_LOOPCONT
#define SUDO_EVBASE_LOOPCONT   0x08
#endif
#ifndef SUDO_EVBASE_GOT_EXIT
#define SUDO_EVBASE_GOT_EXIT   0x10
#endif
#ifndef SUDO_EVBASE_GOT_BREAK
#define SUDO_EVBASE_GOT_BREAK  0x20
#endif
#ifndef SUDO_EVBASE_GOT_MASK
#define SUDO_EVBASE_GOT_MASK   0xf0
#endif

/*
 * Event structures are defined in include/sudo.h.
 * This file implements the event loop using select() for macOS.
 */

/* Default event base when none is specified. */
static struct sudo_event_base *default_base;

/* Global signal base so handler can update signal_pending[]. */
static struct sudo_event_base *signal_base;

/* Forward declarations */
static void sudo_ev_init(struct sudo_event *ev, int fd, short events,
    sudo_ev_callback_t callback, void *closure);
static int sudo_ev_base_alloc_impl(struct sudo_event_base *base);
static void sudo_ev_base_free_impl(struct sudo_event_base *base);
static int sudo_ev_add_impl(struct sudo_event_base *base, struct sudo_event *ev);
static int sudo_ev_del_impl(struct sudo_event_base *base, struct sudo_event *ev);
static int sudo_ev_scan_impl(struct sudo_event_base *base, int flags);
int sudo_ev_pending(struct sudo_event *ev, int events, struct timespec *ts);

/*
 * ============================================================
 * Timespec helpers (if not provided by sudo.h)
 * ============================================================
 */
#ifndef sudo_timespecclear
#define sudo_timespecclear(ts)  ((ts)->tv_sec = (ts)->tv_nsec = 0)
#endif
#ifndef sudo_timespecisset
#define sudo_timespecisset(ts)  ((ts)->tv_sec || (ts)->tv_nsec)
#endif
#ifndef sudo_timespeccmp
#define sudo_timespeccmp(ts1, ts2, op)                  \
    (((ts1)->tv_sec == (ts2)->tv_sec) ?                 \
        ((ts1)->tv_nsec op (ts2)->tv_nsec) :            \
        ((ts1)->tv_sec op (ts2)->tv_sec))
#endif
#ifndef sudo_timespecadd
#define sudo_timespecadd(ts1, ts2, ts3)                 \
    do {                                                \
        (ts3)->tv_sec = (ts1)->tv_sec + (ts2)->tv_sec;  \
        (ts3)->tv_nsec = (ts1)->tv_nsec + (ts2)->tv_nsec; \
        while ((ts3)->tv_nsec >= 1000000000) {          \
            (ts3)->tv_sec++;                            \
            (ts3)->tv_nsec -= 1000000000;               \
        }                                               \
    } while (0)
#endif
#ifndef sudo_timespecsub
#define sudo_timespecsub(ts1, ts2, ts3)                 \
    do {                                                \
        (ts3)->tv_sec = (ts1)->tv_sec - (ts2)->tv_sec;  \
        (ts3)->tv_nsec = (ts1)->tv_nsec - (ts2)->tv_nsec; \
        while ((ts3)->tv_nsec < 0) {                    \
            (ts3)->tv_sec--;                            \
            (ts3)->tv_nsec += 1000000000;               \
        }                                               \
    } while (0)
#endif
#ifndef TIMEVAL_TO_TIMESPEC
#define TIMEVAL_TO_TIMESPEC(tv, ts) do {                \
    (ts)->tv_sec = (tv)->tv_sec;                        \
    (ts)->tv_nsec = (tv)->tv_usec * 1000;               \
} while (0)
#endif
#ifndef TIMESPEC_TO_TIMEVAL
#define TIMESPEC_TO_TIMEVAL(tv, ts) do {                \
    (tv)->tv_sec = (ts)->tv_sec;                        \
    (tv)->tv_usec = (ts)->tv_nsec / 1000;               \
} while (0)
#endif

/* sudo_gettime_mono implemented in util/util.c */

/*
 * ============================================================
 * select() backend implementation (from event_select.c)
 * ============================================================
 */

/*
 * Allocate fd_set storage for the select() backend.
 */
static int
sudo_ev_base_alloc_impl(struct sudo_event_base *base)
{
    base->maxfd = NFDBITS - 1;
    base->readfds_in = calloc(1, sizeof(fd_mask));
    base->writefds_in = calloc(1, sizeof(fd_mask));
    base->readfds_out = calloc(1, sizeof(fd_mask));
    base->writefds_out = calloc(1, sizeof(fd_mask));

    if (base->readfds_in == NULL || base->writefds_in == NULL ||
        base->readfds_out == NULL || base->writefds_out == NULL) {
        sudo_ev_base_free_impl(base);
        return -1;
    }
    return 0;
}

/*
 * Free fd_set storage for the select() backend.
 */
static void
sudo_ev_base_free_impl(struct sudo_event_base *base)
{
    free(base->readfds_in);
    free(base->writefds_in);
    free(base->readfds_out);
    free(base->writefds_out);
    base->readfds_in = NULL;
    base->writefds_in = NULL;
    base->readfds_out = NULL;
    base->writefds_out = NULL;
}

/*
 * Add an event's fd to the select() fd_sets, growing them as needed.
 */
static int
sudo_ev_add_impl(struct sudo_event_base *base, struct sudo_event *ev)
{
    /* If out of space in fd sets, realloc. */
    if (ev->fd > base->maxfd) {
        const int o = (base->maxfd + 1) / NFDBITS;
        const int n = howmany(ev->fd + 1, NFDBITS);
        const size_t used_bytes = o * sizeof(fd_mask);
        const size_t new_bytes = (n - o) * sizeof(fd_mask);
        fd_set *rfds_in, *wfds_in, *rfds_out, *wfds_out;

        rfds_in = reallocarray(base->readfds_in, n, sizeof(fd_mask));
        wfds_in = reallocarray(base->writefds_in, n, sizeof(fd_mask));
        rfds_out = reallocarray(base->readfds_out, n, sizeof(fd_mask));
        wfds_out = reallocarray(base->writefds_out, n, sizeof(fd_mask));
        if (rfds_in == NULL || wfds_in == NULL ||
            rfds_out == NULL || wfds_out == NULL) {
            free(rfds_in);
            free(wfds_in);
            free(rfds_out);
            free(wfds_out);
            return -1;
        }

        /* Clear newly allocated space. */
        memset((char *)rfds_in + used_bytes, 0, new_bytes);
        memset((char *)wfds_in + used_bytes, 0, new_bytes);
        memset((char *)rfds_out + used_bytes, 0, new_bytes);
        memset((char *)wfds_out + used_bytes, 0, new_bytes);

        /* Update base. */
        base->readfds_in = rfds_in;
        base->writefds_in = wfds_in;
        base->readfds_out = rfds_out;
        base->writefds_out = wfds_out;
        base->maxfd = (n * NFDBITS) - 1;
    }

    /* Set events and adjust high fd as needed. */
    if (ISSET(ev->events, SUDO_EV_READ))
        FD_SET(ev->fd, (fd_set *)base->readfds_in);
    if (ISSET(ev->events, SUDO_EV_WRITE))
        FD_SET(ev->fd, (fd_set *)base->writefds_in);
    if (ev->fd > base->highfd)
        base->highfd = ev->fd;

    return 0;
}

/*
 * Remove an event's fd from the select() fd_sets.
 */
static int
sudo_ev_del_impl(struct sudo_event_base *base, struct sudo_event *ev)
{
    if (ISSET(ev->events, SUDO_EV_READ))
        FD_CLR(ev->fd, (fd_set *)base->readfds_in);
    if (ISSET(ev->events, SUDO_EV_WRITE))
        FD_CLR(ev->fd, (fd_set *)base->writefds_in);
    if (base->highfd == ev->fd) {
        for (;;) {
            if (FD_ISSET(base->highfd, (fd_set *)base->readfds_in) ||
                FD_ISSET(base->highfd, (fd_set *)base->writefds_in))
                break;
            if (--base->highfd < 0)
                break;
        }
    }
    return 0;
}

/*
 * Wrapper around pselect()/select().
 * macOS has pselect(), so we use it directly.
 */
static int
sudo_ev_select(int nfds, fd_set *readfds, fd_set *writefds,
    fd_set *exceptfds, const struct timespec *timeout)
{
    return pselect(nfds, readfds, writefds, exceptfds, timeout, NULL);
}

/*
 * Scan for I/O events using select().
 * Called from the main event loop to detect ready file descriptors.
 * Also computes the timeout from the first entry in the timeouts queue.
 */
static int
sudo_ev_scan_impl(struct sudo_event_base *base, int flags)
{
    struct timespec now, ts, *timeout;
    struct sudo_event *ev;
    size_t setsize;
    int nready;

    if ((ev = TAILQ_FIRST(&base->timeouts)) != NULL) {
        sudo_gettime_mono(&now);
        sudo_timespecsub(&ev->timeout, &now, &ts);
        if (ts.tv_sec < 0)
            sudo_timespecclear(&ts);
        timeout = &ts;
    } else {
        if (ISSET(flags, SUDO_EVLOOP_NONBLOCK)) {
            sudo_timespecclear(&ts);
            timeout = &ts;
        } else {
            timeout = NULL;
        }
    }

    /* select() overwrites readfds/writefds so make a copy. */
    setsize = howmany(base->highfd + 1, NFDBITS) * sizeof(fd_mask);
    memcpy(base->readfds_out, base->readfds_in, setsize);
    memcpy(base->writefds_out, base->writefds_in, setsize);

    nready = sudo_ev_select(base->highfd + 1, base->readfds_out,
        base->writefds_out, NULL, timeout);
    switch (nready) {
    case -1:
        /* Error or interrupted by signal. */
        break;
    case 0:
        /* Front end will activate timeout events. */
        break;
    default:
        /* Activate each I/O event that fired. */
        TAILQ_FOREACH(ev, &base->events, entries) {
            if (ev->fd >= 0) {
                int what = 0;
                if (FD_ISSET(ev->fd, (fd_set *)base->readfds_out))
                    what |= (ev->events & SUDO_EV_READ);
                if (FD_ISSET(ev->fd, (fd_set *)base->writefds_out))
                    what |= (ev->events & SUDO_EV_WRITE);
                if (what != 0) {
                    ev->revents = what;
                    /* Add to active queue. */
                    TAILQ_INSERT_TAIL(&base->active, ev, active_entries);
                    SET(ev->flags, SUDO_EVQ_ACTIVE);
                }
            }
        }
        break;
    }
    return nready;
}

/*
 * ============================================================
 * Core event framework (from event.c)
 * ============================================================
 */

/*
 * Add an event to the base's active queue and mark it active.
 * This is called by sudo_ev_scan_impl() for I/O events.
 */
void
sudo_ev_activate(struct sudo_event_base *base, struct sudo_event *ev)
{
    TAILQ_INSERT_TAIL(&base->active, ev, active_entries);
    SET(ev->flags, SUDO_EVQ_ACTIVE);
}

/*
 * Remove an event from the base's active queue and mark it inactive.
 */
static inline void
sudo_ev_deactivate(struct sudo_event_base *base, struct sudo_event *ev)
{
    CLR(ev->flags, SUDO_EVQ_ACTIVE);
    TAILQ_REMOVE(&base->active, ev, active_entries);
}

/*
 * Clear out the base's active queue and mark all events as inactive.
 */
static void
sudo_ev_deactivate_all(struct sudo_event_base *base)
{
    struct sudo_event *ev;
    while ((ev = TAILQ_FIRST(&base->active)) != NULL)
        sudo_ev_deactivate(base, ev);
}

/*
 * Activate all signal events for which the corresponding signal_pending[]
 * flag is set.
 */
static void
sudo_ev_activate_sigevents(struct sudo_event_base *base)
{
    struct sudo_event *ev;
    sigset_t set, oset;
    int i;

    /*
     * We treat this as a critical section since the signal handler
     * could modify the siginfo[] entry.
     */
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, &oset);
    base->signal_caught = 0;
    for (i = 0; i < NSIG; i++) {
        if (!base->signal_pending[i])
            continue;
        base->signal_pending[i] = 0;
        TAILQ_FOREACH(ev, &base->signals[i], entries) {
            if (ISSET(ev->events, SUDO_EV_SIGINFO)) {
                struct sudo_ev_siginfo_container *sc = ev->closure;
                if (base->siginfo[i]->si_signo == 0) {
                    sc->siginfo = NULL;
                } else {
                    sc->siginfo = (siginfo_t *)sc->si_buf;
                    memcpy(sc->siginfo, base->siginfo[i], sizeof(siginfo_t));
                }
            }
            ev->revents = ev->events & (SUDO_EV_SIGNAL|SUDO_EV_SIGINFO);
            TAILQ_INSERT_TAIL(&base->active, ev, active_entries);
            SET(ev->flags, SUDO_EVQ_ACTIVE);
        }
    }
    sigprocmask(SIG_SETMASK, &oset, NULL);
}

/*
 * Internal callback for SUDO_EV_SIGNAL and SUDO_EV_SIGINFO.
 * Drains the signal pipe and activates pending signal events.
 */
static void
signal_pipe_cb(int fd, int what, void *v)
{
    struct sudo_event_base *base = v;
    unsigned char ch;
    ssize_t nread;

    while ((nread = read(fd, &ch, 1)) > 0) {
        /* ch contains the signal number */
    }
    /* Activate signal events. */
    sudo_ev_activate_sigevents(base);
}

/*
 * Signal handler for SUDO_EV_SIGNAL/SUDO_EV_SIGINFO.
 * Updates signal_pending[] and writes to the signal pipe to wake select().
 */
static void
sudo_ev_handler(int signo, siginfo_t *info, void *context)
{
    unsigned char ch = (unsigned char)signo;

    if (signal_base != NULL) {
        if (info == NULL)
            memset(signal_base->siginfo[signo], 0, sizeof(siginfo_t));
        else
            memcpy(signal_base->siginfo[signo], info, sizeof(siginfo_t));
        signal_base->signal_pending[signo] = 1;
        signal_base->signal_caught = 1;
        /* Wake up select() via the signal pipe. */
        (void)write(signal_base->signal_pipe[1], &ch, 1);
    }
}

/*
 * Initialize an event base's core fields and allocate select() backend.
 * Creates the signal pipe as non-blocking/close-on-exec.
 */
static int
sudo_ev_base_init(struct sudo_event_base *base)
{
    int i;

    TAILQ_INIT(&base->events);
    TAILQ_INIT(&base->timeouts);
    for (i = 0; i < NSIG; i++)
        TAILQ_INIT(&base->signals[i]);
    if (sudo_ev_base_alloc_impl(base) != 0)
        goto bad;
    /*
     * macOS does not have pipe2(), so use pipe() + fcntl().
     */
    if (pipe(base->signal_pipe) != 0)
        goto bad;
    if (fcntl(base->signal_pipe[0], F_SETFL, O_NONBLOCK) == -1 ||
        fcntl(base->signal_pipe[1], F_SETFL, O_NONBLOCK) == -1 ||
        fcntl(base->signal_pipe[0], F_SETFD, FD_CLOEXEC) == -1 ||
        fcntl(base->signal_pipe[1], F_SETFD, FD_CLOEXEC) == -1)
        goto bad;

    sudo_ev_init(&base->signal_event, base->signal_pipe[0],
        SUDO_EV_READ|SUDO_EV_PERSIST, signal_pipe_cb, base);

    return 0;
bad:
    sudo_ev_base_free_impl(base);
    return -1;
}

/*
 * Clear and fill in a struct sudo_event.
 */
static void
sudo_ev_init(struct sudo_event *ev, int fd, short events,
    sudo_ev_callback_t callback, void *closure)
{
    memset(ev, 0, sizeof(*ev));
    ev->fd = fd;
    ev->events = events & SUDO_EV_MASK;
    ev->pfd_idx = -1;
    ev->callback = callback;
    ev->closure = closure;
}

/*
 * ============================================================
 * Public API
 * ============================================================
 */

/*
 * Allocate a new event base.
 */
struct sudo_event_base *
sudo_ev_base_alloc(void)
{
    struct sudo_event_base *base;

    base = calloc(1, sizeof(*base));
    if (base == NULL)
        return NULL;
    if (sudo_ev_base_init(base) != 0) {
        free(base);
        return NULL;
    }
    return base;
}

/*
 * Free an event base, removing all events first.
 */
void
sudo_ev_base_free(struct sudo_event_base *base)
{
    struct sudo_event *ev, *next;
    int i;

    if (base == NULL)
        return;

    if (default_base == base)
        default_base = NULL;

    /* Remove any existing I/O events. */
    TAILQ_FOREACH_SAFE(ev, &base->events, entries, next) {
        sudo_ev_del(base, ev);
        ev->base = NULL;
    }
    /* Remove signal events and restore original handlers. */
    for (i = 0; i < NSIG; i++) {
        TAILQ_FOREACH_SAFE(ev, &base->signals[i], entries, next) {
            sudo_ev_del(base, ev);
            ev->base = NULL;
        }
        free(base->siginfo[i]);
        free(base->orig_handlers[i]);
    }
    sudo_ev_base_free_impl(base);
    close(base->signal_pipe[0]);
    close(base->signal_pipe[1]);
    free(base);
}

/*
 * Set a pre-allocated struct sudo_event.
 * Allocates space for siginfo_t for SUDO_EV_SIGINFO as needed.
 */
int
sudo_ev_set(struct sudo_event *ev, int fd, short events,
    sudo_ev_callback_t callback, void *closure)
{
    if (ISSET(events, SUDO_EV_SIGINFO)) {
        struct sudo_ev_siginfo_container *container =
            malloc(sizeof(*container) + sizeof(siginfo_t) - 1);
        if (container == NULL)
            return -1;
        container->closure = closure;
        closure = container;
    }
    sudo_ev_init(ev, fd, events, callback, closure);
    return 0;
}

/*
 * Allocate a new event.
 */
struct sudo_event *
sudo_ev_alloc(int fd, int events, sudo_ev_callback_t callback, void *closure)
{
    struct sudo_event *ev;

    ev = malloc(sizeof(*ev));
    if (ev == NULL)
        return NULL;
    if (sudo_ev_set(ev, fd, events, callback, closure) == -1) {
        free(ev);
        return NULL;
    }
    return ev;
}

/*
 * Free an event, removing it from its base if necessary.
 */
void
sudo_ev_free(struct sudo_event *ev)
{
    if (ev == NULL)
        return;
    if (ISSET(ev->flags, SUDO_EVQ_INSERTED))
        (void)sudo_ev_del(NULL, ev);
    if (ISSET(ev->events, SUDO_EV_SIGINFO))
        free(ev->closure);
    free(ev);
}

/*
 * Add a signal event to the event base.
 * Signal events are always persistent.
 */
static int
sudo_ev_add_signal(struct sudo_event_base *base, struct sudo_event *ev,
    bool tohead)
{
    const int signo = ev->fd;

    if (signo >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    if ((ev->events & ~(SUDO_EV_SIGNAL|SUDO_EV_SIGINFO|SUDO_EV_PERSIST)) != 0) {
        errno = EINVAL;
        return -1;
    }

    /* Allocate siginfo and orig_handler storage as needed. */
    if (base->siginfo[signo] == NULL) {
        base->siginfo[signo] = malloc(sizeof(*base->siginfo[signo]));
        if (base->siginfo[signo] == NULL)
            return -1;
    }
    if (base->orig_handlers[signo] == NULL) {
        base->orig_handlers[signo] =
            malloc(sizeof(*base->orig_handlers[signo]));
        if (base->orig_handlers[signo] == NULL)
            return -1;
    }

    /* Install our signal handler, saving the original. */
    if (TAILQ_EMPTY(&base->signals[signo])) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sigfillset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART|SA_SIGINFO;
        sa.sa_sigaction = sudo_ev_handler;
        if (sigaction(signo, &sa, base->orig_handlers[signo]) != 0)
            return -1;
        base->num_handlers++;
    }

    /* Insert signal event into the queue. */
    ev->base = base;
    if (tohead)
        TAILQ_INSERT_HEAD(&base->signals[signo], ev, entries);
    else
        TAILQ_INSERT_TAIL(&base->signals[signo], ev, entries);
    SET(ev->events, SUDO_EV_PERSIST);
    SET(ev->flags, SUDO_EVQ_INSERTED);

    /* Add the internal signal_pipe event on demand. */
    if (!ISSET(base->signal_event.flags, SUDO_EVQ_INSERTED))
        sudo_ev_add(base, &base->signal_event, NULL, true);

    /* Update global signal base. */
    signal_base = base;

    return 0;
}

/*
 * Add an event to the base, optionally with a timeout.
 * If the event is already inserted, only the timeout is updated.
 */
int
sudo_ev_add(struct sudo_event_base *base, struct sudo_event *ev,
    const struct timespec *timo, bool tohead)
{
    /* If no base specified, use existing or default. */
    if (base == NULL) {
        if (ev->base != NULL)
            base = ev->base;
        else if (default_base != NULL)
            base = default_base;
        else
            return -1;
    }

    /* Only add new events to the events list. */
    if (ISSET(ev->flags, SUDO_EVQ_INSERTED)) {
        /* If event no longer has a timeout, remove from timeouts queue. */
        if (timo == NULL && ISSET(ev->flags, SUDO_EVQ_TIMEOUTS)) {
            CLR(ev->flags, SUDO_EVQ_TIMEOUTS);
            TAILQ_REMOVE(&base->timeouts, ev, timeouts_entries);
        }
    } else {
        /* Special handling for signal events. */
        if (ev->events & (SUDO_EV_SIGNAL|SUDO_EV_SIGINFO))
            return sudo_ev_add_signal(base, ev, tohead);

        /* Add I/O event to the select() backend. */
        if (ev->events & (SUDO_EV_READ|SUDO_EV_WRITE)) {
            if (sudo_ev_add_impl(base, ev) != 0)
                return -1;
        }
        ev->base = base;
        if (tohead)
            TAILQ_INSERT_HEAD(&base->events, ev, entries);
        else
            TAILQ_INSERT_TAIL(&base->events, ev, entries);
        SET(ev->flags, SUDO_EVQ_INSERTED);
    }

    /* Timeouts can be changed for existing events. */
    if (timo != NULL) {
        struct sudo_event *evtmp;
        if (ISSET(ev->flags, SUDO_EVQ_TIMEOUTS))
            TAILQ_REMOVE(&base->timeouts, ev, timeouts_entries);
        /* Convert to absolute time and insert in sorted order; O(n). */
        sudo_gettime_mono(&ev->timeout);
        sudo_timespecadd(&ev->timeout, timo, &ev->timeout);
        TAILQ_FOREACH(evtmp, &base->timeouts, timeouts_entries) {
            if (sudo_timespeccmp(&ev->timeout, &evtmp->timeout, <))
                break;
        }
        if (evtmp != NULL)
            TAILQ_INSERT_BEFORE(evtmp, ev, timeouts_entries);
        else
            TAILQ_INSERT_TAIL(&base->timeouts, ev, timeouts_entries);
        SET(ev->flags, SUDO_EVQ_TIMEOUTS);
    }
    return 0;
}

/*
 * Remove an event from the base.
 * Handles I/O events, signal events, timeouts, and active queue.
 */
int
sudo_ev_del(struct sudo_event_base *base, struct sudo_event *ev)
{
    if (!ISSET(ev->flags, SUDO_EVQ_INSERTED))
        return 0;

    if (base == NULL) {
        if (ev->base == NULL)
            return -1;
        base = ev->base;
    } else if (base != ev->base) {
        return -1;
    }

    if (ev->events & (SUDO_EV_SIGNAL|SUDO_EV_SIGINFO)) {
        const int signo = ev->fd;

        TAILQ_REMOVE(&base->signals[signo], ev, entries);
        if (TAILQ_EMPTY(&base->signals[signo])) {
            if (sigaction(signo, base->orig_handlers[signo], NULL) != 0)
                return -1;
            base->num_handlers--;
        }
        if (base->num_handlers == 0)
            sudo_ev_del(base, &base->signal_event);
    } else {
        /* Remove from select() backend. */
        if (ev->events & (SUDO_EV_READ|SUDO_EV_WRITE)) {
            if (sudo_ev_del_impl(base, ev) != 0)
                return -1;
        }
        TAILQ_REMOVE(&base->events, ev, entries);
        if (ISSET(ev->flags, SUDO_EVQ_TIMEOUTS))
            TAILQ_REMOVE(&base->timeouts, ev, timeouts_entries);
    }

    /* Unlink from active list. */
    if (ISSET(ev->flags, SUDO_EVQ_ACTIVE))
        TAILQ_REMOVE(&base->active, ev, active_entries);

    /* Mark event unused. */
    ev->flags = 0;
    ev->pfd_idx = -1;

    return 0;
}

/*
 * Convenience: dispatch == loop with flags=0.
 */
int
sudo_ev_dispatch(struct sudo_event_base *base)
{
    return sudo_ev_loop(base, 0);
}

/*
 * Run the main event loop.
 * Returns 0 on success, 1 if no events registered, -1 on error.
 *
 * This is the critical path for exec_pty: it multiplexes I/O between
 * the user's terminal, the pty master, and any signal events.
 */
int
sudo_ev_loop(struct sudo_event_base *base, int flags)
{
    struct timespec now;
    struct sudo_event *ev;
    int nready, rc = 0;

    base->flags |= (flags & SUDO_EVLOOP_ONCE);
    base->flags &= (SUDO_EVBASE_LOOPEXIT|SUDO_EVBASE_LOOPONCE);

    for (;;) {
rescan:
        /* Make sure we have some events. */
        if (TAILQ_EMPTY(&base->events)) {
            rc = 1;
            break;
        }

        /* Call select() backend to scan for I/O events. */
        TAILQ_INIT(&base->active);
        nready = sudo_ev_scan_impl(base, flags);
        switch (nready) {
        case -1:
            if (errno == ENOMEM || errno == EAGAIN)
                continue;
            if (errno == EINTR) {
                if (base->signal_caught) {
                    signal_pipe_cb(base->signal_pipe[0], SUDO_EV_READ, base);
                    break;
                }
                continue;
            }
            rc = -1;
            goto done;
        case 0:
            /* Timed out, activate timeout events. */
            sudo_gettime_mono(&now);
            while ((ev = TAILQ_FIRST(&base->timeouts)) != NULL) {
                if (sudo_timespeccmp(&ev->timeout, &now, >))
                    break;
                CLR(ev->flags, SUDO_EVQ_TIMEOUTS);
                TAILQ_REMOVE(&base->timeouts, ev, timeouts_entries);
                ev->revents = SUDO_EV_TIMEOUT;
                TAILQ_INSERT_TAIL(&base->active, ev, active_entries);
                SET(ev->flags, SUDO_EVQ_ACTIVE);
            }
            if (ISSET(flags, SUDO_EVLOOP_NONBLOCK)) {
                if (TAILQ_EMPTY(&base->active))
                    goto done;
            }
            break;
        default:
            /* I/O events already activated by sudo_ev_scan_impl(). */
            break;
        }

        /*
         * Service each event in the active queue.
         */
        while ((ev = TAILQ_FIRST(&base->active)) != NULL) {
            sudo_ev_deactivate(base, ev);
            if (!ISSET(ev->events, SUDO_EV_PERSIST))
                sudo_ev_del(base, ev);
            ev->callback(ev->fd, ev->revents,
                ev->closure == sudo_ev_self_cbarg() ? ev : ev->closure);
            if (ISSET(base->flags, SUDO_EVBASE_LOOPBREAK)) {
                SET(base->flags, SUDO_EVBASE_GOT_BREAK);
                sudo_ev_deactivate_all(base);
                goto done;
            }
            if (ISSET(base->flags, SUDO_EVBASE_LOOPCONT)) {
                CLR(base->flags, SUDO_EVBASE_LOOPCONT);
                sudo_ev_deactivate_all(base);
                goto rescan;
            }
        }
        if (ISSET(base->flags, SUDO_EVBASE_LOOPONCE)) {
            if (ISSET(base->flags, SUDO_EVBASE_LOOPEXIT))
                SET(base->flags, SUDO_EVBASE_GOT_EXIT);
            sudo_ev_deactivate_all(base);
            break;
        }
    }
done:
    base->flags &= SUDO_EVBASE_GOT_MASK;
    return rc;
}

/*
 * Cause the event loop to exit after the current iteration completes.
 */
void
sudo_ev_loopexit(struct sudo_event_base *base)
{
    if (base == NULL) {
        if ((base = default_base) == NULL)
            return;
    }
    if (!ISSET(base->flags, SUDO_EVBASE_LOOPBREAK)) {
        CLR(base->flags, SUDO_EVBASE_LOOPCONT);
        SET(base->flags, (SUDO_EVBASE_LOOPEXIT|SUDO_EVBASE_LOOPONCE));
    }
}

/*
 * Break out of the event loop immediately.
 */
void
sudo_ev_loopbreak(struct sudo_event_base *base)
{
    if (base == NULL) {
        if ((base = default_base) == NULL)
            return;
    }
    CLR(base->flags, (SUDO_EVBASE_LOOPCONT|SUDO_EVBASE_LOOPEXIT|SUDO_EVBASE_LOOPONCE));
    SET(base->flags, SUDO_EVBASE_LOOPBREAK);
}

/*
 * Rescan events and restart the event loop.
 */
void
sudo_ev_loopcontinue(struct sudo_event_base *base)
{
    if (base == NULL) {
        if ((base = default_base) == NULL)
            return;
    }
    if (!ISSET(base->flags, SUDO_EVBASE_LOOPONCE|SUDO_EVBASE_LOOPBREAK))
        SET(base->flags, SUDO_EVBASE_LOOPCONT);
}

/*
 * Returns true if event loop stopped due to sudo_ev_loopexit().
 */
bool
sudo_ev_got_exit(struct sudo_event_base *base)
{
    if (base == NULL) {
        if ((base = default_base) == NULL)
            return false;
    }
    return ISSET(base->flags, SUDO_EVBASE_GOT_EXIT) != 0;
}

/*
 * Returns true if event loop stopped due to sudo_ev_loopbreak().
 */
bool
sudo_ev_got_break(struct sudo_event_base *base)
{
    if (base == NULL) {
        if ((base = default_base) == NULL)
            return false;
    }
    return ISSET(base->flags, SUDO_EVBASE_GOT_BREAK) != 0;
}

/*
 * Return the remaining timeout for an event, if any.
 */
int
sudo_ev_get_timeleft(struct sudo_event *ev, struct timespec *ts)
{
    sudo_timespecclear(ts);
    if (sudo_ev_pending(ev, SUDO_EV_TIMEOUT, ts) != SUDO_EV_TIMEOUT)
        return -1;
    return 0;
}

/*
 * Return pending event types.
 * If SUDO_EV_TIMEOUT is pending, fill in remaining time in ts.
 */
int
sudo_ev_pending(struct sudo_event *ev, int events, struct timespec *ts)
{
    int ret;

    if (!ISSET(ev->flags, SUDO_EVQ_INSERTED))
        return 0;

    ret = ev->events & events;
    CLR(ret, SUDO_EV_TIMEOUT);
    if (ISSET(ev->flags, SUDO_EVQ_TIMEOUTS) && ISSET(events, SUDO_EV_TIMEOUT)) {
        ret |= SUDO_EV_TIMEOUT;
        if (ts != NULL) {
            struct timespec now;
            sudo_gettime_mono(&now);
            sudo_timespecsub(&ev->timeout, &now, ts);
            if (ts->tv_sec < 0)
                sudo_timespecclear(ts);
        }
    }
    return ret;
}
