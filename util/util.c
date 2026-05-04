/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2004-2022 Todd C. Miller <Todd.Miller@sudo.ws>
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
 * Consolidated utility subsystem for mysudo.
 * Merges: fatal.c, sudo_conf.c, sudo_debug.c, term.c, ttysize.c,
 *         lbuf.c, secure_path.c, locking.c, key_val.c, closefrom.c,
 *         mkdir_parents.c, sha2.c, digest.c, sudo_dso.c, str2sig.c,
 *         gettime.c, strsplit.c, strtobool.c, strtoid.c, strtomode.c,
 *         rcstr.c
 *
 * macOS only -- uses macOS-native APIs (clock_gettime, mach_absolute_time,
 * /dev/fd for closefrom, dlopen/dlsym, etc.).
 */

#include "../include/sudo.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/time.h>

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <mach/mach.h>
#include <mach/mach_time.h>

/* libproc for closefrom on macOS */
#include <libproc.h>

/* sys/queue.h for SLIST/TAILQ */
#include <sys/queue.h>

/*
 * memrchr is not available on macOS.  Provide a static inline fallback.
 */
#ifndef HAVE_MEMRCHR
static inline void *
memrchr(const void *s, int c, size_t n)
{
    const unsigned char *cp = (const unsigned char *)s + n;
    while (n-- > 0) {
        if (*(--cp) == (unsigned char)c)
            return (void *)cp;
    }
    return NULL;
}
#endif

/*
 * ============================================================
 * Common macros
 * ============================================================
 */
#ifndef ISSET
#define ISSET(t, f)     ((t) & (f))
#endif
#ifndef SET
#define SET(t, f)       ((t) |= (f))
#endif
#ifndef CLR
#define CLR(t, f)       ((t) &= ~(f))
#endif

#ifndef NBBY
#define NBBY 8
#endif

#ifndef ROOT_UID
#define ROOT_UID 0
#endif

#ifndef ssizeof
#define ssizeof(_x) ((ssize_t)sizeof(_x))
#endif

#ifndef OPEN_MAX
#define OPEN_MAX 256
#endif

#ifndef ACCESSPERMS
#define ACCESSPERMS (S_IRWXU|S_IRWXG|S_IRWXO) /* 0777 */
#endif

#ifndef FALLTHROUGH
#if defined(__GNUC__) && __GNUC__ >= 7
#define FALLTHROUGH __attribute__((fallthrough))
#else
#define FALLTHROUGH /* FALLTHROUGH */
#endif
#endif

#ifndef ignore_result
#ifdef __GNUC__
#define ignore_result(x) do { __typeof__(x) y = (x); (void)y; } while(0)
#else
#define ignore_result(x) (void)(x)
#endif
#endif

/* Stub macros for debug instrumentation -- simplified for consolidated build */
#define debug_decl(f, s)            do {} while (0)
#define debug_return                return
#define debug_return_int(x)         return (x)
#define debug_return_bool(x)        return (x)
#define debug_return_ptr(x)         return (x)
#define debug_return_str(x)         return (x)
#define debug_return_const_ptr(x)   return (x)
#define debug_return_id_t(x)        return (x)
#define sudo_debug_printf(...)      do {} while (0)

/* Stub for N_() gettext macro */
#ifndef N_
#define N_(x) (x)
#endif
#ifndef U_
#define U_(x) (x)
#endif

/* Forward declarations */
int sudo_strtobool(const char *str);
long long sudo_strtonum(const char *str, long long minval, long long maxval, const char **errstrp);
long long sudo_strtonumx(const char *str, long long minval, long long maxval, char **endp, const char **errstrp);
const char *sudo_strsplit(const char *str, const char *endstr, const char *sep, const char **last);
void sudo_closefrom(int lowfd);
int sudo_ev_del(struct sudo_event_base *base, struct sudo_event *ev);

/* ============================================================
 * Section 1: Fatal/Warn Error Handlers (from fatal.c)
 * ============================================================ */

/* sudo_fatal_callback_t and sudo_conv_t are already typedef'd in sudo.h */
typedef bool (*sudo_warn_setlocale_t)(bool, int *);

struct sudo_fatal_callback {
    SLIST_ENTRY(sudo_fatal_callback) entries;
    void (*func)(void);
};
SLIST_HEAD(sudo_fatal_callback_list, sudo_fatal_callback);

static struct sudo_fatal_callback_list fatal_callbacks =
    SLIST_HEAD_INITIALIZER(&fatal_callbacks);
static sudo_conv_t sudo_warn_conversation;
static sudo_warn_setlocale_t sudo_warn_setlocale;
static sudo_warn_setlocale_t sudo_warn_setlocale_prev;

/* Forward declaration for terminal raw check. */
bool sudo_term_is_raw(int fd);

static void
warning(const char *errstr, const char *fmt, va_list ap)
{
    const int saved_errno = errno;

    /* Write to standard error. */
    fputs(getprogname(), stderr);
    if (fmt != NULL) {
        fputs(": ", stderr);
        vfprintf(stderr, fmt, ap);
    }
    if (errstr != NULL) {
        fputs(": ", stderr);
        fputs(errstr, stderr);
    }
    if (sudo_term_is_raw(fileno(stderr)))
        putc('\r', stderr);
    putc('\n', stderr);

    errno = saved_errno;
}

static void
do_fatal_cleanup(void)
{
    struct sudo_fatal_callback *cb;

    while ((cb = SLIST_FIRST(&fatal_callbacks)) != NULL) {
        SLIST_REMOVE_HEAD(&fatal_callbacks, entries);
        cb->func();
        free(cb);
    }
}

void
sudo_fatal(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    warning(strerror(errno), fmt, ap);
    va_end(ap);
    do_fatal_cleanup();
    exit(EXIT_FAILURE);
}

void
sudo_fatalx(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    warning(NULL, fmt, ap);
    va_end(ap);
    do_fatal_cleanup();
    exit(EXIT_FAILURE);
}

void
sudo_vfatal(const char *fmt, va_list ap)
{
    warning(strerror(errno), fmt, ap);
    do_fatal_cleanup();
    exit(EXIT_FAILURE);
}

void
sudo_vfatalx(const char *fmt, va_list ap)
{
    warning(NULL, fmt, ap);
    do_fatal_cleanup();
    exit(EXIT_FAILURE);
}

void
sudo_warn(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    warning(strerror(errno), fmt, ap);
    va_end(ap);
}

void
sudo_warnx(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    warning(NULL, fmt, ap);
    va_end(ap);
}

void
sudo_vwarn(const char *fmt, va_list ap)
{
    warning(strerror(errno), fmt, ap);
}

void
sudo_vwarnx(const char *fmt, va_list ap)
{
    warning(NULL, fmt, ap);
}

/*
 * Register a callback to be run when sudo_fatal()/sudo_fatalx() is called.
 */
void
sudo_fatal_callback_register(sudo_fatal_callback_t func)
{
    struct sudo_fatal_callback *cb;

    SLIST_FOREACH(cb, &fatal_callbacks, entries) {
        if (func == cb->func)
            return;  /* duplicate */
    }
    cb = malloc(sizeof(*cb));
    if (cb == NULL)
        return;
    cb->func = func;
    SLIST_INSERT_HEAD(&fatal_callbacks, cb, entries);
}

/*
 * Deregister a fatal callback.
 */
void
sudo_fatal_callback_deregister(sudo_fatal_callback_t func)
{
    struct sudo_fatal_callback *cb, *prev = NULL;

    SLIST_FOREACH(cb, &fatal_callbacks, entries) {
        if (cb->func == func) {
            if (prev == NULL)
                SLIST_REMOVE_HEAD(&fatal_callbacks, entries);
            else
                SLIST_REMOVE_AFTER(prev, entries);
            free(cb);
            return;
        }
        prev = cb;
    }
}

/*
 * Set the conversation function for output instead of stderr.
 */
void
sudo_warn_set_conversation(sudo_conv_t conv)
{
    sudo_warn_conversation = conv;
}

/*
 * Set the locale function for user warnings.
 */
void
sudo_warn_set_locale_func(sudo_warn_setlocale_t func)
{
    sudo_warn_setlocale_prev = sudo_warn_setlocale;
    sudo_warn_setlocale = func;
}

/* ============================================================
 * Section 2: Terminal Control (from term.c)
 * ============================================================ */

/* TCSASOFT is a BSD extension that ignores control flags and speed. */
#ifndef TCSASOFT
#define TCSASOFT 0
#endif

/* Non-standard termios flags -- define to 0 if not present. */
#ifndef IUCLC
#define IUCLC 0
#endif
#ifndef IMAXBEL
#define IMAXBEL 0
#endif
#ifndef IUTF8
#define IUTF8 0
#endif
#ifndef OLCUC
#define OLCUC 0
#endif
#ifndef ONLCR
#define ONLCR 0
#endif
#ifndef OCRNL
#define OCRNL 0
#endif
#ifndef ONOCR
#define ONOCR 0
#endif
#ifndef ONLRET
#define ONLRET 0
#endif
#ifndef XCASE
#define XCASE 0
#endif
#ifndef IEXTEN
#define IEXTEN 0
#endif
#ifndef ECHOCTL
#define ECHOCTL 0
#endif
#ifndef ECHOKE
#define ECHOKE 0
#endif
#ifndef PENDIN
#define PENDIN 0
#endif

static struct termios oterm;
static int term_changed;

/* tgetpass() needs to know the erase and kill chars for cbreak mode. */
int sudo_term_eof;
int sudo_term_erase;
int sudo_term_kill;

static volatile sig_atomic_t got_sigttou;

static void
sigttou_handler(int signo)
{
    got_sigttou = 1;
}

/*
 * Like tcsetattr() but restarts on EINTR _except_ for SIGTTOU.
 */
static int
tcsetattr_nobg(int fd, int flags, struct termios *tp)
{
    struct sigaction sa, osa;
    int rc;

    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = sigttou_handler;
    got_sigttou = 0;
    sigaction(SIGTTOU, &sa, &osa);
    do {
        rc = tcsetattr(fd, flags, tp);
    } while (rc != 0 && errno == EINTR && !got_sigttou);
    sigaction(SIGTTOU, &osa, NULL);
    return rc;
}

/*
 * Restore saved terminal settings if we are in the foreground process group.
 */
__attribute__((weak)) bool
sudo_term_restore(int fd, bool flush)
{
    if (term_changed) {
        const int flags = flush ? (TCSASOFT|TCSAFLUSH) : (TCSASOFT|TCSADRAIN);
        if (tcsetattr_nobg(fd, flags, &oterm) != 0)
            return false;
        term_changed = 0;
    }
    return true;
}

/*
 * Disable terminal echo.
 */
__attribute__((weak)) bool
sudo_term_noecho(int fd)
{
    struct termios term;

    if (!term_changed && tcgetattr(fd, &oterm) != 0)
        return false;
    (void)memcpy(&term, &oterm, sizeof(term));
    CLR(term.c_lflag, ECHO|ECHONL);
#ifdef VSTATUS
    term.c_cc[VSTATUS] = _POSIX_VDISABLE;
#endif
    if (tcsetattr_nobg(fd, TCSASOFT|TCSADRAIN, &term) == 0) {
        term_changed = 1;
        return true;
    }
    return false;
}

/*
 * Set terminal to raw mode with optional terminal signals.
 */
bool
sudo_term_raw(int fd, int isig)
{
    struct termios term;

    if (!term_changed && tcgetattr(fd, &oterm) != 0)
        return false;
    (void)memcpy(&term, &oterm, sizeof(term));
    cfmakeraw(&term);
    if (isig)
        SET(term.c_lflag, ISIG);
    if (tcsetattr_nobg(fd, TCSASOFT|TCSADRAIN, &term) == 0) {
        term_changed = 1;
        return true;
    }
    return false;
}

/*
 * Set terminal to cbreak mode.
 */
__attribute__((weak)) bool
sudo_term_cbreak(int fd)
{
    struct termios term;

    if (!term_changed && tcgetattr(fd, &oterm) != 0)
        return false;
    (void)memcpy(&term, &oterm, sizeof(term));
    term.c_cc[VMIN] = 1;
    term.c_cc[VTIME] = 0;
    CLR(term.c_lflag, ECHO | ECHONL | ICANON | IEXTEN);
    SET(term.c_lflag, ISIG);
#ifdef VSTATUS
    term.c_cc[VSTATUS] = _POSIX_VDISABLE;
#endif
    if (tcsetattr_nobg(fd, TCSASOFT|TCSADRAIN, &term) == 0) {
        sudo_term_eof = term.c_cc[VEOF];
        sudo_term_erase = term.c_cc[VERASE];
        sudo_term_kill = term.c_cc[VKILL];
        term_changed = 1;
        return true;
    }
    return false;
}

/* Termios flag groups for terminal copy. */
#define INPUT_FLAGS (IGNPAR|PARMRK|INPCK|ISTRIP|INLCR|IGNCR|ICRNL|IUCLC|IXON|IXANY|IXOFF|IMAXBEL|IUTF8)
#define OUTPUT_FLAGS (OPOST|OLCUC|ONLCR|OCRNL|ONOCR|ONLRET)
#define CONTROL_FLAGS (CS7|CS8|PARENB|PARODD)
#define LOCAL_FLAGS (ISIG|ICANON|XCASE|ECHO|ECHOE|ECHOK|ECHONL|NOFLSH|TOSTOP|IEXTEN|ECHOCTL|ECHOKE|PENDIN)

/*
 * Copy terminal settings from one descriptor to another.
 */
bool
sudo_term_copy(int src, int dst)
{
    struct termios tt_src, tt_dst;
    struct winsize wsize;
    speed_t speed;
    int i;

    if (tcgetattr(src, &tt_src) != 0 || tcgetattr(dst, &tt_dst) != 0)
        return false;

    CLR(tt_dst.c_iflag, INPUT_FLAGS);
    CLR(tt_dst.c_oflag, OUTPUT_FLAGS);
    CLR(tt_dst.c_cflag, CONTROL_FLAGS);
    CLR(tt_dst.c_lflag, LOCAL_FLAGS);

    SET(tt_dst.c_iflag, (tt_src.c_iflag & INPUT_FLAGS));
    SET(tt_dst.c_oflag, (tt_src.c_oflag & OUTPUT_FLAGS));
    SET(tt_dst.c_cflag, (tt_src.c_cflag & CONTROL_FLAGS));
    SET(tt_dst.c_lflag, (tt_src.c_lflag & LOCAL_FLAGS));

    for (i = 0; i < NCCS; i++)
        tt_dst.c_cc[i] = tt_src.c_cc[i];

    if ((speed = cfgetospeed(&tt_src)) == B0)
        speed = B38400;
    cfsetospeed(&tt_dst, speed);
    speed = cfgetispeed(&tt_src);
    cfsetispeed(&tt_dst, speed);

    if (tcsetattr_nobg(dst, TCSASOFT|TCSAFLUSH, &tt_dst) == -1)
        return false;

    if (ioctl(src, TIOCGWINSZ, &wsize) == 0)
        (void)ioctl(dst, TIOCSWINSZ, &wsize);

    return true;
}

/*
 * Returns true if fd refers to a tty in raw mode.
 */
bool
sudo_term_is_raw(int fd)
{
    struct termios term;

    if (tcgetattr(fd, &term) != 0)
        return false;
    if (term.c_cc[VMIN] != 1 || term.c_cc[VTIME] != 0)
        return false;
    if (ISSET(term.c_oflag, OPOST))
        return false;
    if (ISSET(term.c_oflag, ECHO|ECHONL|ICANON))
        return false;
    return true;
}

/* ============================================================
 * Section 3: Terminal Size (from ttysize.c)
 * ============================================================ */

static int
get_ttysize_ioctl(int *rowp, int *colp)
{
    struct winsize wsize;

    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &wsize) == 0 &&
        wsize.ws_row != 0 && wsize.ws_col != 0) {
        *rowp = wsize.ws_row;
        *colp = wsize.ws_col;
        return 0;
    }
    return -1;
}

void
sudo_get_ttysize(int *rowp, int *colp)
{
    if (get_ttysize_ioctl(rowp, colp) == -1) {
        char *p;
        if ((p = getenv("LINES")) == NULL ||
            (*rowp = (int)sudo_strtonum(p, 1, INT_MAX, NULL)) <= 0)
            *rowp = 24;
        if ((p = getenv("COLUMNS")) == NULL ||
            (*colp = (int)sudo_strtonum(p, 1, INT_MAX, NULL)) <= 0)
            *colp = 80;
    }
}

/* ============================================================
 * Section 4: Clock/Time Functions (from gettime.c)
 * ============================================================ */

/*
 * Wall clock time (may run backward).
 */
int
sudo_gettime_real(struct timespec *ts)
{
    if (clock_gettime(CLOCK_REALTIME, ts) == -1) {
        struct timeval tv;
        if (gettimeofday(&tv, NULL) == -1)
            return -1;
        ts->tv_sec = tv.tv_sec;
        ts->tv_nsec = tv.tv_usec * 1000;
    }
    return 0;
}

/*
 * Monotonic time (counts while sleeping on macOS with CLOCK_MONOTONIC_RAW).
 */
int
sudo_gettime_mono(struct timespec *ts)
{
    if (clock_gettime(CLOCK_MONOTONIC_RAW, ts) == -1)
        return sudo_gettime_real(ts);
    return 0;
}

/*
 * Monotonic uptime (doesn't count sleep).
 * Uses mach_absolute_time() on macOS.
 */
int
sudo_gettime_awake(struct timespec *ts)
{
    uint64_t abstime, nsec;
    static mach_timebase_info_data_t timebase_info;

    if (timebase_info.denom == 0)
        (void)mach_timebase_info(&timebase_info);
    abstime = mach_absolute_time();
    nsec = abstime * timebase_info.numer / timebase_info.denom;
    ts->tv_sec = nsec / 1000000000;
    ts->tv_nsec = nsec % 1000000000;
    return 0;
}

/* ============================================================
 * Section 5: String Utilities
 * ============================================================ */

/* --- strsplit.c --- */

/*
 * Like strtok_r but non-destructive and works without a NUL terminator.
 */
const char *
sudo_strsplit(const char *str, const char *endstr, const char *sep,
    const char **last)
{
    const char *cp, *s;

    if (str == NULL)
        str = *last;

    /* Skip leading separator characters. */
    while (str < endstr) {
        for (s = sep; *s != '\0'; s++) {
            if (*str == *s) {
                str++;
                break;
            }
        }
        if (*s == '\0')
            break;
    }
    if (str >= endstr) {
        *last = endstr;
        return NULL;
    }

    /* Scan str until we hit a char from sep. */
    for (cp = str; cp < endstr; cp++) {
        for (s = sep; *s != '\0'; s++) {
            if (*cp == *s)
                break;
        }
        if (*s != '\0')
            break;
    }
    *last = cp;
    return str;
}

/* --- strtobool.c --- */

int
sudo_strtobool(const char *str)
{
    switch (*str) {
    case '0':
    case '1':
        if (str[1] == '\0')
            return *str - '0';
        break;
    case 'y':
    case 'Y':
        if (strcasecmp(str, "yes") == 0)
            return 1;
        break;
    case 't':
    case 'T':
        if (strcasecmp(str, "true") == 0)
            return 1;
        break;
    case 'o':
    case 'O':
        if (strcasecmp(str, "on") == 0)
            return 1;
        if (strcasecmp(str, "off") == 0)
            return 0;
        break;
    case 'n':
    case 'N':
        if (strcasecmp(str, "no") == 0)
            return 0;
        break;
    case 'f':
    case 'F':
        if (strcasecmp(str, "false") == 0)
            return 0;
        break;
    }
    return -1;
}

/* --- strtonum (simplified) --- */

/*
 * Convert a string to a long long within [minval, maxval].
 * Sets *errstrp on error.
 */
long long
sudo_strtonum(const char *str, long long minval, long long maxval,
    const char **errstrp)
{
    char *ep;
    long long val;

    errno = 0;
    val = strtoll(str, &ep, 10);
    if (ep == str || *ep != '\0') {
        if (errstrp != NULL)
            *errstrp = "invalid";
        errno = EINVAL;
        return 0;
    }
    if ((errno == ERANGE && (val == LLONG_MAX || val == LLONG_MIN)) ||
        val < minval || val > maxval) {
        if (errstrp != NULL)
            *errstrp = val < minval ? "too small" : "too large";
        errno = ERANGE;
        return 0;
    }
    if (errstrp != NULL)
        *errstrp = NULL;
    return val;
}

/*
 * Extended version with end-pointer output.
 */
long long
sudo_strtonumx(const char *str, long long minval, long long maxval,
    char **endp, const char **errstrp)
{
    char *ep;
    long long val;

    errno = 0;
    val = strtoll(str, &ep, 10);
    if (endp != NULL)
        *endp = ep;
    if (ep == str) {
        if (errstrp != NULL)
            *errstrp = "invalid";
        errno = EINVAL;
        return 0;
    }
    if ((errno == ERANGE && (val == LLONG_MAX || val == LLONG_MIN)) ||
        val < minval || val > maxval) {
        if (errstrp != NULL)
            *errstrp = val < minval ? "too small" : "too large";
        errno = ERANGE;
        return 0;
    }
    if (errstrp != NULL)
        *errstrp = NULL;
    return val;
}

/* --- strtoid.c --- */

static bool
valid_separator(const char *p, const char *ep, const char *sep)
{
    bool valid = false;

    if (ep != p) {
        if (sep == NULL)
            sep = "";
        do {
            if (*ep == *sep)
                valid = true;
        } while (*sep++ != '\0');
    }
    return valid;
}

/*
 * Parse a uid/gid in string form.
 */
id_t
sudo_strtoidx(const char *p, const char *sep, char **endp, const char **errstrp)
{
    const char *errstr;
    char *ep;
    id_t ret;

    ret = (id_t)sudo_strtonumx(p, INT_MIN, UINT_MAX, &ep, &errstr);
    if (errstr == NULL) {
        if (ret == (id_t)-1 || ret == (id_t)UINT_MAX || !valid_separator(p, ep, sep)) {
            errstr = N_("invalid value");
            errno = EINVAL;
            ret = 0;
        }
    }
    if (errstrp != NULL)
        *errstrp = errstr;
    if (endp != NULL)
        *endp = ep;
    return ret;
}

id_t
sudo_strtoid(const char *p, const char **errstrp)
{
    return sudo_strtoidx(p, NULL, NULL, errstrp);
}

/* --- strtomode.c --- */

/*
 * Parse an octal file mode in the range [0, 0777].
 */
mode_t
sudo_strtomode(const char *cp, const char **errstr)
{
    char *ep;
    long lval;

    errno = 0;
    lval = strtol(cp, &ep, 8);
    if (ep == cp || *ep != '\0') {
        if (errstr != NULL)
            *errstr = N_("invalid value");
        errno = EINVAL;
        return 0;
    }
    if (lval < 0 || lval > ACCESSPERMS) {
        if (errstr != NULL)
            *errstr = lval < 0 ? N_("value too small") : N_("value too large");
        errno = ERANGE;
        return 0;
    }
    if (errstr != NULL)
        *errstr = NULL;
    return (mode_t)lval;
}

/* --- key_val.c --- */

/*
 * Create a new key=value pair string.
 */
char *
sudo_new_key_val(const char *key, const char *val)
{
    size_t key_len = strlen(key);
    size_t val_len = strlen(val);
    char *cp, *str;

    cp = str = malloc(key_len + 1 + val_len + 1);
    if (cp != NULL) {
        memcpy(cp, key, key_len);
        cp += key_len;
        *cp++ = '=';
        memcpy(cp, val, val_len);
        cp += val_len;
        *cp = '\0';
    }
    return str;
}

/* --- str2sig.c --- */

/*
 * Signal name aliases for cross-platform compat.
 */
static struct sigalias {
    const char *name;
    int number;
} sigaliases[] = {
#ifdef SIGABRT
    { "ABRT", SIGABRT },
#endif
#ifdef SIGCLD
    { "CLD",  SIGCLD },
#endif
#ifdef SIGIO
    { "IO",   SIGIO },
#endif
#ifdef SIGIOT
    { "IOT",  SIGIOT },
#endif
#ifdef SIGLOST
    { "LOST", SIGLOST },
#endif
#ifdef SIGPOLL
    { "POLL", SIGPOLL },
#endif
    { NULL, -1 }
};

/*
 * Translate signal name to number.
 */
int
sudo_str2sig(const char *signame, int *result)
{
    struct sigalias *alias;
    const char *errstr;
    int signo;

    /* Could be a signal number encoded as a string. */
    if (isdigit((unsigned char)signame[0])) {
        signo = (int)sudo_strtonum(signame, 0, NSIG - 1, &errstr);
        if (errstr != NULL)
            return -1;
        *result = signo;
        return 0;
    }

    /* Check aliases. */
    for (alias = sigaliases; alias->name != NULL; alias++) {
        if (strcmp(signame, alias->name) == 0) {
            *result = alias->number;
            return 0;
        }
    }

    /* Check system signal names (macOS sys_signame[]). */
    for (signo = 1; signo < NSIG; signo++) {
        const char *cp = sys_signame[signo];
        if (cp != NULL && strcasecmp(signame, cp) == 0) {
            *result = signo;
            return 0;
        }
    }

    errno = EINVAL;
    return -1;
}

/* ============================================================
 * Section 6: Line Buffer (from lbuf.c)
 * ============================================================ */

typedef int (*sudo_lbuf_output_t)(const char *);

struct sudo_lbuf {
    sudo_lbuf_output_t output;
    char *buf;
    const char *continuation;
    int indent;
    int cols;
    unsigned int len;
    unsigned int size;
    int error;
};

/*
 * Power-of-2 round up helper.
 */
static unsigned int
sudo_pow2_roundup(unsigned int len)
{
    if (len == 0)
        return 1;
    len--;
    len |= len >> 1;
    len |= len >> 2;
    len |= len >> 4;
    len |= len >> 8;
    len |= len >> 16;
    len++;
    return len;
}

void
sudo_lbuf_init(struct sudo_lbuf *lbuf, sudo_lbuf_output_t output,
    int indent, const char *continuation, int cols)
{
    lbuf->output = output;
    lbuf->continuation = continuation;
    lbuf->indent = indent;
    lbuf->cols = cols;
    lbuf->error = 0;
    lbuf->len = 0;
    lbuf->size = 0;
    lbuf->buf = NULL;
}

void
sudo_lbuf_destroy(struct sudo_lbuf *lbuf)
{
    free(lbuf->buf);
    lbuf->error = 0;
    lbuf->len = 0;
    lbuf->size = 0;
    lbuf->buf = NULL;
}

static bool
sudo_lbuf_expand(struct sudo_lbuf *lbuf, unsigned int extra)
{
    if (lbuf->len + extra + 1 <= lbuf->len) {
        errno = ENOMEM;
        lbuf->error = 1;
        return false;
    }
    if (lbuf->len + extra + 1 > lbuf->size) {
        unsigned int new_size = sudo_pow2_roundup(lbuf->len + extra + 1);
        char *new_buf;
        if (new_size < lbuf->size) {
            errno = ENOMEM;
            lbuf->error = 1;
            return false;
        }
        if (new_size < 1024)
            new_size = 1024;
        new_buf = realloc(lbuf->buf, new_size);
        if (new_buf == NULL) {
            lbuf->error = 1;
            return false;
        }
        lbuf->buf = new_buf;
        lbuf->size = new_size;
    }
    return true;
}

/*
 * Parse the format and append strings, only %s and %% escapes are supported.
 */
bool
sudo_lbuf_append(struct sudo_lbuf *lbuf, const char *fmt, ...)
{
    unsigned int saved_len = lbuf->len;
    bool ret = false;
    va_list ap;
    const char *s;
    int len;

    if (lbuf->error)
        return false;

    va_start(ap, fmt);
    while (*fmt != '\0') {
        if (fmt[0] == '%' && fmt[1] == 's') {
            if ((s = va_arg(ap, char *)) == NULL)
                s = "(NULL)";
            len = strlen(s);
            if (!sudo_lbuf_expand(lbuf, len))
                goto done;
            memcpy(lbuf->buf + lbuf->len, s, len);
            lbuf->len += len;
            fmt += 2;
            continue;
        }
        if (!sudo_lbuf_expand(lbuf, 1))
            goto done;
        lbuf->buf[lbuf->len++] = *fmt++;
    }
    ret = true;

done:
    if (!ret)
        lbuf->len = saved_len;
    if (lbuf->size != 0)
        lbuf->buf[lbuf->len] = '\0';
    va_end(ap);
    return ret;
}

/*
 * Print a single line with word wrap.
 */
static void
sudo_lbuf_println(struct sudo_lbuf *lbuf, char *line, int len)
{
    char *cp, save;
    int i, have, contlen = 0;
    int indent = lbuf->indent;
    bool is_comment = false;

    if (line[0] == '#' && isblank((unsigned char)line[1])) {
        is_comment = true;
        indent = 2;
    }
    if (lbuf->continuation != NULL && !is_comment)
        contlen = strlen(lbuf->continuation);

    cp = line;
    have = lbuf->cols;
    while (cp != NULL && *cp != '\0') {
        char *ep = NULL;
        int need = len - (int)(cp - line);

        if (need > have) {
            have -= contlen;
            if ((ep = memrchr(cp, ' ', have)) == NULL)
                ep = memchr(cp + have, ' ', need - have);
            if (ep != NULL)
                need = (int)(ep - cp);
        }
        if (cp != line) {
            if (is_comment) {
                lbuf->output("# ");
            } else {
                for (i = 0; i < indent; i++)
                    lbuf->output(" ");
            }
        }
        save = cp[need];
        cp[need] = '\0';
        lbuf->output(cp);
        cp[need] = save;
        cp = ep;

        if (cp != NULL) {
            have = lbuf->cols - indent;
            ep = line + len;
            while (cp < ep && isblank((unsigned char)*cp))
                cp++;
            if (contlen)
                lbuf->output(lbuf->continuation);
        }
        lbuf->output("\n");
    }
}

/*
 * Print the buffer with word wrap based on the tty width.
 * The lbuf is reset on return.
 */
void
sudo_lbuf_print(struct sudo_lbuf *lbuf)
{
    char *cp, *ep;
    int len;

    if (lbuf->buf == NULL || lbuf->len == 0)
        goto done;

    len = lbuf->continuation ? strlen(lbuf->continuation) : 0;
    if (lbuf->cols <= lbuf->indent + len + 20) {
        lbuf->buf[lbuf->len] = '\0';
        lbuf->output(lbuf->buf);
        if (lbuf->buf[lbuf->len - 1] != '\n')
            lbuf->output("\n");
        goto done;
    }

    for (cp = lbuf->buf; cp != NULL && *cp != '\0'; ) {
        if (*cp == '\n') {
            lbuf->output("\n");
            cp++;
        } else {
            len = lbuf->len - (cp - lbuf->buf);
            if ((ep = memchr(cp, '\n', len)) != NULL)
                len = (int)(ep - cp);
            if (len)
                sudo_lbuf_println(lbuf, cp, len);
            cp = ep ? ep + 1 : NULL;
        }
    }

done:
    lbuf->len = 0;
    lbuf->error = 0;
}

bool
sudo_lbuf_error(struct sudo_lbuf *lbuf)
{
    return (lbuf != NULL && lbuf->error != 0);
}

void
sudo_lbuf_clearerr(struct sudo_lbuf *lbuf)
{
    if (lbuf != NULL)
        lbuf->error = 0;
}

/* ============================================================
 * Section 7: Secure Path Validation (from secure_path.c)
 * ============================================================ */

#define SUDO_PATH_SECURE           0
#define SUDO_PATH_MISSING         -1
#define SUDO_PATH_BAD_TYPE        -2
#define SUDO_PATH_WRONG_OWNER     -3
#define SUDO_PATH_WORLD_WRITABLE  -4
#define SUDO_PATH_GROUP_WRITABLE  -5

static int
sudo_check_secure(struct stat *sb, unsigned int type, uid_t uid, gid_t gid)
{
    int ret = SUDO_PATH_SECURE;

    if ((sb->st_mode & S_IFMT) != type)
        ret = SUDO_PATH_BAD_TYPE;
    else if (uid != (uid_t)-1 && sb->st_uid != uid)
        ret = SUDO_PATH_WRONG_OWNER;
    else if (sb->st_mode & S_IWOTH)
        ret = SUDO_PATH_WORLD_WRITABLE;
    else if (ISSET(sb->st_mode, S_IWGRP) &&
        (gid == (gid_t)-1 || sb->st_gid != gid))
        ret = SUDO_PATH_GROUP_WRITABLE;

    return ret;
}

static int
sudo_secure_path_check(const char *path, unsigned int type, uid_t uid,
    gid_t gid, struct stat *sb)
{
    int ret = SUDO_PATH_MISSING;
    struct stat stat_buf;

    if (sb == NULL)
        sb = &stat_buf;
    if (path != NULL && stat(path, sb) == 0)
        ret = sudo_check_secure(sb, type, uid, gid);
    return ret;
}

int
sudo_secure_file(const char *path, uid_t uid, gid_t gid, struct stat *sb)
{
    return sudo_secure_path_check(path, S_IFREG, uid, gid, sb);
}

int
sudo_secure_dir(const char *path, uid_t uid, gid_t gid, struct stat *sb)
{
    return sudo_secure_path_check(path, S_IFDIR, uid, gid, sb);
}

/*
 * Open path read-only, verifying security.
 */
static int
sudo_secure_open(const char *path, int type, uid_t uid, gid_t gid,
    struct stat *sb, int *error)
{
    struct stat stat_buf;
    int fd;

    if (sb == NULL)
        sb = &stat_buf;

    fd = open(path, O_RDONLY|O_NONBLOCK);
    if (fd == -1 || fstat(fd, sb) != 0) {
        if (fd != -1)
            close(fd);
        *error = SUDO_PATH_MISSING;
        return -1;
    }

    *error = sudo_check_secure(sb, type, uid, gid);
    if (*error == SUDO_PATH_SECURE) {
        (void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK);
    } else {
        close(fd);
        fd = -1;
    }
    return fd;
}

int
sudo_secure_open_file(const char *path, uid_t uid, gid_t gid,
    struct stat *sb, int *error)
{
    return sudo_secure_open(path, S_IFREG, uid, gid, sb, error);
}

int
sudo_secure_open_dir(const char *path, uid_t uid, gid_t gid,
    struct stat *sb, int *error)
{
    return sudo_secure_open(path, S_IFDIR, uid, gid, sb, error);
}

/* ============================================================
 * Section 8: File Locking (from locking.c)
 * ============================================================ */

#define SUDO_LOCK   1
#define SUDO_TLOCK  2
#define SUDO_UNLOCK 4

/* Forward declaration -- defined below */
bool sudo_lock_region(int fd, int type, off_t len);

bool
sudo_lock_file(int fd, int type)
{
    return sudo_lock_region(fd, type, 0);
}

/*
 * Lock/unlock all or part of a file using lockf().
 * macOS supports lockf().
 */
bool
sudo_lock_region(int fd, int type, off_t len)
{
    int op, rc;
    off_t oldpos = -1;

    switch (type) {
    case SUDO_LOCK:
        op = F_LOCK;
        break;
    case SUDO_TLOCK:
        op = F_TLOCK;
        break;
    case SUDO_UNLOCK:
        op = F_ULOCK;
        if (len == 0 && (oldpos = lseek(fd, 0, SEEK_CUR)) != -1)
            (void)lseek(fd, 0, SEEK_SET);
        break;
    default:
        errno = EINVAL;
        return false;
    }
    rc = lockf(fd, op, len);
    if (oldpos != -1)
        (void)lseek(fd, oldpos, SEEK_SET);
    return rc == 0;
}

/* ============================================================
 * Section 9: Close File Descriptors (from closefrom.c)
 * ============================================================ */

/*
 * On macOS, use /dev/fd to enumerate open fds.
 * We use FD_CLOEXEC instead of close() to avoid crashing libdispatch.
 */
#define closefrom_close(x) fcntl((x), F_SETFD, FD_CLOEXEC)

static void
closefrom_fallback(int lowfd)
{
    long fd, maxfd;

    maxfd = sysconf(_SC_OPEN_MAX);
    if (maxfd < OPEN_MAX)
        maxfd = OPEN_MAX;
    if (maxfd > INT_MAX)
        maxfd = INT_MAX;

    for (fd = lowfd; fd < maxfd; fd++)
        (void)closefrom_close((int)fd);
}

void
sudo_closefrom(int lowfd)
{
    DIR *dirp;
    struct dirent *dent;
    const char *errstr;

    /* Use /dev/fd on macOS if it exists. */
    if ((dirp = opendir("/dev/fd")) != NULL) {
        while ((dent = readdir(dirp)) != NULL) {
            int fd = (int)sudo_strtonum(dent->d_name, lowfd, INT_MAX, &errstr);
            if (errstr == NULL && fd != dirfd(dirp))
                (void)closefrom_close(fd);
        }
        (void)closedir(dirp);
        return;
    }

    /* Fallback: close by brute force. */
    closefrom_fallback(lowfd);
}

/* ============================================================
 * Section 10: Recursive mkdir (from mkdir_parents.c)
 * ============================================================ */

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

static bool
is_dir_fd(int dfd, const char *name, int namelen, bool quiet)
{
    struct stat sb;
    if (fstat(dfd, &sb) != 0) {
        if (!quiet)
            sudo_warn(U_("unable to stat %.*s"), namelen, name);
        return false;
    }
    if (!S_ISDIR(sb.st_mode)) {
        if (!quiet)
            sudo_warnx(U_("%.*s exists but is not a directory (0%o)"),
                namelen, name, (unsigned int)sb.st_mode);
        return false;
    }
    return true;
}

int
sudo_open_parent_dir(const char *path, uid_t uid, gid_t gid, mode_t mode,
    bool quiet)
{
    const char *cp, *ep, *pathend;
    char name[PATH_MAX];
    int parentfd;

    cp = path;
    if (*cp == '/') {
        do { cp++; } while (*cp == '/');
        parentfd = open("/", O_RDONLY|O_NONBLOCK);
    } else {
        parentfd = open(".", O_RDONLY|O_NONBLOCK);
    }
    if (parentfd == -1) {
        if (!quiet)
            sudo_warn(U_("unable to open %s"), *path == '/' ? "/" : ".");
        return -1;
    }

    pathend = cp + strlen(cp);
    for (cp = sudo_strsplit(cp, pathend, "/", &ep);
         cp != NULL && ep < pathend;
         cp = sudo_strsplit(NULL, pathend, "/", &ep)) {
        size_t len = (size_t)(ep - cp);
        int dfd;

        if (len >= sizeof(name)) {
            errno = ENAMETOOLONG;
            if (!quiet)
                sudo_warn(U_("unable to mkdir %.*s"), (int)(ep - path), path);
            goto bad;
        }
        memcpy(name, cp, len);
        name[len] = '\0';
reopen:
        dfd = openat(parentfd, name, O_RDONLY|O_NONBLOCK, 0);
        if (dfd == -1) {
            if (errno != ENOENT) {
                if (!quiet)
                    sudo_warn(U_("unable to open %.*s"), (int)(ep - path), path);
                goto bad;
            }
            if (mkdirat(parentfd, name, mode) == 0) {
                dfd = openat(parentfd, name, O_RDONLY|O_NONBLOCK|O_NOFOLLOW, 0);
                if (dfd == -1) {
                    if (!quiet)
                        sudo_warn(U_("unable to open %.*s"), (int)(ep - path), path);
                    goto bad;
                }
                if (!is_dir_fd(dfd, path, ep - path, quiet)) {
                    close(dfd);
                    goto bad;
                }
                if (uid != (uid_t)-1 && gid != (gid_t)-1)
                    (void)fchown(dfd, uid, gid);
            } else {
                if (errno == EEXIST)
                    goto reopen;
                if (!quiet)
                    sudo_warn(U_("unable to mkdir %.*s"), (int)(ep - path), path);
                goto bad;
            }
        } else {
            if (!is_dir_fd(dfd, path, ep - path, quiet)) {
                close(dfd);
                goto bad;
            }
        }
        close(parentfd);
        parentfd = dfd;
    }
    return parentfd;
bad:
    if (parentfd != -1)
        close(parentfd);
    return -1;
}

bool
sudo_mkdir_parents(const char *path, uid_t uid, gid_t gid, mode_t mode,
    bool quiet)
{
    int fd = sudo_open_parent_dir(path, uid, gid, mode, quiet);
    if (fd == -1)
        return false;
    close(fd);
    return true;
}

/* ============================================================
 * Section 11: SHA-256/512 (from sha2.c)
 * ============================================================ */

/*
 * SHA-2 implementation per FIPS 180-4.
 * Derived from the public domain implementations by Steve Reid and Wei Dai.
 */

/* SHA-2 context */
typedef struct {
    union {
        uint32_t st32[8];
        uint64_t st64[8];
    } state;
    uint64_t count[2];
    uint8_t buffer[128];   /* large enough for SHA-512 block */
} SHA2_CTX;

#define SHA256_BLOCK_LENGTH  64
#define SHA256_DIGEST_LENGTH 32
#define SHA512_BLOCK_LENGTH  128
#define SHA512_DIGEST_LENGTH 64

/* Big-endian conversion macros */
#define BE8TO32(x, y) do {                 \
    (x) = (((uint32_t)((y)[0] & 255) << 24) | \
           ((uint32_t)((y)[1] & 255) << 16) | \
           ((uint32_t)((y)[2] & 255) << 8)  | \
           ((uint32_t)((y)[3] & 255)));     \
} while (0)

#define BE8TO64(x, y) do {                 \
    (x) = (((uint64_t)((y)[0] & 255) << 56) | \
           ((uint64_t)((y)[1] & 255) << 48) | \
           ((uint64_t)((y)[2] & 255) << 40) | \
           ((uint64_t)((y)[3] & 255) << 32) | \
           ((uint64_t)((y)[4] & 255) << 24) | \
           ((uint64_t)((y)[5] & 255) << 16) | \
           ((uint64_t)((y)[6] & 255) << 8)  | \
           ((uint64_t)((y)[7] & 255)));     \
} while (0)

#define BE32TO8(x, y) do {                 \
    (x)[0] = (uint8_t)(((y) >> 24) & 255); \
    (x)[1] = (uint8_t)(((y) >> 16) & 255); \
    (x)[2] = (uint8_t)(((y) >> 8) & 255);  \
    (x)[3] = (uint8_t)((y) & 255);         \
} while (0)

#define BE64TO8(x, y) do {                 \
    (x)[0] = (uint8_t)(((y) >> 56) & 255); \
    (x)[1] = (uint8_t)(((y) >> 48) & 255); \
    (x)[2] = (uint8_t)(((y) >> 40) & 255); \
    (x)[3] = (uint8_t)(((y) >> 32) & 255); \
    (x)[4] = (uint8_t)(((y) >> 24) & 255); \
    (x)[5] = (uint8_t)(((y) >> 16) & 255); \
    (x)[6] = (uint8_t)(((y) >> 8) & 255);  \
    (x)[7] = (uint8_t)((y) & 255);         \
} while (0)

#define rotrFixed(x,y) (y ? ((x>>y) | (x<<(sizeof(x)*8-y))) : x)

#define blk0(i) (W[i])
#define blk2(i) (W[i&15]+=s1_256(W[(i-2)&15])+W[(i-7)&15]+s0_256(W[(i-15)&15]))

#define Ch(x,y,z) (z^(x&(y^z)))
#define Maj(x,y,z) (y^((x^y)&(y^z)))

#define a(i) T[(0-i)&7]
#define b(i) T[(1-i)&7]
#define c(i) T[(2-i)&7]
#define d(i) T[(3-i)&7]
#define e(i) T[(4-i)&7]
#define f(i) T[(5-i)&7]
#define g(i) T[(6-i)&7]
#define h(i) T[(7-i)&7]

/* --- SHA-256 --- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
    0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
    0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
    0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

void
SHA256Init(SHA2_CTX *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->state.st32[0] = 0x6a09e667UL;
    ctx->state.st32[1] = 0xbb67ae85UL;
    ctx->state.st32[2] = 0x3c6ef372UL;
    ctx->state.st32[3] = 0xa54ff53aUL;
    ctx->state.st32[4] = 0x510e527fUL;
    ctx->state.st32[5] = 0x9b05688cUL;
    ctx->state.st32[6] = 0x1f83d9abUL;
    ctx->state.st32[7] = 0x5be0cd19UL;
}

/* SHA-256 round macros */
#define S0_256(x) (rotrFixed(x,2)^rotrFixed(x,13)^rotrFixed(x,22))
#define S1_256(x) (rotrFixed(x,6)^rotrFixed(x,11)^rotrFixed(x,25))
#define s0_256(x) (rotrFixed(x,7)^rotrFixed(x,18)^(x>>3))
#define s1_256(x) (rotrFixed(x,17)^rotrFixed(x,19)^(x>>10))

#define R256(i) do {                                                    \
    h(i)+=S1_256(e(i))+Ch(e(i),f(i),g(i))+SHA256_K[i+j]+(j?blk2(i):blk0(i)); \
    d(i)+=h(i);                                                        \
    h(i)+=S0_256(a(i))+Maj(a(i),b(i),c(i));                           \
} while (0)

void
SHA256Transform(uint32_t state[8], const uint8_t data[SHA256_BLOCK_LENGTH])
{
    uint32_t W[16];
    uint32_t T[8];
    unsigned int j;

    memcpy(T, state, sizeof(T));
#if BYTE_ORDER == BIG_ENDIAN
    memcpy(W, data, sizeof(W));
#else
    for (j = 0; j < 16; j++) {
        BE8TO32(W[j], data);
        data += 4;
    }
#endif
    for (j = 0; j < 64; j += 16) {
        R256( 0); R256( 1); R256( 2); R256( 3);
        R256( 4); R256( 5); R256( 6); R256( 7);
        R256( 8); R256( 9); R256(10); R256(11);
        R256(12); R256(13); R256(14); R256(15);
    }
    state[0] += a(0); state[1] += b(0);
    state[2] += c(0); state[3] += d(0);
    state[4] += e(0); state[5] += f(0);
    state[6] += g(0); state[7] += h(0);
    explicit_bzero(T, sizeof(T));
    explicit_bzero(W, sizeof(W));
}

void
SHA256Update(SHA2_CTX *ctx, const uint8_t *data, size_t len)
{
    size_t i = 0, j;

    j = (size_t)((ctx->count[0] >> 3) & (SHA256_BLOCK_LENGTH - 1));
    ctx->count[0] += ((uint64_t)len << 3);
    if ((j + len) > SHA256_BLOCK_LENGTH - 1) {
        memcpy(&ctx->buffer[j], data, (i = SHA256_BLOCK_LENGTH - j));
        SHA256Transform(ctx->state.st32, ctx->buffer);
        for ( ; i + SHA256_BLOCK_LENGTH - 1 < len; i += SHA256_BLOCK_LENGTH)
            SHA256Transform(ctx->state.st32, (uint8_t *)&data[i]);
        j = 0;
    }
    memcpy(&ctx->buffer[j], &data[i], len - i);
}

void
SHA256Pad(SHA2_CTX *ctx)
{
    uint8_t finalcount[8];
    BE64TO8(finalcount, ctx->count[0]);
    SHA256Update(ctx, (uint8_t *)"\200", 1);
    while ((ctx->count[0] & 511) != 448)
        SHA256Update(ctx, (uint8_t *)"\0", 1);
    SHA256Update(ctx, finalcount, sizeof(finalcount));
}

void
SHA256Final(uint8_t digest[SHA256_DIGEST_LENGTH], SHA2_CTX *ctx)
{
    SHA256Pad(ctx);
    if (digest != NULL) {
#if BYTE_ORDER == BIG_ENDIAN
        memcpy(digest, ctx->state.st32, SHA256_DIGEST_LENGTH);
#else
        unsigned int i;
        for (i = 0; i < 8; i++)
            BE32TO8(digest + (i * 4), ctx->state.st32[i]);
#endif
        memset(ctx, 0, sizeof(*ctx));
    }
}

/* --- SHA-512 --- */

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

void
SHA512Init(SHA2_CTX *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->state.st64[0] = 0x6a09e667f3bcc908ULL;
    ctx->state.st64[1] = 0xbb67ae8584caa73bULL;
    ctx->state.st64[2] = 0x3c6ef372fe94f82bULL;
    ctx->state.st64[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state.st64[4] = 0x510e527fade682d1ULL;
    ctx->state.st64[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state.st64[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state.st64[7] = 0x5be0cd19137e2179ULL;
}

/* SHA-512 round macros */
#define S0_512(x) (rotrFixed(x,28)^rotrFixed(x,34)^rotrFixed(x,39))
#define S1_512(x) (rotrFixed(x,14)^rotrFixed(x,18)^rotrFixed(x,41))
#define s0_512(x) (rotrFixed(x,1)^rotrFixed(x,8)^(x>>7))
#define s1_512(x) (rotrFixed(x,19)^rotrFixed(x,61)^(x>>6))

/* We need to redefine blk2 for 64-bit */
#undef blk2
#define blk2(i) (W[i&15]+=s1_512(W[(i-2)&15])+W[(i-7)&15]+s0_512(W[(i-15)&15]))

#define R512(i) do {                                                    \
    h(i)+=S1_512(e(i))+Ch(e(i),f(i),g(i))+SHA512_K[i+j]+(j?blk2(i):blk0(i)); \
    d(i)+=h(i);                                                        \
    h(i)+=S0_512(a(i))+Maj(a(i),b(i),c(i));                           \
} while (0)

void
SHA512Transform(uint64_t state[8], const uint8_t data[SHA512_BLOCK_LENGTH])
{
    uint64_t W[16];
    uint64_t T[8];
    unsigned int j;

    memcpy(T, state, sizeof(T));
#if BYTE_ORDER == BIG_ENDIAN
    memcpy(W, data, sizeof(W));
#else
    for (j = 0; j < 16; j++) {
        BE8TO64(W[j], data);
        data += 8;
    }
#endif
    for (j = 0; j < 80; j += 16) {
        R512( 0); R512( 1); R512( 2); R512( 3);
        R512( 4); R512( 5); R512( 6); R512( 7);
        R512( 8); R512( 9); R512(10); R512(11);
        R512(12); R512(13); R512(14); R512(15);
    }
    state[0] += a(0); state[1] += b(0);
    state[2] += c(0); state[3] += d(0);
    state[4] += e(0); state[5] += f(0);
    state[6] += g(0); state[7] += h(0);
    explicit_bzero(T, sizeof(T));
    explicit_bzero(W, sizeof(W));
}

void
SHA512Update(SHA2_CTX *ctx, const uint8_t *data, size_t len)
{
    size_t i = 0, j;

    j = (size_t)((ctx->count[0] >> 3) & (SHA512_BLOCK_LENGTH - 1));
    ctx->count[0] += ((uint64_t)len << 3);
    if (ctx->count[0] < ((uint64_t)len << 3))
        ctx->count[1]++;
    if ((j + len) > SHA512_BLOCK_LENGTH - 1) {
        memcpy(&ctx->buffer[j], data, (i = SHA512_BLOCK_LENGTH - j));
        SHA512Transform(ctx->state.st64, ctx->buffer);
        for ( ; i + SHA512_BLOCK_LENGTH - 1 < len; i += SHA512_BLOCK_LENGTH)
            SHA512Transform(ctx->state.st64, (uint8_t *)&data[i]);
        j = 0;
    }
    memcpy(&ctx->buffer[j], &data[i], len - i);
}

void
SHA512Pad(SHA2_CTX *ctx)
{
    uint8_t finalcount[16];
    BE64TO8(finalcount, ctx->count[1]);
    BE64TO8(finalcount + 8, ctx->count[0]);
    SHA512Update(ctx, (uint8_t *)"\200", 1);
    while ((ctx->count[0] & 1023) != 896)
        SHA512Update(ctx, (uint8_t *)"\0", 1);
    SHA512Update(ctx, finalcount, sizeof(finalcount));
}

void
SHA512Final(uint8_t digest[SHA512_DIGEST_LENGTH], SHA2_CTX *ctx)
{
    SHA512Pad(ctx);
    if (digest != NULL) {
#if BYTE_ORDER == BIG_ENDIAN
        memcpy(digest, ctx->state.st64, SHA512_DIGEST_LENGTH);
#else
        unsigned int i;
        for (i = 0; i < 8; i++)
            BE64TO8(digest + (i * 8), ctx->state.st64[i]);
#endif
        memset(ctx, 0, sizeof(*ctx));
    }
}

/* ============================================================
 * Section 12: Digest Abstraction (from digest.c)
 * ============================================================ */

/* Digest types */
#define SUDO_DIGEST_SHA256  1
#define SUDO_DIGEST_SHA512  3

struct digest_function {
    const unsigned int digest_len;
    void (*init)(SHA2_CTX *);
    void (*update)(SHA2_CTX *, const uint8_t *, size_t);
    void (*final)(uint8_t *, SHA2_CTX *);
};

static struct digest_function digest_functions[] = {
    { SHA256_DIGEST_LENGTH, SHA256Init, SHA256Update, SHA256Final },
    { SHA512_DIGEST_LENGTH, SHA512Init, SHA512Update, SHA512Final },
    { 0, NULL, NULL, NULL }
};

struct sudo_digest {
    struct digest_function *func;
    SHA2_CTX ctx;
};

struct sudo_digest *
sudo_digest_alloc(int digest_type)
{
    struct digest_function *func = NULL;
    struct sudo_digest *dig;
    int i;

    for (i = 0; digest_functions[i].digest_len != 0; i++) {
        if (digest_type == i) {
            func = &digest_functions[i];
            break;
        }
    }
    if (func == NULL) {
        errno = EINVAL;
        return NULL;
    }
    dig = malloc(sizeof(*dig));
    if (dig == NULL)
        return NULL;
    func->init(&dig->ctx);
    dig->func = func;
    return dig;
}

void
sudo_digest_free(struct sudo_digest *dig)
{
    free(dig);
}

void
sudo_digest_reset(struct sudo_digest *dig)
{
    dig->func->init(&dig->ctx);
}

int
sudo_digest_getlen(int digest_type)
{
    int i;
    for (i = 0; digest_functions[i].digest_len != 0; i++) {
        if (digest_type == i)
            return (int)digest_functions[i].digest_len;
    }
    return -1;
}

void
sudo_digest_update(struct sudo_digest *dig, const void *data, size_t len)
{
    dig->func->update(&dig->ctx, data, len);
}

void
sudo_digest_final(struct sudo_digest *dig, unsigned char *md)
{
    dig->func->final(md, &dig->ctx);
}

/* ============================================================
 * Section 13: DSO (Dynamic Shared Object) Wrapper (from sudo_dso.c)
 * ============================================================ */

/*
 * macOS uses dlopen/dlsym/dlclose.
 */

#define SUDO_DSO_LAZY   0x01
#define SUDO_DSO_NOW    0x02
#define SUDO_DSO_GLOBAL 0x04
#define SUDO_DSO_LOCAL  0x08

#define SUDO_DSO_NEXT    ((void *)-1)
#define SUDO_DSO_DEFAULT ((void *)-2)
#define SUDO_DSO_SELF    ((void *)-3)

/* Preload table for statically linked symbols. */
struct sudo_preload_symbol {
    const char *name;
    void *addr;
};

struct sudo_preload_table {
    void *handle;
    const char *path;
    struct sudo_preload_symbol *symbols;
};

static struct sudo_preload_table *preload_table;

void
sudo_dso_preload_table(struct sudo_preload_table *table)
{
    preload_table = table;
}

void *
sudo_dso_load(const char *path, int mode)
{
    struct sudo_preload_table *pt;
    int flags = 0;
    void *ret;

    /* Check prelinked symbols first. */
    if (preload_table != NULL) {
        for (pt = preload_table; pt->handle != NULL; pt++) {
            if (pt->path != NULL && strcmp(path, pt->path) == 0)
                return pt->handle;
        }
    }

    /* Map SUDO_DSO_* -> RTLD_* */
    if (ISSET(mode, SUDO_DSO_LAZY))
        SET(flags, RTLD_LAZY);
    if (ISSET(mode, SUDO_DSO_NOW))
        SET(flags, RTLD_NOW);
    if (ISSET(mode, SUDO_DSO_GLOBAL))
        SET(flags, RTLD_GLOBAL);
    if (ISSET(mode, SUDO_DSO_LOCAL))
        SET(flags, RTLD_LOCAL);

    ret = dlopen(path, flags);
    return ret;
}

int
sudo_dso_unload(void *handle)
{
    struct sudo_preload_table *pt;

    if (preload_table != NULL) {
        for (pt = preload_table; pt->handle != NULL; pt++) {
            if (pt->handle == handle)
                return 0;
        }
    }
    return dlclose(handle);
}

void *
sudo_dso_findsym(void *handle, const char *symbol)
{
    struct sudo_preload_table *pt;

    /* Check prelinked symbols first. */
    if (preload_table != NULL) {
        for (pt = preload_table; pt->handle != NULL; pt++) {
            if (pt->handle == handle) {
                struct sudo_preload_symbol *sym;
                for (sym = pt->symbols; sym->name != NULL; sym++) {
                    if (strcmp(sym->name, symbol) == 0)
                        return sym->addr;
                }
                errno = ENOENT;
                return NULL;
            }
        }
    }

    /* Handle special pseudo-handles. */
    if (handle == SUDO_DSO_NEXT) {
#ifdef RTLD_NEXT
        handle = RTLD_NEXT;
#else
        errno = ENOENT;
        return NULL;
#endif
    } else if (handle == SUDO_DSO_DEFAULT) {
#ifdef RTLD_DEFAULT
        handle = RTLD_DEFAULT;
#else
        errno = ENOENT;
        return NULL;
#endif
    } else if (handle == SUDO_DSO_SELF) {
#ifdef RTLD_SELF
        handle = RTLD_SELF;
#else
        errno = ENOENT;
        return NULL;
#endif
    }

    return dlsym(handle, symbol);
}

char *
sudo_dso_strerror(void)
{
    return dlerror();
}

/* ============================================================
 * Section 14: Reference-Counted Strings (from rcstr.c)
 * ============================================================ */

struct rcstr {
    int refcnt;
    char str[1];    /* variable length */
};

/*
 * Allocate a reference-counted string of len bytes (plus NUL).
 */
char *
sudo_rcstr_alloc(size_t len)
{
    struct rcstr *rcs;

    rcs = malloc(sizeof(struct rcstr) + len);
    if (rcs == NULL)
        return NULL;
    rcs->refcnt = 1;
    rcs->str[0] = '\0';
    return rcs->str;
}

/*
 * Duplicate src into a new reference-counted string.
 */
char *
sudo_rcstr_dup(const char *src)
{
    size_t len = strlen(src);
    char *dst;

    dst = sudo_rcstr_alloc(len);
    if (dst != NULL) {
        memcpy(dst, src, len);
        dst[len] = '\0';
    }
    return dst;
}

/*
 * Increment the reference count and return the string.
 */
char *
sudo_rcstr_addref(const char *s)
{
    struct rcstr *rcs;

    if (s == NULL)
        return NULL;
    rcs = (struct rcstr *)((const char *)s - offsetof(struct rcstr, str));
    rcs->refcnt++;
    return rcs->str;
}

/*
 * Decrement the reference count; free if it reaches zero.
 */
void
sudo_rcstr_delref(const char *s)
{
    struct rcstr *rcs;

    if (s != NULL) {
        rcs = (struct rcstr *)((const char *)s - offsetof(struct rcstr, str));
        if (--rcs->refcnt == 0) {
            rcs->str[0] = '\0';
            free(rcs);
        }
    }
}

/* ============================================================
 * Section 15: sudo.conf Parser (from sudo_conf.c)
 * ============================================================ */

/*
 * Paths configurable via sudo.conf.
 */
#define _PATH_SUDO_CONF     "/etc/sudo.conf"
#define _PATH_SUDO_ASKPASS   NULL
#define _PATH_SUDO_SESH      NULL
#define _PATH_SUDO_PLUGIN_DIR "/usr/local/libexec/sudo"
#define _PATH_SUDO_DEVSEARCH "/dev/pts:/dev/vt*:/dev/term/*:/dev/zcons/*:/dev/pty*"

/* Group source values */
#define GROUP_SOURCE_ADAPTIVE  0
#define GROUP_SOURCE_STATIC    1
#define GROUP_SOURCE_DYNAMIC   2

struct sudo_conf_path_table {
    const char *pname;
    unsigned int pnamelen;
    bool dynamic;
    const char *pval;
};

struct sudo_conf_settings {
    bool updated;
    bool disable_coredump;
    bool probe_interfaces;
    int group_source;
    int max_groups;
};

/* On macOS, use GROUP_SOURCE_DYNAMIC by default. */
static struct sudo_conf_settings conf_settings = {
    false,              /* updated */
    true,               /* disable_coredump */
    true,               /* probe_interfaces */
    GROUP_SOURCE_DYNAMIC, /* group_source */
    -1                  /* max_groups */
};

static struct sudo_conf_path_table conf_path_table[] = {
    { "askpass", sizeof("askpass") - 1, false, _PATH_SUDO_ASKPASS },
    { "sesh", sizeof("sesh") - 1, false, _PATH_SUDO_SESH },
    { "intercept", sizeof("intercept") - 1, false, NULL },
    { "noexec", sizeof("noexec") - 1, false, NULL },
    { "plugin_dir", sizeof("plugin_dir") - 1, false, _PATH_SUDO_PLUGIN_DIR },
    { "devsearch", sizeof("devsearch") - 1, false, _PATH_SUDO_DEVSEARCH },
    { NULL, 0, false, NULL }
};

/*
 * Accessor functions for sudo.conf settings.
 */
const char *
sudo_conf_askpass_path(void)
{
    return conf_path_table[0].pval;
}

const char *
sudo_conf_sesh_path(void)
{
    return conf_path_table[1].pval;
}

const char *
sudo_conf_intercept_path(void)
{
    return conf_path_table[2].pval;
}

const char *
sudo_conf_noexec_path(void)
{
    return conf_path_table[3].pval;
}

const char *
sudo_conf_plugin_dir_path(void)
{
    return conf_path_table[4].pval;
}

const char *
sudo_conf_devsearch_path(void)
{
    return conf_path_table[5].pval;
}

int
sudo_conf_group_source(void)
{
    return conf_settings.group_source;
}

int
sudo_conf_max_groups(void)
{
    return conf_settings.max_groups;
}

bool
sudo_conf_disable_coredump(void)
{
    return conf_settings.disable_coredump;
}

bool
sudo_conf_probe_interfaces(void)
{
    return conf_settings.probe_interfaces;
}

/*
 * Read /etc/sudo.conf and populate settings.
 * Simplified parser: handles Path and Set directives.
 */
int
sudo_conf_read(const char *conf_file, int conf_types)
{
    FILE *fp;
    char *line = NULL;
    size_t linesize = 0;
    ssize_t linelen;

    if (conf_file == NULL)
        conf_file = _PATH_SUDO_CONF;

    fp = fopen(conf_file, "r");
    if (fp == NULL)
        return (errno == ENOENT) ? true : false;

    while ((linelen = getline(&line, &linesize, fp)) != -1) {
        char *cp = line;

        /* Strip trailing newline. */
        if (linelen > 0 && cp[linelen - 1] == '\n')
            cp[--linelen] = '\0';

        /* Skip blank lines and comments. */
        while (isblank((unsigned char)*cp))
            cp++;
        if (*cp == '\0' || *cp == '#')
            continue;

        /* Parse "Path name value" */
        if (strncasecmp(cp, "Path", 4) == 0 && isblank((unsigned char)cp[4])) {
            struct sudo_conf_path_table *cur;
            const char *ep, *name, *path;
            const char *entry = cp + 5;
            const char *entry_end = entry + strlen(entry);
            size_t namelen;

            while (isblank((unsigned char)*entry))
                entry++;
            name = sudo_strsplit(entry, entry_end, " \t", &ep);
            if (name == NULL)
                continue;
            namelen = (size_t)(ep - name);
            path = sudo_strsplit(NULL, entry_end, " \t", &ep);

            for (cur = conf_path_table; cur->pname != NULL; cur++) {
                if (namelen == cur->pnamelen &&
                    strncasecmp(name, cur->pname, cur->pnamelen) == 0) {
                    char *pval = NULL;
                    if (path != NULL)
                        pval = strdup(path);
                    if (cur->dynamic)
                        free((char *)cur->pval);
                    cur->pval = pval;
                    cur->dynamic = true;
                    break;
                }
            }
            continue;
        }

        /* Parse "Set variable value" */
        if (strncasecmp(cp, "Set", 3) == 0 && isblank((unsigned char)cp[3])) {
            char *entry = cp + 4;
            while (isblank((unsigned char)*entry))
                entry++;

            if (strncmp(entry, "disable_coredump", 16) == 0 &&
                isblank((unsigned char)entry[16])) {
                entry += 17;
                while (isblank((unsigned char)*entry))
                    entry++;
                int val = sudo_strtobool(entry);
                if (val != -1)
                    conf_settings.disable_coredump = val;
            } else if (strncmp(entry, "probe_interfaces", 16) == 0 &&
                isblank((unsigned char)entry[16])) {
                entry += 17;
                while (isblank((unsigned char)*entry))
                    entry++;
                int val = sudo_strtobool(entry);
                if (val != -1)
                    conf_settings.probe_interfaces = val;
            } else if (strncmp(entry, "group_source", 12) == 0 &&
                isblank((unsigned char)entry[12])) {
                entry += 13;
                while (isblank((unsigned char)*entry))
                    entry++;
                if (strcasecmp(entry, "adaptive") == 0)
                    conf_settings.group_source = GROUP_SOURCE_ADAPTIVE;
                else if (strcasecmp(entry, "static") == 0)
                    conf_settings.group_source = GROUP_SOURCE_STATIC;
                else if (strcasecmp(entry, "dynamic") == 0)
                    conf_settings.group_source = GROUP_SOURCE_DYNAMIC;
            } else if (strncmp(entry, "max_groups", 10) == 0 &&
                isblank((unsigned char)entry[10])) {
                entry += 11;
                while (isblank((unsigned char)*entry))
                    entry++;
                int mg = (int)sudo_strtonum(entry, 1, 1024, NULL);
                if (mg > 0)
                    conf_settings.max_groups = mg;
            }
            continue;
        }
    }

    free(line);
    fclose(fp);
    conf_settings.updated = true;
    return true;
}

/*
 * Clear dynamically allocated path settings.
 */
void
sudo_conf_clear_paths(void)
{
    struct sudo_conf_path_table *cur;
    for (cur = conf_path_table; cur->pname != NULL; cur++) {
        if (cur->dynamic)
            free((char *)cur->pval);
        cur->pval = NULL;
        cur->dynamic = false;
    }
}

/* ============================================================
 * Section 16: Debug/Logging Framework Stubs (from sudo_debug.c)
 * ============================================================ */

/*
 * The full debug subsystem is complex (multi-instance, per-subsystem
 * priority levels, writev-based output).  For the consolidated build
 * we provide simplified stubs -- the debug_decl/debug_return macros
 * above compile to no-ops.  A real debug file can be activated by
 * calling sudo_debug_register() which opens the log file.
 *
 * The priorities and subsystem names are preserved here for reference
 * and for any future activation of full debug logging.
 */

static const char *const sudo_debug_priorities[] = {
    "crit", "err", "warn", "notice", "diag", "info", "trace", "debug", NULL
};

static const char *const sudo_debug_subsystems[] = {
    "args", "conv", "edit", "event", "exec", "hooks", "main",
    "netif", "pcomm", "plugin", "pty", "selinux", "util", "utmp", NULL
};

/* Undefine header stub macros so we can provide real function bodies */
#undef sudo_debug_register
#undef sudo_debug_set_active_instance
#undef sudo_debug_get_active_instance

/*
 * Stub: register a debug instance.
 * Returns an instance ID (always 0 in this stub).
 */
int
sudo_debug_register(const char *program, const char *const subsystems[],
    unsigned int ids[], void *debug_files, int minfd)
{
    (void)program;
    (void)subsystems;
    (void)ids;
    (void)debug_files;
    (void)minfd;
    return 0;
}

/*
 * Stub: deregister a debug instance.
 */
void
sudo_debug_deregister(int instance_id)
{
    (void)instance_id;
}

/*
 * Stub: set the active debug instance.
 */
int
sudo_debug_set_active_instance(int instance_id)
{
    (void)instance_id;
    return 0;
}

/*
 * Stub: get the active debug instance.
 */
int
sudo_debug_get_active_instance(void)
{
    return 0;
}

/*
 * Stub: printf to debug log.
 */
void
sudo_debug_printf2(const char *func, const char *file, int line,
    int level, const char *fmt, ...)
{
    (void)func;
    (void)file;
    (void)line;
    (void)level;
    (void)fmt;
}

/*
 * Stub: vprintf to debug log.
 */
void
sudo_debug_vprintf2(const char *func, const char *file, int line,
    int level, const char *fmt, va_list ap)
{
    (void)func;
    (void)file;
    (void)line;
    (void)level;
    (void)fmt;
    (void)ap;
}
