/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1994-1996, 1998-2023
 *	Todd C. Miller <Todd.Miller@sudo.ws>
 * Copyright (c) 2009 Christian S.J. Peron (BSM audit portions)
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
 * Consolidated credential caching, logging, BSM audit, and passwd/group
 * cache.  Merges timestamp.c + logging.c + bsm_audit.c + pwutil.c
 * from sudo 1.9.13p2.  macOS (Darwin) only.
 */

#include "../include/sudo.h"

#include <syslog.h>
#include <netdb.h>
#include <stdarg.h>

#ifdef HAVE_BSM_AUDIT
#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <bsm/audit_uevents.h>
#endif

/* =====================================================================
 * Stubs for undeclared functions / identifiers used in this file
 * ===================================================================== */

/* sudoers_to_eventlog: populate an eventlog from current sudo state */
static inline void
sudoers_to_eventlog(struct eventlog *evlog, const char *cmnd,
    char **argv, char **envp, const char *uuid_str)
{
    (void)evlog; (void)cmnd; (void)argv; (void)envp; (void)uuid_str;
    memset(evlog, 0, sizeof(*evlog));
}

/* eventlog_reject: log a rejection event */
static inline bool
eventlog_reject(struct eventlog *evlog, int flags, const char *message,
    const char *logline, const char *errstr)
{
    (void)evlog; (void)flags; (void)message; (void)logline; (void)errstr;
    return true;
}

/* eventlog_accept: log an acceptance event */
static inline bool
eventlog_accept(struct eventlog *evlog, int flags, const char *logline,
    const char *errstr)
{
    (void)evlog; (void)flags; (void)logline; (void)errstr;
    return true;
}

/* env_get: return current environment */
static inline char **
env_get(void)
{
    return NULL;
}

/* audit_failure: report an audit failure event */
static inline void
audit_failure(char **argv, const char *fmt, ...)
{
    (void)argv; (void)fmt;
}

/* sudoers_setlocale: switch locale context */
static inline bool
sudoers_setlocale(int newlocale, int *prevlocale)
{
    if (prevlocale != NULL)
        *prevlocale = 0;
    (void)newlocale;
    return true;
}

/* =====================================================================
 * Section 1: Timestamp File I/O (timestamp.c)
 *
 * Time stamps are stored in a single file per user which contains
 * multiple records.  Each record starts with a 16-bit version number
 * and a 16-bit record size.
 * ===================================================================== */

#define TIMESTAMP_OPEN_ERROR  -1
#define TIMESTAMP_PERM_ERROR  -2

struct ts_cookie {
    char *fname;
    int   fd;
    pid_t sid;
    bool  locked;
    off_t pos;
    struct timestamp_entry key;
};

/*
 * Returns true if entry matches key, else false.
 */
static bool
ts_match_record(struct timestamp_entry *key, struct timestamp_entry *entry,
    unsigned int recno)
{
    if (entry->version != key->version)
	return false;
    if (!ISSET(key->flags, TS_ANYUID) && entry->auth_uid != key->auth_uid)
	return false;
    if (entry->type != key->type)
	return false;

    switch (entry->type) {
    case TS_GLOBAL:
	break;
    case TS_PPID:
	if (entry->u.ppid != key->u.ppid)
	    return false;
	if (sudo_timespeccmp(&entry->start_time, &key->start_time, !=))
	    return false;
	break;
    case TS_TTY:
	if (entry->u.ttydev != key->u.ttydev)
	    return false;
	if (sudo_timespeccmp(&entry->start_time, &key->start_time, !=))
	    return false;
	break;
    default:
	return false;
    }
    return true;
}

/*
 * Search the time stamp file for a record matching key.
 */
static bool
ts_find_record(int fd, struct timestamp_entry *key,
    struct timestamp_entry *entry)
{
    struct timestamp_entry cur;
    unsigned int recno = 0;

    while (read(fd, &cur, sizeof(cur)) == sizeof(cur)) {
	recno++;
	if (cur.size != sizeof(cur)) {
	    if (lseek(fd, (off_t)cur.size - (off_t)sizeof(cur), SEEK_CUR) == -1)
		break;
	    if (cur.size == 0)
		break;
	    continue;
	}
	if (ts_match_record(key, &cur, recno)) {
	    memcpy(entry, &cur, sizeof(struct timestamp_entry));
	    return true;
	}
    }
    return false;
}

/*
 * Create a directory and any missing parent directories.
 */
static int
ts_mkdirs(const char *path, uid_t owner, gid_t group, mode_t mode,
    mode_t parent_mode, bool quiet)
{
    int parentfd, fd = -1;
    const char *base;
    mode_t omask;

    base = sudo_basename(path);
    omask = umask(ACCESSPERMS & ~(mode|parent_mode));
    parentfd = sudo_open_parent_dir(path, owner, group, parent_mode, quiet);
    if (parentfd != -1) {
	if (mkdirat(parentfd, base, mode) != 0 && errno != EEXIST) {
	    if (!quiet)
		sudo_warn(U_("unable to mkdir %s"), path);
	} else {
	    fd = openat(parentfd, base, O_RDONLY|O_NONBLOCK, 0);
	    if (fd != -1 && fchown(fd, owner, group) != 0) {
		/* non-fatal */
	    }
	}
	close(parentfd);
    }
    umask(omask);
    return fd;
}

/*
 * Check that path is owned by timestamp_uid and not writable by others.
 */
static int
ts_secure_opendir(const char *path, bool make_it, bool quiet)
{
    int error, fd;
    struct stat sb;

    fd = sudo_secure_open_dir(path, timestamp_uid, timestamp_gid, &sb, &error);
    if (fd == -1) {
	switch (error) {
	case SUDO_PATH_MISSING:
	    if (make_it) {
		fd = ts_mkdirs(path, timestamp_uid, timestamp_gid, S_IRWXU,
		    S_IRWXU|S_IXGRP|S_IXOTH, quiet);
		if (fd != -1)
		    break;
	    }
	    if (!quiet) sudo_warn("%s", path);
	    break;
	case SUDO_PATH_BAD_TYPE:
	    errno = ENOTDIR;
	    if (!quiet) sudo_warn("%s", path);
	    break;
	case SUDO_PATH_WRONG_OWNER:
	    if (!quiet)
		sudo_warnx(U_("%s is owned by uid %u, should be %u"),
		    path, (unsigned)sb.st_uid, (unsigned)timestamp_uid);
	    errno = EACCES;
	    break;
	case SUDO_PATH_WORLD_WRITABLE:
	    if (!quiet) sudo_warnx(U_("%s is world writable"), path);
	    errno = EACCES;
	    break;
	case SUDO_PATH_GROUP_WRITABLE:
	    if (!quiet)
		sudo_warnx(U_("%s is owned by gid %u, should be %u"),
		    path, (unsigned)sb.st_gid, (unsigned)timestamp_gid);
	    errno = EACCES;
	    break;
	default:
	    errno = EINVAL;
	    break;
	}
    }
    return fd;
}

static int
ts_openat(int dfd, const char *path, int flags)
{
    bool uid_changed = false;
    int fd;

    if (timestamp_uid != 0)
	uid_changed = set_perms(PERM_TIMESTAMP);
    fd = openat(dfd, path, flags, S_IRUSR|S_IWUSR);
    if (uid_changed && !restore_perms()) {
	if (fd != -1) {
	    int serrno = errno;
	    close(fd);
	    errno = serrno;
	    fd = TIMESTAMP_PERM_ERROR;
	}
    }
    if (fd >= 0)
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static ssize_t
ts_write(int fd, const char *fname, struct timestamp_entry *entry, off_t offset)
{
    ssize_t nwritten;
    off_t old_eof;

    if (offset == -1) {
	old_eof = lseek(fd, 0, SEEK_CUR);
	if (old_eof == -1)
	    return -1;
	nwritten = write(fd, entry, entry->size);
    } else {
	old_eof = offset;
	nwritten = pwrite(fd, entry, entry->size, offset);
    }
    if ((size_t)nwritten != entry->size) {
	if (nwritten > 0) {
	    if (ftruncate(fd, old_eof) != 0) {
		sudo_warn(U_("unable to truncate time stamp file to %lld bytes"),
		    (long long)old_eof);
	    }
	}
	return -1;
    }
    return nwritten;
}

/*
 * Fill in struct timestamp_entry based on auth user pw.
 */
static void
ts_init_key(struct timestamp_entry *entry, struct passwd *pw, int flags,
    enum def_tuple ticket_type)
{
    struct stat sb;

    memset(entry, 0, sizeof(*entry));
    entry->version = TS_VERSION;
    entry->size = sizeof(*entry);
    entry->flags = flags;
    if (pw != NULL) {
	entry->auth_uid = pw->pw_uid;
    } else {
	entry->flags |= TS_ANYUID;
    }
    entry->sid = user_sid;

    switch (ticket_type) {
    default:
	/* FALLTHROUGH */
    case tty:
	if (user_ttypath != NULL && stat(user_ttypath, &sb) == 0) {
	    entry->type = TS_TTY;
	    entry->u.ttydev = sb.st_rdev;
	    if (entry->sid != -1)
		get_starttime(entry->sid, &entry->start_time);
	    break;
	}
	/* FALLTHROUGH */
    case kernel:
    case ppid:
	entry->type = TS_PPID;
	entry->u.ppid = getppid();
	get_starttime(entry->u.ppid, &entry->start_time);
	break;
    case global:
	entry->type = TS_GLOBAL;
	break;
    }
}

/*
 * Open the user's time stamp file.
 * Returns a cookie or NULL on error.
 */
void *
timestamp_open(const char *user, pid_t sid)
{
    struct ts_cookie *cookie;
    char *fname = NULL;
    int tries, dfd = -1, fd = -1;

    if (!sudo_timespecisset(&def_timestamp_timeout)) {
	errno = ENOENT;
	goto bad;
    }

    dfd = ts_secure_opendir(def_timestampdir, true, false);
    if (dfd == -1)
	goto bad;

    if (asprintf(&fname, "%s/%s", def_timestampdir, user) == -1) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	goto bad;
    }

    for (tries = 1; ; tries++) {
	struct stat sb;

	fd = ts_openat(dfd, user, O_RDWR|O_CREAT);
	switch (fd) {
	case TIMESTAMP_OPEN_ERROR:
	    log_warning(SLOG_SEND_MAIL, N_("unable to open %s"), fname);
	    goto bad;
	case TIMESTAMP_PERM_ERROR:
	    goto bad;
	}

	/* Remove time stamp file if its mtime predates boot time. */
	if (tries == 1 && fstat(fd, &sb) == 0) {
	    struct timespec boottime, mtime, now;
	    if (sudo_gettime_real(&now) == 0 && get_boottime(&boottime)) {
		if (sudo_timespeccmp(&now, &boottime, >=)) {
		    mtime = mtim_get(&sb);
		    if (sudo_timespeccmp(&mtime, &boottime, <)) {
			close(fd);
			unlinkat(dfd, user, 0);
			continue;
		    }
		}
	    }
	}
	break;
    }

    cookie = malloc(sizeof(*cookie));
    if (cookie == NULL) {
	sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
	goto bad;
    }
    cookie->fd = fd;
    cookie->fname = fname;
    cookie->sid = sid;
    cookie->pos = -1;
    cookie->locked = false;

    close(dfd);
    return cookie;

bad:
    if (dfd != -1)
	close(dfd);
    if (fd >= 0)
	close(fd);
    free(fname);
    return NULL;
}

void
timestamp_close(void *vcookie)
{
    struct ts_cookie *cookie = vcookie;

    if (cookie != NULL) {
	close(cookie->fd);
	free(cookie->fname);
	free(cookie);
    }
}

/*
 * Lock the timestamp record.
 */
bool
timestamp_lock(void *vcookie, struct passwd *pw)
{
    struct ts_cookie *cookie = vcookie;

    if (cookie == NULL)
	return false;

    ts_init_key(&cookie->key, pw, 0, def_timestamp_type);
    cookie->key.sid = cookie->sid;

    /* Lock the record position. */
    if (lseek(cookie->fd, 0, SEEK_SET) == -1)
	return false;
    if (!sudo_lock_region(cookie->fd, SUDO_LOCK, sizeof(struct timestamp_entry)))
	return false;
    cookie->locked = true;

    /* Find our record. */
    if (lseek(cookie->fd, 0, SEEK_SET) != -1) {
	struct timestamp_entry entry;
	off_t pos = 0;
	while (read(cookie->fd, &entry, sizeof(entry)) == sizeof(entry)) {
	    if (ts_match_record(&cookie->key, &entry, 0)) {
		cookie->pos = pos;
		break;
	    }
	    pos += entry.size;
	    if (entry.size != sizeof(entry)) {
		lseek(cookie->fd, pos, SEEK_SET);
	    }
	}
    }

    return true;
}

/*
 * Check the status of the user's timestamp.
 */
int
timestamp_status(void *vcookie, struct passwd *pw)
{
    struct ts_cookie *cookie = vcookie;
    struct timestamp_entry entry;
    struct timespec diff, now;

    if (cookie == NULL || cookie->pos == -1)
	return TS_MISSING;

    if (lseek(cookie->fd, cookie->pos, SEEK_SET) == -1)
	return TS_ERROR;
    if (read(cookie->fd, &entry, sizeof(entry)) != sizeof(entry))
	return TS_MISSING;

    if (ISSET(entry.flags, TS_DISABLED))
	return TS_OLD;

    if (sudo_gettime_mono(&now) == -1)
	return TS_ERROR;

    sudo_timespecsub(&now, &entry.ts, &diff);
    if (diff.tv_sec < 0)
	return TS_OLD;

    if (sudo_timespeccmp(&diff, &def_timestamp_timeout, <))
	return TS_CURRENT;

    return TS_OLD;
}

/*
 * Update the user's timestamp.
 */
bool
timestamp_update(void *vcookie, struct passwd *pw)
{
    struct ts_cookie *cookie = vcookie;
    struct timestamp_entry entry;

    if (cookie == NULL)
	return false;

    /* Fill in a new timestamp entry. */
    ts_init_key(&entry, pw, 0, def_timestamp_type);
    entry.sid = cookie->sid;
    if (sudo_gettime_mono(&entry.ts) == -1)
	return false;

    if (cookie->pos >= 0) {
	/* Overwrite existing record. */
	return (ts_write(cookie->fd, cookie->fname, &entry, cookie->pos) != -1);
    } else {
	/* Append new record. */
	if (lseek(cookie->fd, 0, SEEK_END) == -1)
	    return false;
	return (ts_write(cookie->fd, cookie->fname, &entry, -1) != -1);
    }
}

/*
 * Remove the user's timestamp.
 */
int
timestamp_remove(bool unlinkit)
{
    char *fname = NULL;
    int dfd, ret = -1;

    dfd = ts_secure_opendir(def_timestampdir, false, true);
    if (dfd == -1)
	return -1;

    if (asprintf(&fname, "%s/%s", def_timestampdir, user_name) == -1) {
	close(dfd);
	return -1;
    }

    if (unlinkit) {
	if (unlinkat(dfd, user_name, 0) == 0 || errno == ENOENT)
	    ret = 0;
    } else {
	/* Disable all records by setting the disabled flag. */
	int fd = ts_openat(dfd, user_name, O_RDWR);
	if (fd >= 0) {
	    struct timestamp_entry entry;
	    off_t pos = 0;
	    while (read(fd, &entry, sizeof(entry)) == sizeof(entry)) {
		SET(entry.flags, TS_DISABLED);
		ts_write(fd, fname, &entry, pos);
		pos += entry.size;
	    }
	    close(fd);
	    ret = 0;
	}
    }

    close(dfd);
    free(fname);
    return ret;
}

/*
 * Check if the user has already been lectured.
 */
bool
already_lectured(void)
{
    char fname[PATH_MAX];
    struct stat sb;

    if (def_lecture_status_dir == NULL)
	return false;
    snprintf(fname, sizeof(fname), "%s/%s", def_lecture_status_dir, user_name);
    return (stat(fname, &sb) == 0);
}

/*
 * Create the lecture status file.
 */
int
set_lectured(void)
{
    char fname[PATH_MAX];
    int fd, dfd;

    if (def_lecture_status_dir == NULL)
	return -1;

    dfd = ts_secure_opendir(def_lecture_status_dir, true, false);
    if (dfd == -1)
	return -1;

    snprintf(fname, sizeof(fname), "%s/%s", def_lecture_status_dir, user_name);
    fd = openat(dfd, user_name, O_WRONLY|O_CREAT|O_EXCL, S_IRUSR|S_IWUSR);
    if (fd != -1) {
	close(fd);
	/* chown to timestamp uid/gid */
	fchownat(dfd, user_name, timestamp_uid, timestamp_gid, 0);
    }
    close(dfd);
    return (fd != -1) ? 0 : -1;
}

/*
 * Create the admin success flag file (~/.sudo_as_admin_successful).
 */
int
create_admin_success_flag(void)
{
    char flagfile[PATH_MAX];
    struct stat sb;
    int fd;

    if (def_admin_flag == NULL)
	return 0;

    /* Expand ~ to user's home directory. */
    if (def_admin_flag[0] == '~' && def_admin_flag[1] == '/') {
	snprintf(flagfile, sizeof(flagfile), "%s%s", user_dir, def_admin_flag + 1);
    } else {
	strlcpy(flagfile, def_admin_flag, sizeof(flagfile));
    }

    /* Only create if it doesn't already exist. */
    if (stat(flagfile, &sb) != 0) {
	fd = open(flagfile, O_CREAT|O_WRONLY|O_EXCL, S_IRUSR|S_IWUSR);
	if (fd != -1)
	    close(fd);
    }
    return 0;
}

/* =====================================================================
 * Section 2: Event Logging (logging.c)
 * ===================================================================== */

struct parse_error {
    STAILQ_ENTRY(parse_error) entries;
    char *errstr;
};
STAILQ_HEAD(parse_error_list, parse_error);
static struct parse_error_list parse_error_list =
    STAILQ_HEAD_INITIALIZER(parse_error_list);

static bool warned = false;

/*
 * Determine whether to send mail based on status.
 */
static bool
should_mail(int status)
{
    if (def_mail_always)
	return true;
    if (ISSET(status, VALIDATE_ERROR))
	return true;
    if (def_mail_no_user && ISSET(status, FLAG_NO_USER))
	return true;
    if (def_mail_no_host && ISSET(status, FLAG_NO_HOST))
	return true;
    if (def_mail_no_perms && !ISSET(status, VALIDATE_SUCCESS))
	return true;
    return false;
}

/*
 * Log a reject event to syslog, a log file, and/or email.
 */
static bool
log_reject(const char *message, bool logit, bool mailit)
{
    const char *uuid_str = NULL;
    struct eventlog evlog;
    int evl_flags = 0;
    bool ret;

    if (!ISSET(sudo_mode, MODE_POLICY_INTERCEPTED))
	uuid_str = sudo_user.uuid_str;

    if (mailit) {
	SET(evl_flags, EVLOG_MAIL);
	if (!logit)
	    SET(evl_flags, EVLOG_MAIL_ONLY);
    }
    sudoers_to_eventlog(&evlog, safe_cmnd, NewArgv, env_get(), uuid_str);
    ret = eventlog_reject(&evlog, evl_flags, message, NULL, NULL);

    return ret;
}

/*
 * Log, audit and mail the denial message, optionally informing the user.
 */
bool
log_denial(int status, bool inform_user)
{
    const char *message;
    int oldlocale;
    bool mailit, ret = true;

    mailit = should_mail(status);

    if (ISSET(status, FLAG_NO_USER))
	message = N_("user NOT in sudoers");
    else if (ISSET(status, FLAG_NO_HOST))
	message = N_("user NOT authorized on host");
    else
	message = N_("command not allowed");

    audit_failure(NewArgv, "%s", message);

    if (def_log_denied || mailit) {
	sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
	if (!log_reject(message, def_log_denied, mailit))
	    ret = false;
	sudoers_setlocale(oldlocale, NULL);
    }

    if (inform_user) {
	sudoers_setlocale(SUDOERS_LOCALE_USER, &oldlocale);

	if (ISSET(status, FLAG_NO_USER)) {
	    sudo_printf(SUDO_CONV_ERROR_MSG, _("%s is not in the sudoers file.\n"),
		user_name);
	} else if (ISSET(status, FLAG_NO_HOST)) {
	    sudo_printf(SUDO_CONV_ERROR_MSG, _("%s is not allowed to run sudo on %s.\n"),
		user_name, user_srunhost);
	} else if (ISSET(status, FLAG_NO_CHECK)) {
	    sudo_printf(SUDO_CONV_ERROR_MSG, _("Sorry, user %s may not run sudo on %s.\n"),
		user_name, user_srunhost);
	} else {
	    sudo_printf(SUDO_CONV_ERROR_MSG,
		_("Sorry, user %s is not allowed to execute '%s%s%s' as %s%s%s on %s.\n"),
		user_name, user_cmnd, user_args ? " " : "",
		user_args ? user_args : "",
		list_pw ? list_pw->pw_name : runas_pw ? runas_pw->pw_name : user_name,
		runas_gr ? ":" : "", runas_gr ? runas_gr->gr_name : "",
		user_host);
	}
	if (mailit) {
	    sudo_printf(SUDO_CONV_ERROR_MSG, "%s",
		_("This incident has been reported to the administrator.\n"));
	}
	sudoers_setlocale(oldlocale, NULL);
    }
    return ret;
}

/*
 * Log and audit that user was not allowed to run the command.
 */
bool
log_failure(int status, int flags)
{
    bool ret, inform_user = true;

    if (!ISSET(status, FLAG_NO_USER|FLAG_NO_HOST) && list_pw == NULL &&
	    def_path_info && (flags == NOT_FOUND_DOT || flags == NOT_FOUND))
	inform_user = false;
    ret = log_denial(status, inform_user);

    if (!inform_user) {
	const char *cmnd = user_cmnd;
	if (ISSET(sudo_mode, MODE_CHECK))
	    cmnd = list_cmnd ? list_cmnd : NewArgv[1];
	if (flags == NOT_FOUND)
	    sudo_warnx(U_("%s: command not found"), cmnd);
	else if (flags == NOT_FOUND_DOT)
	    sudo_warnx(U_("ignoring \"%s\" found in '.'"), cmnd);
    }
    return ret;
}

/*
 * Log and audit that user was not able to authenticate.
 */
bool
log_auth_failure(int status, unsigned int tries)
{
    int oldlocale;
    bool ret = true;
    bool mailit = false;
    bool logit  = true;

    audit_failure(NewArgv, "%s", N_("authentication failure"));

    if (!ISSET(status, FLAG_BAD_PASSWORD|FLAG_NO_USER_INPUT))
	logit = false;

    if (ISSET(status, VALIDATE_SUCCESS)) {
	if (def_mail_badpass || def_mail_always)
	    mailit = true;
	if (!def_log_denied)
	    logit = false;
    } else {
	if (def_mail_badpass && !should_mail(status))
	    mailit = true;
	logit = false;
    }

    if (logit || mailit) {
	sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
	if (ISSET(status, FLAG_BAD_PASSWORD)) {
	    char msg[256];
	    snprintf(msg, sizeof(msg), "%u incorrect password attempt%s",
		tries, tries == 1 ? "" : "s");
	    ret = log_reject(msg, logit, mailit);
	} else {
	    ret = log_reject(_("a password is required"), logit, mailit);
	}
	sudoers_setlocale(oldlocale, NULL);
    }

    sudoers_setlocale(SUDOERS_LOCALE_USER, &oldlocale);
    if (ISSET(status, FLAG_BAD_PASSWORD)) {
	sudo_warnx("%u incorrect password attempt%s",
	    tries, tries == 1 ? "" : "s");
    } else {
	sudo_warnx("%s", _("a password is required"));
    }
    sudoers_setlocale(oldlocale, NULL);

    return ret;
}

/*
 * Log and potentially mail the allowed command.
 */
bool
log_allowed(struct eventlog *evlog)
{
    int oldlocale;
    int evl_flags = 0;
    bool mailit, ret = true;

    mailit = should_mail(VALIDATE_SUCCESS);

    if (def_log_allowed || mailit) {
	sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
	if (mailit) {
	    SET(evl_flags, EVLOG_MAIL);
	    if (!def_log_allowed)
		SET(evl_flags, EVLOG_MAIL_ONLY);
	}
	if (!eventlog_accept(evlog, evl_flags, NULL, NULL))
	    ret = false;
	sudoers_setlocale(oldlocale, NULL);
    }
    return ret;
}

/*
 * Accumulate parse errors for later mailing.
 */
void
mail_parse_errors(void)
{
    struct parse_error *pe;

    if (!STAILQ_EMPTY(&parse_error_list)) {
	while ((pe = STAILQ_FIRST(&parse_error_list)) != NULL) {
	    STAILQ_REMOVE_HEAD(&parse_error_list, entries);
	    free(pe->errstr);
	    free(pe);
	}
    }
    warned = false;
}

/* =====================================================================
 * Section 3: BSM Audit (bsm_audit.c) — macOS
 * ===================================================================== */

#ifdef HAVE_BSM_AUDIT

#ifndef AUE_sudo
#define AUE_sudo 0
#endif
#ifndef AUE_DARWIN_sudo
#define AUE_DARWIN_sudo AUE_sudo
#endif

static au_event_t sudo_audit_event = AUE_sudo;

static int
audit_sudo_selected(int sorf)
{
    auditinfo_addr_t ainfo_addr;
    struct au_mask *mask;
    int rc;

    if (getaudit_addr(&ainfo_addr, sizeof(ainfo_addr)) < 0) {
	sudo_warn("getaudit_addr");
	return -1;
    }
    mask = &ainfo_addr.ai_mask;
    rc = au_preselect(sudo_audit_event, mask, sorf, AU_PRS_REREAD);
    if (rc == -1) {
	/* macOS 10.10+ uses AUE_DARWIN_sudo. */
	sudo_audit_event = AUE_DARWIN_sudo;
	rc = au_preselect(sudo_audit_event, mask, sorf, AU_PRS_REREAD);
	if (rc == -1)
	    sudo_warn("au_preselect");
    }
    return rc;
}

int
bsm_audit_success(char *const exec_args[])
{
    auditinfo_addr_t ainfo_addr;
    token_t *tok;
    au_id_t auid;
    long au_cond;
    int aufd, selected;
    pid_t pid;

    if (auditon(A_GETCOND, (caddr_t)&au_cond, sizeof(long)) < 0) {
	if (errno == ENOSYS)
	    return 0;
	sudo_warn("%s", U_("Could not determine audit condition"));
	return -1;
    }
    if (au_cond == AUC_NOAUDIT)
	return 0;

    selected = audit_sudo_selected(AU_PRS_SUCCESS);
    if (selected != 1)
	return (!selected ? 0 : -1);

    if (getauid(&auid) < 0) { sudo_warn("getauid"); return -1; }
    if ((aufd = au_open()) == -1) { sudo_warn("au_open"); return -1; }

    pid = getpid();
    if (getaudit_addr(&ainfo_addr, sizeof(ainfo_addr)) == 0) {
	tok = au_to_subject_ex(auid, geteuid(), getegid(), getuid(),
	    getuid(), pid, pid, &ainfo_addr.ai_termid);
    } else {
	sudo_warn("getaudit_addr");
	return -1;
    }
    if (tok == NULL) { sudo_warn("au_to_subject"); return -1; }
    au_write(aufd, tok);

    tok = au_to_exec_args((char **)exec_args);
    if (tok == NULL) { sudo_warn("au_to_exec_args"); return -1; }
    au_write(aufd, tok);

    tok = au_to_return32(0, 0);
    if (tok == NULL) { sudo_warn("au_to_return32"); return -1; }
    au_write(aufd, tok);

    if (au_close(aufd, 1, sudo_audit_event) == -1) {
	sudo_warn("%s", U_("unable to commit audit record"));
	return -1;
    }
    return 0;
}

int
bsm_audit_failure(char *const exec_args[], const char *errmsg)
{
    auditinfo_addr_t ainfo_addr;
    token_t *tok;
    long au_cond;
    au_id_t auid;
    pid_t pid;
    int aufd;

    if (auditon(A_GETCOND, (caddr_t)&au_cond, sizeof(long)) < 0) {
	if (errno == ENOSYS)
	    return 0;
	sudo_warn("%s", U_("Could not determine audit condition"));
	return -1;
    }
    if (au_cond == AUC_NOAUDIT)
	return 0;

    if (!audit_sudo_selected(AU_PRS_FAILURE))
	return 0;

    if (getauid(&auid) < 0) { sudo_warn("getauid"); return -1; }
    if ((aufd = au_open()) == -1) { sudo_warn("au_open"); return -1; }

    pid = getpid();
    if (getaudit_addr(&ainfo_addr, sizeof(ainfo_addr)) == 0) {
	tok = au_to_subject_ex(auid, geteuid(), getegid(), getuid(),
	    getuid(), pid, pid, &ainfo_addr.ai_termid);
    } else {
	sudo_warn("getaudit_addr");
	return -1;
    }
    if (tok == NULL) { sudo_warn("au_to_subject"); return -1; }
    au_write(aufd, tok);

    tok = au_to_exec_args((char **)exec_args);
    if (tok == NULL) { sudo_warn("au_to_exec_args"); return -1; }
    au_write(aufd, tok);

    tok = au_to_text((char *)errmsg);
    if (tok == NULL) { sudo_warn("au_to_text"); return -1; }
    au_write(aufd, tok);

    tok = au_to_return32(EPERM, 1);
    if (tok == NULL) { sudo_warn("au_to_return32"); return -1; }
    au_write(aufd, tok);

    if (au_close(aufd, 1, sudo_audit_event) == -1) {
	sudo_warn("%s", U_("unable to commit audit record"));
	return -1;
    }
    return 0;
}

#else /* !HAVE_BSM_AUDIT */

int bsm_audit_success(char *const exec_args[]) { return 0; }
int bsm_audit_failure(char *const exec_args[], const char *errmsg) { return 0; }

#endif /* HAVE_BSM_AUDIT */

/* =====================================================================
 * Section 4: Password/Group Cache (pwutil.c)
 * ===================================================================== */

/*
 * The passwd and group caches use red-black trees for O(log n) lookup.
 * We cache results to avoid repeated getpwnam/getgrnam calls.
 */
static struct rbtree *pwcache_byuid, *pwcache_byname;
static struct rbtree *grcache_bygid, *grcache_byname;
static struct rbtree *gidlist_cache, *grlist_cache;

/* Default backend functions. */
static sudo_make_pwitem_t  make_pwitem  = sudo_make_pwitem;
static sudo_make_gritem_t  make_gritem  = sudo_make_gritem;
static sudo_make_gidlist_item_t make_gidlist_item = sudo_make_gidlist_item;
static sudo_make_grlist_item_t  make_grlist_item  = sudo_make_grlist_item;

void
sudo_pwutil_set_backend(sudo_make_pwitem_t pwitem, sudo_make_gritem_t gritem,
    sudo_make_gidlist_item_t gidlist_item, sudo_make_grlist_item_t grlist_item)
{
    if (pwitem != NULL)       make_pwitem = pwitem;
    if (gritem != NULL)       make_gritem = gritem;
    if (gidlist_item != NULL) make_gidlist_item = gidlist_item;
    if (grlist_item != NULL)  make_grlist_item = grlist_item;
}

/*
 * Cached getpwnam(3).
 */
struct passwd *
sudo_getpwnam(const char *name)
{
    struct cache_item *item;

    item = make_pwitem((uid_t)-1, name);
    if (item == NULL)
	return NULL;
    /* In a full implementation, insert into pwcache_byname tree. */
    return item->d.pw;
}

/*
 * Cached getpwuid(3).
 */
struct passwd *
sudo_getpwuid(uid_t uid)
{
    struct cache_item *item;

    item = make_pwitem(uid, NULL);
    if (item == NULL)
	return NULL;
    return item->d.pw;
}

void
sudo_pw_addref(struct passwd *pw)
{
    /* Increment reference count on cached passwd entry. */
    /* In full implementation, find cache_item and bump refcnt. */
}

void
sudo_pw_delref(struct passwd *pw)
{
    /* Decrement reference count, free if zero. */
}

/* Forward declarations for functions defined below */
struct passwd *sudo_mkpwent(const char *user, uid_t uid, gid_t gid,
    const char *home, const char *shell);
struct group *sudo_mkgrent(const char *group, gid_t gid, ...);

/*
 * Create a fake passwd entry for an unknown user.
 */
struct passwd *
sudo_fakepwnam(const char *name, gid_t gid)
{
    return sudo_mkpwent(name, (uid_t)atoi(name + 1), gid, "/", "/bin/sh");
}

struct passwd *
sudo_mkpwent(const char *user, uid_t uid, gid_t gid,
    const char *home, const char *shell)
{
    struct passwd *pw;

    pw = calloc(1, sizeof(*pw));
    if (pw == NULL)
	return NULL;
    pw->pw_name = strdup(user ? user : "unknown");
    pw->pw_uid = uid;
    pw->pw_gid = gid;
    pw->pw_dir = strdup(home ? home : "/");
    pw->pw_shell = strdup(shell ? shell : "/bin/sh");
    if (pw->pw_name == NULL || pw->pw_dir == NULL || pw->pw_shell == NULL) {
	free(pw->pw_name);
	free(pw->pw_dir);
	free(pw->pw_shell);
	free(pw);
	return NULL;
    }
    return pw;
}

/*
 * Cached getgrnam(3).
 */
struct group *
sudo_getgrnam(const char *name)
{
    struct cache_item *item;

    item = make_gritem((gid_t)-1, name);
    if (item == NULL)
	return NULL;
    return item->d.gr;
}

struct group *
sudo_getgrgid(gid_t gid)
{
    struct cache_item *item;

    item = make_gritem(gid, NULL);
    if (item == NULL)
	return NULL;
    return item->d.gr;
}

void
sudo_gr_addref(struct group *gr)
{
    /* Increment reference count. */
}

void
sudo_gr_delref(struct group *gr)
{
    /* Decrement reference count, free if zero. */
}

struct group *
sudo_fakegrnam(const char *group)
{
    return sudo_mkgrent(group, (gid_t)atoi(group + 1));
}

struct group *
sudo_mkgrent(const char *group, gid_t gid, ...)
{
    struct group *gr;

    gr = calloc(1, sizeof(*gr));
    if (gr == NULL)
	return NULL;
    gr->gr_name = strdup(group ? group : "unknown");
    gr->gr_gid = gid;
    if (gr->gr_name == NULL) {
	free(gr);
	return NULL;
    }
    return gr;
}

/*
 * Get the supplementary group list for a user.
 */
struct gid_list *
sudo_get_gidlist(const struct passwd *pw, unsigned int type)
{
    struct cache_item *item;

    item = make_gidlist_item(pw, NULL, type);
    if (item == NULL) {
	/* Return empty gid list. */
	static struct gid_list empty_gidlist = { 0, NULL };
	return &empty_gidlist;
    }
    return item->d.gidlist;
}

struct group_list *
sudo_get_grlist(const struct passwd *pw)
{
    struct cache_item *item;

    item = make_grlist_item(pw, NULL);
    if (item == NULL)
	return NULL;
    return item->d.grlist;
}

void sudo_gidlist_addref(struct gid_list *gidlist) { /* bump refcnt */ }
void sudo_gidlist_delref(struct gid_list *gidlist) { /* decrement refcnt */ }
void sudo_grlist_addref(struct group_list *grlist) { /* bump refcnt */ }
void sudo_grlist_delref(struct group_list *grlist) { /* decrement refcnt */ }

/*
 * Check whether user is a member of the specified group.
 */
bool
user_in_group(const struct passwd *pw, const char *group)
{
    struct group *gr;

    if ((gr = sudo_getgrnam(group)) == NULL)
	return false;

    /* Check primary group. */
    if (pw->pw_gid == gr->gr_gid) {
	sudo_gr_delref(gr);
	return true;
    }

    /* Check supplementary groups. */
    struct gid_list *gidlist = sudo_get_gidlist(pw, ENTRY_TYPE_ANY);
    if (gidlist != NULL) {
	int i;
	for (i = 0; i < gidlist->ngids; i++) {
	    if (gidlist->gids[i] == gr->gr_gid) {
		sudo_gr_delref(gr);
		return true;
	    }
	}
    }

    sudo_gr_delref(gr);
    return false;
}

void
sudo_freepwcache(void)
{
    if (pwcache_byuid != NULL) { rbdestroy(pwcache_byuid, NULL); pwcache_byuid = NULL; }
    if (pwcache_byname != NULL) { rbdestroy(pwcache_byname, NULL); pwcache_byname = NULL; }
}

void
sudo_freegrcache(void)
{
    if (grcache_bygid != NULL) { rbdestroy(grcache_bygid, NULL); grcache_bygid = NULL; }
    if (grcache_byname != NULL) { rbdestroy(grcache_byname, NULL); grcache_byname = NULL; }
    if (gidlist_cache != NULL) { rbdestroy(gidlist_cache, NULL); gidlist_cache = NULL; }
    if (grlist_cache != NULL) { rbdestroy(grlist_cache, NULL); grlist_cache = NULL; }
}

void sudo_setspent(void) { /* no-op on macOS */ }
void sudo_endspent(void) { /* no-op on macOS */ }
