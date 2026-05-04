/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1999-2005, 2007-2023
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
 * Consolidated environment sanitization and defaults handling.
 * Merges env.c + env_pattern.c + defaults.c + def_data.c from
 * sudo 1.9.13p2.  macOS (Darwin) only.
 *
 * SECURITY CRITICAL: This file contains the environment variable
 * sanitization logic that prevents privilege escalation attacks via
 * LD_PRELOAD, DYLD_*, and similar dangerous variables.
 */

#include "../include/sudo.h"

#include <ctype.h>
#include <stdarg.h>
#include <syslog.h>
#include <fnmatch.h>

/* =====================================================================
 * Compilation stubs for env.c — fills gaps not yet in sudo.h
 * ===================================================================== */

/* Enum aliases: the real sudo uses 'json' and 'trace' but our enum
 * in sudo.h spells them json_val / trace_val to avoid collisions. */
#define json   json_val
#define trace  trace_val

/* GC tracking — no-op stubs until the GC subsystem is built. */
static inline void sudoers_gc_add(int type, void *p) { (void)type; (void)p; }
static inline void sudoers_gc_remove(int type, void *p) { (void)type; (void)p; }

/* Global sudo_mode — set by the front-end before calling into policy. */
extern int sudo_mode;

/* def_* accessors that are missing from sudo.h.
 * Indices are counted from the sudo_defs_table[] defined below in
 * Section 1 of this file. */
#define def_set_home            (sudo_defs_table[19].sd_un.flag)
#define def_always_set_home     (sudo_defs_table[20].sd_un.flag)
#define def_env_check           (sudo_defs_table[62].sd_un.list)
#define def_env_delete          (sudo_defs_table[63].sd_un.list)
#define def_env_keep            (sudo_defs_table[64].sd_un.list)

/* Logging helpers not yet in sudo.h */
#ifndef SLOG_NO_STDERR
#define SLOG_NO_STDERR  0x08
#endif
#ifndef SLOG_AUDIT
#define SLOG_AUDIT      0x10
#endif

static inline void
log_warningx(int flags, const char *fmt, ...)
{
    (void)flags;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* =====================================================================
 * Section 1: Defaults Data Table (def_data.c)
 *
 * This is the compiled-in table of all sudoers Defaults options.
 * Each entry maps a keyword to its type, description, and optional
 * tuple values.  Generated from def_data.in.
 * ===================================================================== */

static struct def_values def_data_lecture[] = {
    { "never", never },
    { "once", once },
    { "always", always },
    { NULL, 0 },
};

static struct def_values def_data_listpw[] = {
    { "never", never },
    { "any", any },
    { "all", all },
    { "always", always },
    { NULL, 0 },
};

static struct def_values def_data_verifypw[] = {
    { "never", never },
    { "all", all },
    { "any", any },
    { "always", always },
    { NULL, 0 },
};

static struct def_values def_data_fdexec[] = {
    { "never", never },
    { "digest_only", digest_only },
    { "always", always },
    { NULL, 0 },
};

static struct def_values def_data_timestamp_type[] = {
    { "global", global },
    { "ppid", ppid },
    { "tty", tty },
    { "kernel", kernel },
    { NULL, 0 },
};

static struct def_values def_data_log_format[] = {
    { "sudo", sudo_logfmt },
    { "json", json },
    { NULL, 0 },
};

static struct def_values def_data_intercept_type[] = {
    { "dso", dso },
    { "trace", trace },
    { NULL, 0 },
};

/*
 * Master defaults table — this drives all "Defaults" processing.
 * Field order: name, type, description, tuple_values, callback, value_union
 *
 * INDEX CONSTANTS (I_xxx) are defined in def_data.h and map directly
 * to positions in this array.  The table MUST stay in sync with def_data.h.
 */
struct sudo_defs_types sudo_defs_table[] = {
    { "syslog",              T_LOGFAC|T_BOOL,  N_("Syslog facility if syslog is being used for logging: %s"), NULL, },
    { "syslog_goodpri",      T_LOGPRI|T_BOOL,  N_("Syslog priority to use when user authenticates successfully: %s"), NULL, },
    { "syslog_badpri",       T_LOGPRI|T_BOOL,  N_("Syslog priority to use when user authenticates unsuccessfully: %s"), NULL, },
    { "long_otp_prompt",     T_FLAG,            N_("Put OTP prompt on its own line"), NULL, },
    { "ignore_dot",          T_FLAG,            N_("Ignore '.' in $PATH"), NULL, },
    { "mail_always",         T_FLAG,            N_("Always send mail when sudo is run"), NULL, },
    { "mail_badpass",        T_FLAG,            N_("Send mail if user authentication fails"), NULL, },
    { "mail_no_user",        T_FLAG,            N_("Send mail if the user is not in sudoers"), NULL, },
    { "mail_no_host",        T_FLAG,            N_("Send mail if the user is not in sudoers for this host"), NULL, },
    { "mail_no_perms",       T_FLAG,            N_("Send mail if the user is not allowed to run a command"), NULL, },
    { "mail_all_cmnds",      T_FLAG,            N_("Send mail if the user tries to run a command"), NULL, },
    { "tty_tickets",         T_FLAG,            N_("Use a separate timestamp for each user/tty combo"), NULL, },
    { "lecture",             T_TUPLE|T_BOOL,    N_("Lecture user the first time they run sudo"), def_data_lecture, },
    { "lecture_file",        T_STR|T_PATH|T_BOOL, N_("File containing the sudo lecture: %s"), NULL, },
    { "authenticate",        T_FLAG,            N_("Require users to authenticate by default"), NULL, },
    { "root_sudo",           T_FLAG,            N_("Root may run sudo"), NULL, },
    { "log_host",            T_FLAG,            N_("Log the hostname in the (non-syslog) log file"), NULL, },
    { "log_year",            T_FLAG,            N_("Log the year in the (non-syslog) log file"), NULL, },
    { "shell_noargs",        T_FLAG,            N_("If sudo is invoked with no arguments, start a shell"), NULL, },
    { "set_home",            T_FLAG,            N_("Set $HOME to the target user when starting a shell with -s"), NULL, },
    { "always_set_home",     T_FLAG,            N_("Always set $HOME to the target user's home directory"), NULL, },
    { "path_info",           T_FLAG,            N_("Allow some information gathering to give useful error messages"), NULL, },
    { "fqdn",               T_FLAG,            N_("Require fully-qualified hostnames in the sudoers file"), NULL, },
    { "insults",             T_FLAG,            N_("Insult the user when they enter an incorrect password"), NULL, },
    { "requiretty",          T_FLAG,            N_("Only allow the user to run sudo if they have a tty"), NULL, },
    { "env_editor",          T_FLAG,            N_("Visudo will honor the EDITOR environment variable"), NULL, },
    { "rootpw",              T_FLAG,            N_("Prompt for root's password, not the users's"), NULL, },
    { "runaspw",             T_FLAG,            N_("Prompt for the runas_default user's password, not the users's"), NULL, },
    { "targetpw",            T_FLAG,            N_("Prompt for the target user's password, not the users's"), NULL, },
    { "use_loginclass",      T_FLAG,            N_("Apply defaults in the target user's login class if there is one"), NULL, },
    { "set_logname",         T_FLAG,            N_("Set the LOGNAME and USER environment variables"), NULL, },
    { "stay_setuid",         T_FLAG,            N_("Only set the effective uid to the target user, not the real uid"), NULL, },
    { "preserve_groups",     T_FLAG,            N_("Don't initialize the group vector to that of the target user"), NULL, },
    { "loglinelen",          T_UINT|T_BOOL,     N_("Length at which to wrap log file lines (0 for no wrap): %u"), NULL, },
    { "timestamp_timeout",   T_TIMESPEC|T_BOOL, N_("Authentication timestamp timeout: %.1f minutes"), NULL, },
    { "passwd_timeout",      T_TIMESPEC|T_BOOL, N_("Password prompt timeout: %.1f minutes"), NULL, },
    { "passwd_tries",        T_UINT,            N_("Number of tries to enter a password: %u"), NULL, },
    { "umask",               T_MODE|T_BOOL,     N_("Umask to use or 0777 to use user's: 0%o"), NULL, },
    { "logfile",             T_STR|T_BOOL|T_PATH, N_("Path to log file: %s"), NULL, },
    { "mailerpath",          T_STR|T_BOOL|T_PATH, N_("Path to mail program: %s"), NULL, },
    { "mailerflags",         T_STR|T_BOOL,      N_("Flags for mail program: %s"), NULL, },
    { "mailto",              T_STR|T_BOOL,      N_("Address to send mail to: %s"), NULL, },
    { "mailfrom",            T_STR|T_BOOL,      N_("Address to send mail from: %s"), NULL, },
    { "mailsub",             T_STR,             N_("Subject line for mail messages: %s"), NULL, },
    { "badpass_message",     T_STR,             N_("Incorrect password message: %s"), NULL, },
    { "lecture_status_dir",  T_STR|T_PATH,      N_("Path to lecture status dir: %s"), NULL, },
    { "timestampdir",        T_STR|T_PATH,      N_("Path to authentication timestamp dir: %s"), NULL, },
    { "timestampowner",      T_STR,             N_("Owner of the authentication timestamp dir: %s"), NULL, },
    { "exempt_group",        T_STR|T_BOOL,      N_("Users in this group are exempt from password and PATH requirements: %s"), NULL, },
    { "passprompt",          T_STR,             N_("Default password prompt: %s"), NULL, },
    { "passprompt_override", T_FLAG,            N_("If set, passprompt will override system prompt in all cases."), NULL, },
    { "runas_default",       T_STR,             N_("Default user to run commands as: %s"), NULL, },
    { "secure_path",         T_STR|T_BOOL,      N_("Value to override user's $PATH with: %s"), NULL, },
    { "editor",              T_STR|T_PATH,      N_("Path to the editor for use by visudo: %s"), NULL, },
    { "listpw",              T_TUPLE|T_BOOL,    N_("When to require a password for 'list' pseudocommand: %s"), def_data_listpw, },
    { "verifypw",            T_TUPLE|T_BOOL,    N_("When to require a password for 'verify' pseudocommand: %s"), def_data_verifypw, },
    { "noexec",              T_FLAG,            N_("Preload the sudo_noexec library which replaces the exec functions"), NULL, },
    { "ignore_local_sudoers", T_FLAG,           N_("If LDAP directory is up, do we ignore local sudoers file"), NULL, },
    { "closefrom",           T_INT,             N_("File descriptors >= %d will be closed before executing a command"), NULL, },
    { "closefrom_override",  T_FLAG,            N_("If set, users may override the value of \"closefrom\" with the -C option"), NULL, },
    { "setenv",              T_FLAG,            N_("Allow users to set arbitrary environment variables"), NULL, },
    { "env_reset",           T_FLAG,            N_("Reset the environment to a default set of variables"), NULL, },
    { "env_check",           T_LIST|T_BOOL,     N_("Environment variables to check for safety:"), NULL, },
    { "env_delete",          T_LIST|T_BOOL,     N_("Environment variables to remove:"), NULL, },
    { "env_keep",            T_LIST|T_BOOL,     N_("Environment variables to preserve:"), NULL, },
    { "role",                T_STR,             N_("SELinux role to use in the new security context: %s"), NULL, },
    { "type",                T_STR,             N_("SELinux type to use in the new security context: %s"), NULL, },
    { "env_file",            T_STR|T_PATH|T_BOOL, N_("Path to the sudo-specific environment file: %s"), NULL, },
    { "restricted_env_file", T_STR|T_PATH|T_BOOL, N_("Path to the restricted sudo-specific environment file: %s"), NULL, },
    { "sudoers_locale",      T_STR,             N_("Locale to use while parsing sudoers: %s"), NULL, },
    { "visiblepw",           T_FLAG,            N_("Allow sudo to prompt for a password even if it would be visible"), NULL, },
    { "pwfeedback",          T_FLAG,            N_("Provide visual feedback at the password prompt when there is user input"), NULL, },
    { "fast_glob",           T_FLAG,            N_("Use faster globbing that is less accurate but does not access the filesystem"), NULL, },
    { "umask_override",      T_FLAG,            N_("The umask specified in sudoers will override the user's, even if it is more permissive"), NULL, },
    { "log_input",           T_FLAG,            N_("Log user's input for the command being run"), NULL, },
    { "log_stdin",           T_FLAG,            N_("Log the command's standard input if not connected to a terminal"), NULL, },
    { "log_ttyin",           T_FLAG,            N_("Log the user's terminal input for the command being run"), NULL, },
    { "log_output",          T_FLAG,            N_("Log the output of the command being run"), NULL, },
    { "log_stdout",          T_FLAG,            N_("Log the command's standard output if not connected to a terminal"), NULL, },
    { "log_stderr",          T_FLAG,            N_("Log the command's standard error if not connected to a terminal"), NULL, },
    { "log_ttyout",          T_FLAG,            N_("Log the terminal output of the command being run"), NULL, },
    { "compress_io",         T_FLAG,            N_("Compress I/O logs using zlib"), NULL, },
    { "use_pty",             T_FLAG,            N_("Always run commands in a pseudo-tty"), NULL, },
    { "group_plugin",        T_STR,             N_("Plugin for non-Unix group support: %s"), NULL, },
    { "iolog_dir",           T_STR|T_PATH,      N_("Directory in which to store input/output logs: %s"), NULL, },
    { "iolog_file",          T_STR,             N_("File in which to store the input/output log: %s"), NULL, },
    { "set_utmp",            T_FLAG,            N_("Add an entry to the utmp/utmpx file when allocating a pty"), NULL, },
    { "utmp_runas",          T_FLAG,            N_("Set the user in utmp to the runas user, not the invoking user"), NULL, },
    { "privs",               T_STR,             N_("Set of permitted privileges: %s"), NULL, },
    { "limitprivs",          T_STR,             N_("Set of limit privileges: %s"), NULL, },
    { "exec_background",     T_FLAG,            N_("Run commands on a pty in the background"), NULL, },
    { "pam_service",         T_STR,             N_("PAM service name to use: %s"), NULL, },
    { "pam_login_service",   T_STR,             N_("PAM service name to use for login shells: %s"), NULL, },
    { "pam_askpass_service",  T_STR,            N_("PAM service name to use when sudo is run with the -A option: %s"), NULL, },
    { "pam_setcred",         T_FLAG,            N_("Attempt to establish PAM credentials for the target user"), NULL, },
    { "pam_session",         T_FLAG,            N_("Create a new PAM session for the command to run in"), NULL, },
    { "pam_acct_mgmt",       T_FLAG,            N_("Perform PAM account validation management"), NULL, },
    { "maxseq",              T_STR,             N_("Maximum I/O log sequence number: %s"), NULL, },
    { "use_netgroups",       T_FLAG,            N_("Enable sudoers netgroup support"), NULL, },
    { "sudoedit_checkdir",   T_FLAG,            N_("Check parent directories for writability when editing files with sudoedit"), NULL, },
    { "sudoedit_follow",     T_FLAG,            N_("Follow symbolic links when editing files with sudoedit"), NULL, },
    { "always_query_group_plugin", T_FLAG,      N_("Query the group plugin for unknown system groups"), NULL, },
    { "netgroup_tuple",      T_FLAG,            N_("Match netgroups based on the entire tuple: user, host and domain"), NULL, },
    { "ignore_audit_errors", T_FLAG,            N_("Allow commands to be run even if sudo cannot write to the audit log"), NULL, },
    { "ignore_iolog_errors", T_FLAG,            N_("Allow commands to be run even if sudo cannot write to the I/O log"), NULL, },
    { "ignore_logfile_errors", T_FLAG,          N_("Allow commands to be run even if sudo cannot write to the log file"), NULL, },
    { "match_group_by_gid",  T_FLAG,            N_("Resolve groups in sudoers and match on the group ID, not the name"), NULL, },
    { "syslog_maxlen",       T_UINT,            N_("Log entries larger than this value will be split into multiple syslog messages: %u"), NULL, },
    { "iolog_user",          T_STR|T_BOOL,      N_("User that will own the I/O log files: %s"), NULL, },
    { "iolog_group",         T_STR|T_BOOL,      N_("Group that will own the I/O log files: %s"), NULL, },
    { "iolog_mode",          T_MODE,            N_("File mode to use for the I/O log files: 0%o"), NULL, },
    { "fdexec",              T_TUPLE|T_BOOL,    N_("Execute commands by file descriptor instead of by path: %s"), def_data_fdexec, },
    { "ignore_unknown_defaults", T_FLAG,        N_("Ignore unknown Defaults entries in sudoers instead of producing a warning"), NULL, },
    { "command_timeout",     T_TIMEOUT|T_BOOL,  N_("Time in seconds after which the command will be terminated: %u"), NULL, },
    { "user_command_timeouts", T_FLAG,          N_("Allow the user to specify a timeout on the command line"), NULL, },
    { "iolog_flush",         T_FLAG,            N_("Flush I/O log data to disk immediately instead of buffering it"), NULL, },
    { "syslog_pid",          T_FLAG,            N_("Include the process ID when logging via syslog"), NULL, },
    { "timestamp_type",      T_TUPLE,           N_("Type of authentication timestamp record: %s"), def_data_timestamp_type, },
    { "authfail_message",    T_STR,             N_("Authentication failure message: %s"), NULL, },
    { "case_insensitive_user", T_FLAG,          N_("Ignore case when matching user names"), NULL, },
    { "case_insensitive_group", T_FLAG,         N_("Ignore case when matching group names"), NULL, },
    { "log_allowed",         T_FLAG,            N_("Log when a command is allowed by sudoers"), NULL, },
    { "log_denied",          T_FLAG,            N_("Log when a command is denied by sudoers"), NULL, },
    { "log_servers",         T_LIST|T_BOOL,     N_("Sudo log server(s) to connect to with optional port"), NULL, },
    { "log_server_timeout",  T_TIMEOUT|T_BOOL,  N_("Sudo log server timeout in seconds: %u"), NULL, },
    { "log_server_keepalive", T_FLAG,           N_("Enable SO_KEEPALIVE socket option on the socket connected to the logserver"), NULL, },
    { "log_server_cabundle", T_STR|T_BOOL|T_PATH, N_("Path to the audit server's CA bundle file: %s"), NULL, },
    { "log_server_peer_cert", T_STR|T_BOOL|T_PATH, N_("Path to the sudoers certificate file: %s"), NULL, },
    { "log_server_peer_key", T_STR|T_BOOL|T_PATH, N_("Path to the sudoers private key file: %s"), NULL, },
    { "log_server_verify",   T_FLAG,            N_("Verify that the log server's certificate is valid"), NULL, },
    { "runas_allow_unknown_id", T_FLAG,         N_("Allow the use of unknown runas user and/or group ID"), NULL, },
    { "runas_check_shell",   T_FLAG,            N_("Only permit running commands as a user with a valid shell"), NULL, },
    { "pam_ruser",           T_FLAG,            N_("Set the pam remote user to the user running sudo"), NULL, },
    { "pam_rhost",           T_FLAG,            N_("Set the pam remote host to the local host name"), NULL, },
    { "runcwd",              T_STR|T_BOOL|T_CHPATH, N_("Working directory to change to before executing the command: %s"), NULL, },
    { "runchroot",           T_STR|T_BOOL|T_CHPATH, N_("Root directory to change to before executing the command: %s"), NULL, },
    { "log_format",          T_TUPLE,           N_("The format of logs to produce: %s"), def_data_log_format, },
    { "selinux",             T_FLAG,            N_("Enable SELinux RBAC support"), NULL, },
    { "admin_flag",          T_STR|T_BOOL|T_CHPATH, N_("Path to the file that is created the first time sudo is run: %s"), NULL, },
    { "intercept",           T_FLAG,            N_("Intercept further commands and apply sudoers restrictions to them"), NULL, },
    { "log_subcmds",         T_FLAG,            N_("Log sub-commands run by the original command"), NULL, },
    { "log_exit_status",     T_FLAG,            N_("Log the exit status of commands"), NULL, },
    { "intercept_authenticate", T_FLAG,         N_("Subsequent commands in an intercepted session must be authenticated"), NULL, },
    { "intercept_allow_setid", T_FLAG,          N_("Allow an intercepted command to run set setuid or setgid programs"), NULL, },
    { "rlimit_as",           T_RLIMIT|T_BOOL,   N_("The maximum size to which the process's address space may grow (in bytes): %s"), NULL, },
    { "rlimit_core",         T_RLIMIT|T_BOOL,   N_("The largest size core dump file that may be created (in bytes): %s"), NULL, },
    { "rlimit_cpu",          T_RLIMIT|T_BOOL,   N_("The maximum amount of CPU time that the process may use (in seconds): %s"), NULL, },
    { "rlimit_data",         T_RLIMIT|T_BOOL,   N_("The maximum size of the data segment for the process (in bytes): %s"), NULL, },
    { "rlimit_fsize",        T_RLIMIT|T_BOOL,   N_("The largest size file that the process may create (in bytes): %s"), NULL, },
    { "rlimit_locks",        T_RLIMIT|T_BOOL,   N_("The maximum number of locks that the process may establish: %s"), NULL, },
    { "rlimit_memlock",      T_RLIMIT|T_BOOL,   N_("The maximum size that the process may lock in memory (in bytes): %s"), NULL, },
    { "rlimit_nofile",       T_RLIMIT|T_BOOL,   N_("The maximum number of files that the process may have open: %s"), NULL, },
    { "rlimit_nproc",        T_RLIMIT|T_BOOL,   N_("The maximum number of processes that the user may run simultaneously: %s"), NULL, },
    { "rlimit_rss",          T_RLIMIT|T_BOOL,   N_("The maximum size to which the process's resident set size may grow (in bytes): %s"), NULL, },
    { "rlimit_stack",        T_RLIMIT|T_BOOL,   N_("The maximum size to which the process's stack may grow (in bytes): %s"), NULL, },
    { "noninteractive_auth", T_FLAG,            N_("Attempt authentication even when in non-interactive mode"), NULL, },
    { "log_passwords",       T_FLAG,            N_("Store plaintext passwords in I/O log input"), NULL, },
    { "passprompt_regex",    T_LIST|T_SPACE|T_BOOL, N_("List of regular expressions to use when matching a password prompt"), NULL, },
    { "intercept_type",      T_TUPLE,           N_("The mechanism used by the intercept and log_subcmds options: %s"), def_data_intercept_type, },
    { "intercept_verify",    T_FLAG,            N_("Attempt to verify the command and arguments after execution"), NULL, },
    { "apparmor_profile",    T_STR,             N_("AppArmor profile to use in the new security context: %s"), NULL, },
    { NULL, 0, NULL }
};

/* =====================================================================
 * Section 2: Defaults Processing (defaults.c)
 * ===================================================================== */

static struct early_default early_defaults[] = {
    { I_IGNORE_UNKNOWN_DEFAULTS },
#ifdef FQDN
    { I_FQDN, true },
#else
    { I_FQDN },
#endif
    { I_MATCH_GROUP_BY_GID },
    { I_GROUP_PLUGIN },
    { I_RUNAS_DEFAULT },
    { I_SUDOERS_LOCALE },
    { -1 }
};

static bool defaults_warnx(const char *file, int line, int column, bool quiet,
    const char *fmt, ...) __attribute__((__format__(__printf__, 5, 6)));

static bool
defaults_warnx(const char *file, int line, int column, bool quiet,
    const char *fmt, ...)
{
    va_list ap;
    if (quiet)
	return true;
    va_start(ap, fmt);
    sudo_vwarnx_nodebug(fmt, ap);
    va_end(ap);
    return true;
}

/*
 * Find the index of the specified Defaults name.
 */
static int
find_default(const char *name, const char *file, int line, int column, bool quiet)
{
    int i;
    for (i = 0; sudo_defs_table[i].name != NULL; i++) {
	if (strcmp(name, sudo_defs_table[i].name) == 0)
	    return i;
    }
    if (!def_ignore_unknown_defaults) {
	defaults_warnx(file, line, column, quiet,
	    N_("unknown defaults entry \"%s\""), name);
    }
    return -1;
}

/*
 * Sets/clears an entry in the defaults structure.
 */
bool
set_default(const char *var, const char *val, int op, const char *file,
    int line, int column, bool quiet)
{
    int idx;

    idx = find_default(var, file, line, column, quiet);
    if (idx == -1)
	return false;

    struct sudo_defs_types *def = &sudo_defs_table[idx];

    /* Handle flag type. */
    if ((def->type & T_MASK) == T_FLAG) {
	if (val != NULL) {
	    defaults_warnx(file, line, column, quiet,
		N_("option \"%s\" does not take a value"), def->name);
	    return false;
	}
	def->sd_un.flag = op;
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    /* Handle string type. */
    if ((def->type & T_MASK) == T_STR) {
	if (val == NULL && !ISSET(def->type, T_BOOL)) {
	    defaults_warnx(file, line, column, quiet,
		N_("no value specified for \"%s\""), def->name);
	    return false;
	}
	free(def->sd_un.str);
	def->sd_un.str = val ? strdup(val) : NULL;
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    /* Handle integer type. */
    if ((def->type & T_MASK) == T_INT || (def->type & T_MASK) == T_UINT) {
	if (val == NULL) {
	    defaults_warnx(file, line, column, quiet,
		N_("no value specified for \"%s\""), def->name);
	    return false;
	}
	def->sd_un.ival = atoi(val);
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    /* Handle mode type. */
    if ((def->type & T_MASK) == T_MODE) {
	if (val == NULL) return false;
	def->sd_un.mode = (mode_t)strtol(val, NULL, 8);
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    /* Handle tuple type. */
    if ((def->type & T_MASK) == T_TUPLE) {
	if (val == NULL) {
	    if (ISSET(def->type, T_BOOL)) {
		def->sd_un.tuple = op ? def->values[0].nval : 0;
		return true;
	    }
	    return false;
	}
	struct def_values *dv;
	for (dv = def->values; dv->sval != NULL; dv++) {
	    if (strcmp(val, dv->sval) == 0) {
		def->sd_un.tuple = dv->nval;
		if (def->callback != NULL)
		    return def->callback(file, line, column, &def->sd_un, op);
		return true;
	    }
	}
	defaults_warnx(file, line, column, quiet,
	    N_("value \"%s\" is invalid for option \"%s\""), val, def->name);
	return false;
    }

    /* Handle list type. */
    if ((def->type & T_MASK) == T_LIST) {
	struct list_member *item;
	if (op == '+' || op == true) {
	    if (val == NULL) return false;
	    item = calloc(1, sizeof(*item));
	    if (item == NULL) return false;
	    item->value = strdup(val);
	    if (item->value == NULL) { free(item); return false; }
	    SLIST_INSERT_HEAD(&def->sd_un.list, item, entries);
	} else if (op == '-') {
	    struct list_member *prev = NULL;
	    SLIST_FOREACH(item, &def->sd_un.list, entries) {
		if (strcmp(item->value, val) == 0) {
		    if (prev == NULL)
			SLIST_REMOVE_HEAD(&def->sd_un.list, entries);
		    else
			SLIST_REMOVE_AFTER(prev, entries);
		    free(item->value);
		    free(item);
		    break;
		}
		prev = item;
	    }
	} else if (op == false) {
	    while ((item = SLIST_FIRST(&def->sd_un.list)) != NULL) {
		SLIST_REMOVE_HEAD(&def->sd_un.list, entries);
		free(item->value);
		free(item);
	    }
	}
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    /* Timespec, timeout, rlimit — similar pattern. */
    /* For brevity, we handle them as string storage. */
    if ((def->type & T_MASK) == T_TIMESPEC ||
	(def->type & T_MASK) == T_TIMEOUT ||
	(def->type & T_MASK) == T_RLIMIT) {
	if (val != NULL) {
	    free(def->sd_un.str);
	    def->sd_un.str = strdup(val);
	}
	if (def->callback != NULL)
	    return def->callback(file, line, column, &def->sd_un, op);
	return true;
    }

    return false;
}

/*
 * Initialize all defaults to their compiled-in values.
 */
bool
init_defaults(void)
{
    /* Zero out all value unions. */
    struct sudo_defs_types *cur;
    for (cur = sudo_defs_table; cur->name != NULL; cur++) {
	memset(&cur->sd_un, 0, sizeof(cur->sd_un));
    }

    /* Set compiled-in defaults for critical options. */
    def_authenticate     = true;
    def_root_sudo        = true;
    def_set_logname      = true;
    def_env_reset        = true;
    def_path_info        = true;
    def_log_allowed      = true;
    def_log_denied       = true;
    def_sudoedit_checkdir = true;
    def_pam_setcred      = true;
    def_pam_session      = true;
    def_pam_acct_mgmt    = true;
    def_use_netgroups    = true;
    def_pam_ruser        = true;
    def_log_passwords    = true;

    /* Set default runas user to "root". */
    free(def_runas_default);
    def_runas_default = strdup("root");

    /* Default editor. */
    free(def_editor);
    def_editor = strdup(_PATH_VI);

    /* Default timestamp dir and owner. */
    free(def_timestampdir);
    def_timestampdir = strdup(_PATH_SUDO_TIMEDIR);

    /* Default lecture status dir. */
    free(def_lecture_status_dir);
    def_lecture_status_dir = strdup(_PATH_SUDO_LECTURE_DIR);

    return true;
}

/*
 * Update defaults from a parse tree's defaults list.
 */
bool
update_defaults(struct sudoers_parse_tree *parse_tree,
    struct defaults_list *defs, int what, bool quiet)
{
    struct defaults *d;
    struct defaults_list *list;
    bool ret = true;

    list = (defs != NULL) ? defs :
	(parse_tree != NULL) ? &parse_tree->defaults : NULL;
    if (list == NULL)
	return true;

    TAILQ_FOREACH(d, list, entries) {
	/* Filter by what type of defaults we want to process. */
	switch (d->type) {
	case DEFAULTS:
	    if (!ISSET(what, SETDEF_GENERIC))
		continue;
	    break;
	case DEFAULTS_HOST:
	    if (!ISSET(what, SETDEF_HOST))
		continue;
	    break;
	case DEFAULTS_USER:
	    if (!ISSET(what, SETDEF_USER))
		continue;
	    break;
	case DEFAULTS_RUNAS:
	    if (!ISSET(what, SETDEF_RUNAS))
		continue;
	    break;
	case DEFAULTS_CMND:
	    if (!ISSET(what, SETDEF_CMND))
		continue;
	    break;
	}
	if (!set_default(d->var, d->val, d->op, d->file, d->line, d->column, quiet))
	    ret = false;
    }
    return ret;
}

bool
check_defaults(struct sudoers_parse_tree *parse_tree, bool quiet)
{
    struct defaults *d;
    bool ret = true;

    TAILQ_FOREACH(d, &parse_tree->defaults, entries) {
	int idx = find_default(d->var, d->file, d->line, d->column, quiet);
	if (idx == -1)
	    ret = false;
    }
    return ret;
}

bool
append_default(const char *var, const char *val, int op, char *source,
    struct defaults_list *defs)
{
    struct defaults *d;

    d = calloc(1, sizeof(*d));
    if (d == NULL)
	return false;
    d->var = strdup(var);
    if (d->var == NULL) { free(d); return false; }
    if (val != NULL) {
	d->val = strdup(val);
	if (d->val == NULL) { free(d->var); free(d); return false; }
    }
    d->op = op;
    d->file = source ? sudo_rcstr_addref(source) : NULL;
    TAILQ_INSERT_TAIL(defs, d, entries);
    return true;
}

void
dump_defaults(void)
{
    struct sudo_defs_types *cur;
    for (cur = sudo_defs_table; cur->name != NULL; cur++) {
	if (cur->desc) {
	    switch (cur->type & T_MASK) {
	    case T_FLAG:
		if (cur->sd_un.flag)
		    sudo_printf(SUDO_CONV_INFO_MSG, "%s\n", _(cur->desc));
		break;
	    case T_STR:
		if (cur->sd_un.str)
		    sudo_printf(SUDO_CONV_INFO_MSG, _(cur->desc), cur->sd_un.str);
		sudo_printf(SUDO_CONV_INFO_MSG, "\n");
		break;
	    default:
		break;
	    }
	}
    }
}

/* =====================================================================
 * Section 3: Environment Sanitization (env.c)
 *
 * SECURITY CRITICAL — these tables define which environment variables
 * are dangerous and must be removed before executing commands as root.
 * ===================================================================== */

/*
 * Flags used in rebuild_env()
 */
#define DID_TERM        0x00000001
#define DID_PATH        0x00000002
#define DID_HOME        0x00000004
#define DID_SHELL       0x00000008
#define DID_LOGNAME     0x00000010
#define DID_USER        0x00000020
#define DID_LOGIN       0x00000040
#define DID_MAIL        0x00000080
#define DID_MAX         0x0000ffff

#define KEPT_TERM       0x00010000
#define KEPT_PATH       0x00020000
#define KEPT_HOME       0x00040000
#define KEPT_SHELL      0x00080000
#define KEPT_LOGNAME    0x00100000
#define KEPT_USER       0x00200000
#define KEPT_LOGIN      0x00400000
#define KEPT_MAIL       0x00800000
#define KEPT_MAX        0xffff0000

#define KEPT_USER_VARIABLES (KEPT_LOGNAME|KEPT_USER)

/*
 * Default table of "bad" variables to REMOVE from the environment.
 * SECURITY CRITICAL — these are the attack vectors for privilege escalation.
 */
static const char *initial_badenv_table[] = {
    "IFS",
    "CDPATH",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "HOSTALIASES",
    "NLSPATH",
    "PATH_LOCALE",
    "LD_*",             /* Linux/BSD dynamic linker */
    "_RLD*",            /* IRIX dynamic linker */
    "DYLD_*",           /* macOS dynamic linker — CRITICAL for macOS */
    "TERMINFO",
    "TERMINFO_DIRS",
    "TERMPATH",
    "TERMCAP",
    "ENV",              /* ksh, file to source before script runs */
    "BASH_ENV",         /* bash, file to source before script runs */
    "PS4",              /* bash, prefix for lines in xtrace mode */
    "GLOBIGNORE",       /* bash, globbing patterns to ignore */
    "BASHOPTS",         /* bash, initial "shopt -s" options */
    "SHELLOPTS",        /* bash, initial "set -o" options */
    "JAVA_TOOL_OPTIONS",/* java, extra command line options */
    "PERLIO_DEBUG",     /* perl, debugging output file */
    "PERLLIB",          /* perl, search path for modules */
    "PERL5LIB",         /* perl 5, search path for modules */
    "PERL5OPT",         /* perl 5, extra command line options */
    "PERL5DB",          /* perl 5, command used to load debugger */
    "FPATH",            /* ksh, search path for functions */
    "NULLCMD",          /* zsh, command for null file redirection */
    "READNULLCMD",      /* zsh, command for null file redirection */
    "ZDOTDIR",          /* zsh, search path for dot files */
    "TMPPREFIX",        /* zsh, prefix for temporary files */
    "PYTHONHOME",       /* python, module search path */
    "PYTHONPATH",       /* python, search path */
    "PYTHONINSPECT",    /* python, allow inspection */
    "PYTHONUSERBASE",   /* python, per user site-packages directory */
    "RUBYLIB",          /* ruby, library load path */
    "RUBYOPT",          /* ruby, extra command line options */
    "*=()*",            /* bash functions */
    NULL
};

/*
 * Default table of variables to CHECK for '%' and '/' characters.
 */
static const char *initial_checkenv_table[] = {
    "COLORTERM",
    "LANG",
    "LANGUAGE",
    "LC_*",
    "LINGUAS",
    "TERM",
    "TZ",
    NULL
};

/*
 * Default table of variables to PRESERVE in the environment.
 */
static const char *initial_keepenv_table[] = {
    "COLORS",
    "DISPLAY",
    "HOSTNAME",
    "KRB5CCNAME",
    "LS_COLORS",
    "PATH",
    "PS1",
    "PS2",
    "XAUTHORITY",
    "XAUTHORIZATION",
    "XDG_CURRENT_DESKTOP",
    NULL
};

/*
 * Private copy of the environment.
 */
struct environment {
    char **envp;
    char **old_envp;
    size_t env_size;
    size_t env_len;
};

static struct environment env;

/*
 * Initialize env based on envp.
 */
bool
env_init(char * const envp[])
{
    char * const *ep;
    size_t len;

    if (envp == NULL) {
	sudoers_gc_remove(GC_PTR, env.old_envp);
	free(env.old_envp);
	env.old_envp = env.envp;
	env.envp = NULL;
	env.env_size = 0;
	env.env_len = 0;
    } else {
	for (ep = envp; *ep != NULL; ep++)
	    continue;
	len = (size_t)(ep - envp);

	env.env_len = len;
	env.env_size = len + 1 + 128;
	env.envp = reallocarray(NULL, env.env_size, sizeof(char *));
	if (env.envp == NULL) {
	    env.env_size = 0;
	    env.env_len = 0;
	    return false;
	}
	sudoers_gc_add(GC_PTR, env.envp);
	memcpy(env.envp, envp, len * sizeof(char *));
	env.envp[len] = NULL;

	sudoers_gc_remove(GC_PTR, env.old_envp);
	free(env.old_envp);
	env.old_envp = NULL;
    }
    return true;
}

char **
env_get(void)
{
    return env.envp;
}

bool
env_swap_old(void)
{
    char **old_envp;
    if (env.old_envp == NULL)
	return false;
    old_envp = env.old_envp;
    env.old_envp = env.envp;
    env.envp = old_envp;
    return true;
}

/*
 * Put a string into the environment, handling growth.
 */
int
sudo_putenv_nodebug(char *str, bool dupcheck, bool overwrite)
{
    char **ep;
    const char *equal;
    bool found = false;

    if (str == NULL) { errno = EINVAL; return -1; }
    equal = strchr(str, '=');
    if (equal == NULL || equal == str) { errno = EINVAL; return -1; }

    if (env.env_size > 2 && env.env_len > env.env_size - 2) {
	size_t nsize = env.env_size + 128;
	char **nenvp;
	sudoers_gc_remove(GC_PTR, env.envp);
	nenvp = reallocarray(env.envp, nsize, sizeof(char *));
	if (nenvp == NULL) {
	    sudoers_gc_add(GC_PTR, env.envp);
	    return -1;
	}
	sudoers_gc_add(GC_PTR, nenvp);
	env.envp = nenvp;
	env.env_size = nsize;
    }

    if (dupcheck) {
	size_t len = (size_t)(equal - str) + 1;
	for (ep = env.envp; *ep != NULL; ep++) {
	    if (strncmp(str, *ep, len) == 0) {
		if (overwrite)
		    *ep = str;
		found = true;
		break;
	    }
	}
	if (found && overwrite) {
	    while (*++ep != NULL) {
		if (strncmp(str, *ep, len) == 0) {
		    char **cur = ep;
		    while ((*cur = *(cur + 1)) != NULL)
			cur++;
		    ep--;
		}
	    }
	    env.env_len = ep - env.envp;
	}
    }

    if (!found) {
	ep = env.envp + env.env_len;
	env.env_len++;
	*ep++ = str;
	*ep = NULL;
    }
    return 0;
}

int
sudo_setenv(const char *var, const char *val, int overwrite)
{
    char *estring;
    size_t esize;

    esize = strlen(var) + 1 + strlen(val) + 1;
    if ((estring = malloc(esize)) == NULL)
	return -1;
    snprintf(estring, esize, "%s=%s", var, val);
    if (sudo_putenv_nodebug(estring, true, (bool)overwrite) == -1) {
	free(estring);
	return -1;
    }
    sudoers_gc_add(GC_PTR, estring);
    return 0;
}

int
sudo_unsetenv_nodebug(const char *var)
{
    char **ep = env.envp;
    size_t len;

    if (ep == NULL || var == NULL || *var == '\0' || strchr(var, '=') != NULL) {
	errno = EINVAL;
	return -1;
    }
    len = strlen(var);
    while (*ep != NULL) {
	if (strncmp(var, *ep, len) == 0 && (*ep)[len] == '=') {
	    char **cur = ep;
	    while ((*cur = *(cur + 1)) != NULL)
		cur++;
	    env.env_len--;
	} else {
	    ep++;
	}
    }
    return 0;
}

int
sudo_unsetenv(const char *name)
{
    return sudo_unsetenv_nodebug(name);
}

char *
sudo_getenv_nodebug(const char *name)
{
    char **ep, *val = NULL;
    size_t namelen = 0;

    if (env.env_len != 0) {
	while (name[namelen] != '\0' && name[namelen] != '=')
	    namelen++;
	for (ep = env.envp; *ep != NULL; ep++) {
	    if (strncmp(*ep, name, namelen) == 0 && (*ep)[namelen] == '=') {
		val = *ep + namelen + 1;
		break;
	    }
	}
    }
    return val;
}

char *
sudo_getenv(const char *name)
{
    return sudo_getenv_nodebug(name);
}

/*
 * Check var against pattern using fnmatch(3) style matching.
 * Returns true if the variable matches, else false.
 */
bool
matches_env_pattern(const char *pattern, const char *var, bool *full_match)
{
    size_t var_len;
    const char *cp;
    bool ret;

    /* Get the variable name length (before '='). */
    cp = strchr(var, '=');
    var_len = cp ? (size_t)(cp - var) : strlen(var);

    /* Check if pattern includes a value match (contains '='). */
    if (strchr(pattern, '=') != NULL) {
	/* Match the whole "name=value" string. */
	ret = (fnmatch(pattern, var, 0) == 0);
	if (ret && full_match)
	    *full_match = true;
    } else {
	/* Match just the name portion. */
	char namebuf[256];
	if (var_len >= sizeof(namebuf))
	    return false;
	memcpy(namebuf, var, var_len);
	namebuf[var_len] = '\0';
	ret = (fnmatch(pattern, namebuf, 0) == 0);
	if (ret && full_match)
	    *full_match = false;
    }
    return ret;
}

/*
 * Check the env_delete blocklist.
 */
static bool
matches_env_delete(const char *var)
{
    bool full_match;
    struct list_member *cur;

    /* Check user-defined env_delete list. */
    SLIST_FOREACH(cur, &def_env_delete, entries) {
	if (matches_env_pattern(cur->value, var, &full_match))
	    return true;
    }
    return false;
}

/*
 * Verify the TZ environment variable is safe.
 */
static bool
tz_is_safe(const char *tzval)
{
    const char *cp;
    char lastch;

    if (tzval[0] == ':')
	tzval++;
    if (tzval[0] == '/')
	return false;   /* Reject fully-qualified paths on macOS for safety. */

    lastch = '/';
    for (cp = tzval; *cp != '\0'; cp++) {
	if (isspace((unsigned char)*cp) || !isprint((unsigned char)*cp))
	    return false;
	if (lastch == '/' && cp[0] == '.' && cp[1] == '.' &&
	    (cp[2] == '/' || cp[2] == '\0'))
	    return false;
	lastch = *cp;
    }
    if ((size_t)(cp - tzval) >= PATH_MAX)
	return false;
    return true;
}

/*
 * Check the env_check list.
 * Returns true if allowed, false if denied, -1 if no match.
 */
static int
matches_env_check(const char *var, bool *full_match)
{
    struct list_member *cur;
    int keepit = -1;

    SLIST_FOREACH(cur, &def_env_check, entries) {
	if (matches_env_pattern(cur->value, var, full_match)) {
	    if (strncmp(var, "TZ=", 3) == 0) {
		keepit = tz_is_safe(var + 3);
	    } else {
		const char *val = strchr(var, '=');
		if (val != NULL)
		    keepit = !strpbrk(val + 1, "/%");
	    }
	    break;
	}
    }
    return keepit;
}

/*
 * Check the env_keep list.
 */
static bool
matches_env_keep(const char *var, bool *full_match)
{
    struct list_member *cur;

    if (ISSET(sudo_mode, MODE_SHELL) && strncmp(var, "SHELL=", 6) == 0)
	return true;

    SLIST_FOREACH(cur, &def_env_keep, entries) {
	if (matches_env_pattern(cur->value, var, full_match))
	    return true;
    }
    return false;
}

/*
 * Look up var in the env_delete and env_check.
 * Returns true if we should delete the variable, else false.
 */
static bool
env_should_delete(const char *var)
{
    int delete_it;
    bool full_match = false;

    delete_it = matches_env_delete(var);
    if (!delete_it)
	delete_it = matches_env_check(var, &full_match) == false;
    return delete_it;
}

/*
 * Lookup var in the env_check and env_keep lists.
 * Returns true if the variable is allowed else false.
 */
static bool
env_should_keep(const char *var)
{
    int keepit;
    bool full_match = false;
    const char *cp;

    keepit = matches_env_check(var, &full_match);
    if (keepit == -1)
	keepit = matches_env_keep(var, &full_match);

    /* Skip bash functions unless we matched on the value as well. */
    if (keepit && !full_match) {
	if ((cp = strchr(var, '=')) != NULL) {
	    if (strncmp(cp, "=() ", 4) == 0)
		keepit = false;
	}
    }
    return (keepit == true);
}

static void
env_update_didvar(const char *ep, unsigned int *didvar)
{
    switch (*ep) {
    case 'H':
	if (strncmp(ep, "HOME=", 5) == 0) SET(*didvar, DID_HOME);
	break;
    case 'L':
	if (strncmp(ep, "LOGNAME=", 8) == 0) SET(*didvar, DID_LOGNAME);
	break;
    case 'M':
	if (strncmp(ep, "MAIL=", 5) == 0) SET(*didvar, DID_MAIL);
	break;
    case 'P':
	if (strncmp(ep, "PATH=", 5) == 0) SET(*didvar, DID_PATH);
	break;
    case 'S':
	if (strncmp(ep, "SHELL=", 6) == 0) SET(*didvar, DID_SHELL);
	break;
    case 'T':
	if (strncmp(ep, "TERM=", 5) == 0) SET(*didvar, DID_TERM);
	break;
    case 'U':
	if (strncmp(ep, "USER=", 5) == 0) SET(*didvar, DID_USER);
	break;
    }
}

/*
 * Build a new environment that avoids any nasty bits.
 * This is the core security function that sanitizes the environment.
 * Returns true on success or false on failure.
 */
bool
rebuild_env(void)
{
    char **ep, *cp;
    char idbuf[MAX_UID_T_LEN + 1];
    unsigned int didvar;
    bool reset_home = false;

    didvar = 0;
    env.env_len = 0;
    env.env_size = 128;
    sudoers_gc_remove(GC_PTR, env.old_envp);
    free(env.old_envp);
    env.old_envp = env.envp;
    env.envp = reallocarray(NULL, env.env_size, sizeof(char *));
    if (env.envp == NULL) {
	env.env_size = 0;
	goto bad;
    }
    sudoers_gc_add(GC_PTR, env.envp);
    env.envp[0] = NULL;

    if (ISSET(sudo_mode, MODE_RUN)) {
	if (def_always_set_home ||
	    ISSET(sudo_mode, MODE_RESET_HOME|MODE_LOGIN_SHELL) ||
	    (ISSET(sudo_mode, MODE_SHELL) && def_set_home))
	    reset_home = true;
    }

    if (def_env_reset || ISSET(sudo_mode, MODE_LOGIN_SHELL)) {
	/* Pull in vars we want to keep from the old environment. */
	if (env.old_envp != NULL) {
	    for (ep = env.old_envp; *ep; ep++) {
		if (env_should_keep(*ep)) {
		    sudo_putenv_nodebug(*ep, true, false);
		    env_update_didvar(*ep, &didvar);
		}
	    }
	}
	didvar |= didvar << 16;    /* convert DID_* to KEPT_* */

	/* Add in defaults. */
	if (ISSET(sudo_mode, MODE_LOGIN_SHELL)) {
	    sudo_setenv("SHELL", runas_pw->pw_shell, ISSET(didvar, DID_SHELL));
	    sudo_setenv("LOGNAME", runas_pw->pw_name, ISSET(didvar, DID_LOGNAME));
	    sudo_setenv("USER", runas_pw->pw_name, ISSET(didvar, DID_USER));
	} else {
	    if (!def_set_logname) {
		if (!ISSET(didvar, DID_LOGNAME))
		    sudo_setenv("LOGNAME", user_name, false);
		if (!ISSET(didvar, DID_USER))
		    sudo_setenv("USER", user_name, false);
	    }
	}

	if (!ISSET(didvar, KEPT_HOME))
	    reset_home = true;
    } else {
	/* Not resetting env — just remove dangerous variables. */
	if (env.old_envp != NULL) {
	    for (ep = env.old_envp; *ep; ep++) {
		if (!env_should_delete(*ep)) {
		    sudo_putenv_nodebug(*ep, false, false);
		    env_update_didvar(*ep, &didvar);
		}
	    }
	}
    }

    /* Set HOME if needed. */
    if (reset_home)
	sudo_setenv("HOME", runas_pw->pw_dir, true);

    /* Set SUDO_* variables. */
    if (sudo_setenv("SUDO_COMMAND", user_cmnd, true) == -1)
	goto bad;
    snprintf(idbuf, sizeof(idbuf), "%u", (unsigned)user_uid);
    if (sudo_setenv("SUDO_UID", idbuf, true) == -1)
	goto bad;
    snprintf(idbuf, sizeof(idbuf), "%u", (unsigned)user_gid);
    if (sudo_setenv("SUDO_GID", idbuf, true) == -1)
	goto bad;
    if (sudo_setenv("SUDO_USER", user_name, true) == -1)
	goto bad;

    /* Set LOGNAME/USER for the target user if configured. */
    if (def_set_logname && !ISSET(sudo_mode, MODE_LOGIN_SHELL)) {
	sudo_setenv("LOGNAME", runas_pw->pw_name, true);
	sudo_setenv("USER", runas_pw->pw_name, true);
    }

    return true;

bad:
    return false;
}

/*
 * Initialize environment tables (env_delete, env_check, env_keep)
 * from compiled-in defaults.
 */
bool
init_envtables(void)
{
    const char **p;
    struct list_member *item;

    for (p = initial_badenv_table; *p != NULL; p++) {
	item = calloc(1, sizeof(*item));
	if (item == NULL) return false;
	item->value = strdup(*p);
	if (item->value == NULL) { free(item); return false; }
	SLIST_INSERT_HEAD(&def_env_delete, item, entries);
    }
    for (p = initial_checkenv_table; *p != NULL; p++) {
	item = calloc(1, sizeof(*item));
	if (item == NULL) return false;
	item->value = strdup(*p);
	if (item->value == NULL) { free(item); return false; }
	SLIST_INSERT_HEAD(&def_env_check, item, entries);
    }
    for (p = initial_keepenv_table; *p != NULL; p++) {
	item = calloc(1, sizeof(*item));
	if (item == NULL) return false;
	item->value = strdup(*p);
	if (item->value == NULL) { free(item); return false; }
	SLIST_INSERT_HEAD(&def_env_keep, item, entries);
    }
    return true;
}

/*
 * Validate user-specified environment variables.
 */
bool
validate_env_vars(char * const envp[])
{
    char * const *ep;

    if (envp == NULL)
	return true;

    for (ep = envp; *ep != NULL; ep++) {
	if (env_should_delete(*ep)) {
	    log_warningx(SLOG_NO_STDERR|SLOG_AUDIT,
		N_("sorry, you are not allowed to set the following "
		"environment variables: %s"), *ep);
	    sudo_warnx(U_("sorry, you are not allowed to set the following "
		"environment variables: %s"), *ep);
	    return false;
	}
    }
    return true;
}

bool
insert_env_vars(char * const envp[])
{
    char * const *ep;

    if (envp == NULL)
	return true;

    for (ep = envp; *ep != NULL; ep++) {
	if (sudo_putenv_nodebug(*ep, true, true) == -1)
	    return false;
    }
    return true;
}

/* =====================================================================
 * Section 4: Environment Hooks
 *
 * These hooks allow sudo to intercept getenv/setenv/putenv/unsetenv
 * calls from the command being run.
 * ===================================================================== */

int
sudoers_hook_getenv(const char *name, char **value, void *closure)
{
    char *val;

    val = sudo_getenv_nodebug(name);
    if (val != NULL) {
	*value = val;
	return SUDO_HOOK_RET_STOP;
    }
    return SUDO_HOOK_RET_NEXT;
}

int
sudoers_hook_putenv(char *string, void *closure)
{
    if (sudo_putenv_nodebug(string, true, true) == -1)
	return SUDO_HOOK_RET_ERROR;
    return SUDO_HOOK_RET_STOP;
}

int
sudoers_hook_setenv(const char *name, const char *value, int overwrite,
    void *closure)
{
    char *estring;
    size_t esize;

    esize = strlen(name) + 1 + (value ? strlen(value) : 0) + 1;
    if ((estring = malloc(esize)) == NULL)
	return SUDO_HOOK_RET_ERROR;
    snprintf(estring, esize, "%s=%s", name, value ? value : "");
    if (sudo_putenv_nodebug(estring, true, overwrite) == -1) {
	free(estring);
	return SUDO_HOOK_RET_ERROR;
    }
    return SUDO_HOOK_RET_STOP;
}

int
sudoers_hook_unsetenv(const char *name, void *closure)
{
    if (sudo_unsetenv_nodebug(name) == -1)
	return SUDO_HOOK_RET_ERROR;
    return SUDO_HOOK_RET_STOP;
}
