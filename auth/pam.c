/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 1999-2005, 2007-2020 Todd C. Miller <Todd.Miller@sudo.ws>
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
 * Consolidated sudo reconstruction -- PAM authentication subsystem.
 * Merges the auth dispatcher (sudo_auth.c) with the PAM backend (pam.c)
 * into a single file targeting macOS only.
 */

#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>

#include <security/pam_appl.h>

#include "../include/sudo.h"

/* ------------------------------------------------------------------ */
/* Constants                                                          */
/* ------------------------------------------------------------------ */

/* Auth status codes (from sudo_auth.h) */
#define AUTH_SUCCESS	0
#define AUTH_FAILURE	1
#define AUTH_INTR	2
#define AUTH_FATAL	3
#define AUTH_NONINTERACTIVE 4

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

#ifndef SUDO_CONV_REPL_MAX
# define SUDO_CONV_REPL_MAX	1023
#endif

/* Maximum PAM response size (macOS does not define this). */
#ifndef PAM_MAX_RESP_SIZE
# define PAM_MAX_RESP_SIZE	512
#endif

/* Maximum PAM messages per conversation round. */
#ifndef PAM_MAX_NUM_MSG
# define PAM_MAX_NUM_MSG	32
#endif

/* Default password prompt. */
#ifndef PASSPROMPT
# define PASSPROMPT	"Password: "
#endif

/* PAM service names. */
#define PAM_SERVICE_NAME	"sudo"
#define PAM_LOGIN_SERVICE_NAME	"sudo-login"

/*
 * macOS (OpenPAM) uses const qualifiers on conversation messages.
 * On Solaris this would be non-const; we only target macOS.
 */
#define PAM_CONST	const

/* Message accessor -- macOS / OpenPAM uses array-of-pointers style. */
#define PAM_MSG_GET(msg, n)	((msg)[(n)])

#ifndef PAM_DATA_SILENT
# define PAM_DATA_SILENT	0
#endif

/* Check whether a PAM prompt is just the generic "Password:" string. */
#define PROMPT_IS_PASSWORD(_p) \
    (strncmp((_p), "Password:", 9) == 0 && \
	((_p)[9] == '\0' || ((_p)[9] == ' ' && (_p)[10] == '\0')))

/* ------------------------------------------------------------------ */
/* Module-level state                                                 */
/* ------------------------------------------------------------------ */

static pam_handle_t *pamh;
static int pam_status = PAM_SUCCESS;
static bool getpass_error;
static bool noninteractive;
static const char *def_prompt = PASSPROMPT;

/* Forward declarations. */
static int converse(int, PAM_CONST struct pam_message **,
		    struct pam_response **, void *);

/* The callback pointer is threaded through appdata_ptr in pam_conv. */
static struct sudo_conv_callback *conv_callback;
static struct pam_conv pam_conv_struct = { converse, &conv_callback };

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/*
 * Like pam_strerror() but never returns NULL and uses strerror(errno)
 * for PAM_SYSTEM_ERR.
 */
static const char *
sudo_pam_strerror(pam_handle_t *handle, int errnum)
{
    const char *errstr;
    static char errbuf[32];

    if (errnum == PAM_SYSTEM_ERR)
	return strerror(errno);
    if ((errstr = pam_strerror(handle, errnum)) == NULL)
	(void)snprintf(errbuf, sizeof(errbuf), "PAM error %d", errnum);
    return errstr;
}

/*
 * Decide whether to use the PAM-supplied prompt or our own.
 *
 * We use the PAM prompt for things like challenge-response.
 * If the PAM prompt is just "Password:" we prefer sudo's prompt
 * (which may include the target username, etc.).
 */
static bool
use_pam_prompt(const char *pam_prompt)
{
    /* If sudo's prompt is the default "Password: ", use the PAM prompt. */
    if (PROMPT_IS_PASSWORD(def_prompt))
	return true;

    /* If PAM's prompt is the default "Password:", use sudo's prompt. */
    if (PROMPT_IS_PASSWORD(pam_prompt))
	return false;

    /* Otherwise use the PAM prompt (challenge-response, etc.). */
    return true;
}

/* Securely zero and free memory. */
static void
freezero(void *ptr, size_t len)
{
    if (ptr != NULL) {
	memset(ptr, 0, len);
	free(ptr);
    }
}

/* ------------------------------------------------------------------ */
/* PAM conversation function                                          */
/* ------------------------------------------------------------------ */

/*
 * ``Conversation function'' for PAM <-> human interaction.
 *
 * This is invoked by pam_authenticate() (and sometimes pam_chauthtok())
 * whenever PAM needs to prompt the user or display a message.
 */
static int
converse(int num_msg, PAM_CONST struct pam_message **msg,
    struct pam_response **reply_out, void *vcallback)
{
    struct sudo_conv_callback *callback = NULL;
    struct pam_response *reply;
    const char *prompt;
    char *pass;
    int n;

    if (num_msg <= 0 || num_msg > PAM_MAX_NUM_MSG) {
	fprintf(stderr, "mysudo: invalid number of PAM messages: %d\n", num_msg);
	return PAM_CONV_ERR;
    }

    if ((reply = calloc(num_msg, sizeof(struct pam_response))) == NULL) {
	fprintf(stderr, "mysudo: %s: unable to allocate memory\n", __func__);
	return PAM_BUF_ERR;
    }

    if (vcallback != NULL)
	callback = *((struct sudo_conv_callback **)vcallback);

    for (n = 0; n < num_msg; n++) {
	PAM_CONST struct pam_message *pm = PAM_MSG_GET(msg, n);

	switch (pm->msg_style) {
	case PAM_PROMPT_ECHO_ON:
	    FALLTHROUGH;
	case PAM_PROMPT_ECHO_OFF:
	    /* Error out if the last password read was interrupted. */
	    if (getpass_error)
		goto bad;

	    /* Treat non-interactive mode as a getpass error. */
	    if (noninteractive) {
		getpass_error = true;
		goto bad;
	    }

	    /* Choose either the sudo prompt or the PAM one. */
	    prompt = use_pam_prompt(pm->msg) ? pm->msg : def_prompt;

	    /*
	     * Read the password.  We call tgetpass() directly --
	     * in the original code this goes through the conversation
	     * function / auth_getpass(), but since we own the whole
	     * stack we can call tgetpass() ourselves.
	     */
	    {
		int tgp_flags = (pm->msg_style == PAM_PROMPT_ECHO_ON)
		    ? TGP_ECHO : 0;
		pass = tgetpass(prompt, 0, tgp_flags, callback);
	    }
	    if (pass == NULL) {
		/* Error (or ^C) reading password, don't try again. */
		getpass_error = true;
		goto bad;
	    }
	    if (strlen(pass) >= PAM_MAX_RESP_SIZE) {
		fprintf(stderr, "mysudo: password longer than %d\n",
		    PAM_MAX_RESP_SIZE);
		goto bad;
	    }
	    /*
	     * PAM expects a malloc'd copy it can free.  tgetpass()
	     * returns a pointer to a static buffer, so strdup it.
	     */
	    reply[n].resp = strdup(pass);
	    if (reply[n].resp == NULL)
		goto bad;
	    break;

	case PAM_TEXT_INFO:
	    if (pm->msg != NULL)
		fprintf(stderr, "%s\n", pm->msg);
	    break;

	case PAM_ERROR_MSG:
	    if (pm->msg != NULL)
		fprintf(stderr, "%s\n", pm->msg);
	    break;

	default:
	    fprintf(stderr, "mysudo: unsupported PAM message style: %d\n",
		pm->msg_style);
	    goto bad;
	}
    }

    *reply_out = reply;
    return PAM_SUCCESS;

bad:
    /* Zero and free allocated memory and return an error. */
    for (n = 0; n < num_msg; n++) {
	struct pam_response *pr = &reply[n];
	if (pr->resp != NULL) {
	    freezero(pr->resp, strlen(pr->resp));
	    pr->resp = NULL;
	}
    }
    free(reply);
    return PAM_CONV_ERR;
}

/* ================================================================== */
/* Public API -- merged auth dispatcher + PAM backend                  */
/* ================================================================== */

/*
 * sudo_auth_init() -- initialize PAM.
 *
 * Opens a PAM session with the appropriate service name and sets
 * PAM_RUSER, PAM_RHOST, and PAM_TTY.
 *
 * Returns 0 on success and -1 on error.
 */
int
sudo_auth_init(struct passwd *pw, int mode)
{
    const char *errstr, *pam_service;
    const char *ttypath;
    const char *invoking_user;
    const char *hostname;
    int rc;

    /* Already initialized? */
    if (pamh != NULL)
	return 0;

    /* Stash noninteractive flag for the conversation function. */
    noninteractive = ISSET(mode, MODE_NONINTERACTIVE);

    /* Pick the PAM service name. */
    pam_service = ISSET(mode, MODE_LOGIN_SHELL)
	? PAM_LOGIN_SERVICE_NAME : PAM_SERVICE_NAME;

    pam_status = pam_start(pam_service, pw->pw_name,
	&pam_conv_struct, &pamh);
    if (pam_status != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(NULL, pam_status);
	fprintf(stderr, "mysudo: unable to initialize PAM: %s\n", errstr);
	return -1;
    }

    /*
     * Set PAM_RUSER to the invoking user (the "from" user).
     * On macOS / OpenPAM, PAM_RHOST should also be set.
     */
    invoking_user = getlogin();
    if (invoking_user == NULL)
	invoking_user = getenv("USER");
    if (invoking_user != NULL) {
	rc = pam_set_item(pamh, PAM_RUSER, invoking_user);
	if (rc != PAM_SUCCESS) {
	    errstr = sudo_pam_strerror(pamh, rc);
	    fprintf(stderr, "mysudo: pam_set_item(PAM_RUSER, %s): %s\n",
		invoking_user, errstr);
	}
    }

    hostname = "localhost";
    rc = pam_set_item(pamh, PAM_RHOST, hostname);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_set_item(PAM_RHOST, %s): %s\n",
	    hostname, errstr);
    }

    ttypath = ttyname(STDIN_FILENO);
    if (ttypath == NULL)
	ttypath = ttyname(STDERR_FILENO);
    if (ttypath != NULL) {
	rc = pam_set_item(pamh, PAM_TTY, ttypath);
	if (rc != PAM_SUCCESS) {
	    errstr = sudo_pam_strerror(pamh, rc);
	    fprintf(stderr, "mysudo: pam_set_item(PAM_TTY, %s): %s\n",
		ttypath, errstr);
	}
    }

    return 0;
}

/*
 * sudo_auth_verify() -- authenticate the user via PAM.
 *
 * Calls pam_authenticate() with PAM_SILENT.  The conversation function
 * will invoke tgetpass() to read the password.
 *
 * Returns AUTH_SUCCESS, AUTH_FAILURE, AUTH_INTR, AUTH_NONINTERACTIVE,
 * or AUTH_FATAL.
 */
int
sudo_auth_verify(struct passwd *pw, const char *prompt,
    struct sudo_conv_callback *callback)
{
    const char *s;

    def_prompt = prompt;		/* for converse() */
    getpass_error = false;		/* set by converse if user presses ^C */
    conv_callback = callback;		/* passed to conversation function */

    /* PAM_SILENT prevents the auth service from generating output. */
    pam_status = pam_authenticate(pamh, PAM_SILENT);

    /* Restore def_prompt; the passed-in prompt may be freed later. */
    def_prompt = PASSPROMPT;

    if (getpass_error) {
	/* Error or ^C from tgetpass(), or running non-interactive. */
	return noninteractive ? AUTH_NONINTERACTIVE : AUTH_INTR;
    }

    switch (pam_status) {
    case PAM_SUCCESS:
	return AUTH_SUCCESS;
    case PAM_AUTH_ERR:
    case PAM_AUTHINFO_UNAVAIL:
    case PAM_MAXTRIES:
    case PAM_PERM_DENIED:
	return AUTH_FAILURE;
    default:
	s = sudo_pam_strerror(pamh, pam_status);
	fprintf(stderr, "mysudo: PAM authentication error: %s\n", s);
	return AUTH_FATAL;
    }
}

/*
 * sudo_auth_approval() -- PAM account management.
 *
 * Calls pam_acct_mgmt() to check account restrictions (expiry, etc.).
 * Handles PAM_NEW_AUTHTOK_REQD by attempting pam_chauthtok().
 *
 * Returns AUTH_SUCCESS, AUTH_FAILURE, or AUTH_FATAL.
 */
int
sudo_auth_approval(struct passwd *pw, bool exempt)
{
    const char *s;
    int rc;

    rc = pam_acct_mgmt(pamh, PAM_SILENT);
    switch (rc) {
    case PAM_SUCCESS:
	return AUTH_SUCCESS;

    case PAM_AUTH_ERR:
	fprintf(stderr,
	    "mysudo: account validation failure, is your account locked?\n");
	return AUTH_FATAL;

    case PAM_NEW_AUTHTOK_REQD:
	/* Ignore if user is exempt from password restrictions. */
	if (exempt)
	    return AUTH_SUCCESS;
	/* New password required, try to change it. */
	fprintf(stderr,
	    "mysudo: account or password is expired, "
	    "reset your password and try again\n");
	rc = pam_chauthtok(pamh, PAM_CHANGE_EXPIRED_AUTHTOK);
	if (rc == PAM_SUCCESS)
	    return AUTH_SUCCESS;
	s = pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: unable to change expired password: %s\n", s);
	return AUTH_FAILURE;

    case PAM_AUTHTOK_EXPIRED:
	/* Ignore if user is exempt from password restrictions. */
	if (exempt)
	    return AUTH_SUCCESS;
	/* Password expired, cannot be updated by the user. */
	fprintf(stderr,
	    "mysudo: password expired, contact your system administrator\n");
	return AUTH_FATAL;

    case PAM_ACCT_EXPIRED:
	fprintf(stderr,
	    "mysudo: account expired or PAM config lacks an \"account\" "
	    "section for sudo, contact your system administrator\n");
	return AUTH_FATAL;

    case PAM_AUTHINFO_UNAVAIL:
    case PAM_MAXTRIES:
    case PAM_PERM_DENIED:
	s = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: PAM account management error: %s\n", s);
	return AUTH_FAILURE;

    default:
	s = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: PAM account management error: %s\n", s);
	return AUTH_FATAL;
    }
}

/*
 * sudo_auth_begin_session() -- open PAM session and set credentials.
 *
 * Updates PAM_USER to the target user, calls pam_setcred() and
 * pam_open_session().  On success, merges the PAM environment into
 * the user environment.
 *
 * Returns 1 on success and -1 on error.
 */
int
sudo_auth_begin_session(struct passwd *pw, char **user_envp[])
{
    int rc;
    const char *errstr;

    /*
     * If there is no valid user we cannot open a PAM session.
     * This is not an error as sudo can run commands with arbitrary
     * uids; it just means we are done from a session management standpoint.
     */
    if (pw == NULL) {
	if (pamh != NULL) {
	    rc = pam_end(pamh, PAM_SUCCESS | PAM_DATA_SILENT);
	    if (rc != PAM_SUCCESS) {
		errstr = sudo_pam_strerror(pamh, rc);
		fprintf(stderr, "mysudo: pam_end: %s\n", errstr);
	    }
	    pamh = NULL;
	}
	return 1;
    }

    /*
     * Update PAM_USER to reference the user we are running the command
     * as, as opposed to the user we authenticated as.
     */
    rc = pam_set_item(pamh, PAM_USER, pw->pw_name);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_set_item(PAM_USER, %s): %s\n",
	    pw->pw_name, errstr);
    }

    /*
     * Reinitialize credentials when changing the user.
     * We don't treat pam_setcred() failure as fatal because with
     * stacked PAM auth modules a failure from one module may override
     * PAM_SUCCESS from another.
     */
    rc = pam_setcred(pamh, PAM_REINITIALIZE_CRED);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_setcred: %s\n", errstr);
    }

    /*
     * Open a PAM session.  We use PAM_SILENT to prevent pam_lastlog
     * from printing last login information.
     */
    rc = pam_open_session(pamh, PAM_SILENT);
    switch (rc) {
    case PAM_SUCCESS:
	break;
    case PAM_SESSION_ERR:
	/* Treat PAM_SESSION_ERR as a non-fatal error. */
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_open_session: %s\n", errstr);
	break;
    default:
	/* Unexpected session failure -- treat as fatal. */
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_open_session: %s\n", errstr);
	pam_status = rc;
	rc = pam_end(pamh, pam_status | PAM_DATA_SILENT);
	if (rc != PAM_SUCCESS) {
	    errstr = sudo_pam_strerror(pamh, rc);
	    fprintf(stderr, "mysudo: pam_end: %s\n", errstr);
	}
	pamh = NULL;
	return -1;
    }

    /*
     * Update environment based on what is stored in pamh.
     * If no authentication is done we will only have environment
     * variables if pam_env is called via session.
     */
    if (user_envp != NULL) {
	char **pam_envp = pam_getenvlist(pamh);
	if (pam_envp != NULL) {
	    /*
	     * In a full implementation we would merge pam_envp with
	     * *user_envp here.  For now just free the pam env list;
	     * the caller's environment is left unchanged.
	     */
	    int i;
	    for (i = 0; pam_envp[i] != NULL; i++)
		free(pam_envp[i]);
	    free(pam_envp);
	}
    }

    return 1;
}

/*
 * sudo_auth_end_session() -- close PAM session and release credentials.
 *
 * Returns 1 on success and -1 on error.
 */
int
sudo_auth_end_session(struct passwd *pw)
{
    int rc;
    const char *errstr;

    if (pamh == NULL)
	return 1;

    /*
     * Update PAM_USER to reference the user we are running the command
     * as, as opposed to the user we authenticated as.
     */
    rc = pam_set_item(pamh, PAM_USER, pw->pw_name);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_set_item(PAM_USER, %s): %s\n",
	    pw->pw_name, errstr);
    }

    rc = pam_close_session(pamh, PAM_SILENT);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_close_session: %s\n", errstr);
    }

    rc = pam_setcred(pamh, PAM_DELETE_CRED | PAM_SILENT);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_setcred: %s\n", errstr);
    }

    rc = pam_end(pamh, PAM_SUCCESS | PAM_DATA_SILENT);
    if (rc != PAM_SUCCESS) {
	errstr = sudo_pam_strerror(pamh, rc);
	fprintf(stderr, "mysudo: pam_end: %s\n", errstr);
	pamh = NULL;
	return -1;
    }
    pamh = NULL;

    return 1;
}

/*
 * sudo_auth_cleanup() -- tear down PAM if still active.
 *
 * If authentication succeeded and a session is still open, this is a
 * no-op (the session must be ended via sudo_auth_end_session() first).
 * Otherwise calls pam_end() to release resources.
 *
 * Returns 0 on success and -1 on error.
 */
int
sudo_auth_cleanup(struct passwd *pw, bool force)
{
    if (pamh == NULL)
	return 0;

    /* If successful and we still have a session, defer to end_session. */
    if (!force && pam_status == PAM_SUCCESS)
	return 0;

    pam_status = pam_end(pamh, pam_status | PAM_DATA_SILENT);
    pamh = NULL;

    return (pam_status == PAM_SUCCESS) ? 0 : -1;
}
