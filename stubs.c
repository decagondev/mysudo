/*
 * stubs.c — Linker stubs for missing symbols in the consolidated sudo build.
 *
 * These provide minimal implementations for functions that are referenced
 * but not yet fully consolidated. They allow the binary to link and run
 * for basic operations while the full implementations are integrated.
 */

#include "include/sudo.h"
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <stdarg.h>
#include <syslog.h>

extern char **environ;

/* ===================================================================
 * Versioned symbol aliases
 *
 * The upstream sudo uses versioned symbols (_v1 suffix) via macros.
 * main.c calls the _v1 names; util.c defines the unversioned names.
 * Bridge them here.
 * =================================================================== */

/* sudo_conf */
int sudo_conf_read(const char *path, int conf_types);
int sudo_conf_read_v1(const char *path, int conf_types) {
    return sudo_conf_read(path, conf_types);
}

/* sudo_new_key_val */
char *sudo_new_key_val(const char *key, const char *val);
char *sudo_new_key_val_v1(const char *key, const char *val) {
    return sudo_new_key_val(key, val);
}

/* sudo_strtobool */
int sudo_strtobool(const char *str);
int sudo_strtobool_v1(const char *str) {
    return sudo_strtobool(str);
}

/* sudo_strtoid */
id_t sudo_strtoid(const char *str, const char **errstrp);
id_t sudo_strtoid_v1(const char *str, const char **errstrp) {
    return sudo_strtoid(str, errstrp);
}

/* sudo_strtomode */
mode_t sudo_strtomode(const char *str, const char **errstrp);
mode_t sudo_strtomode_v1(const char *str, const char **errstrp) {
    return sudo_strtomode(str, errstrp);
}

/* sudo_strsplit */
const char *sudo_strsplit(const char *str, const char *endstr,
    const char *sep, const char **last);
const char *sudo_strsplit_v1(const char *str, const char *endstr,
    const char *sep, const char **last) {
    return sudo_strsplit(str, endstr, sep, last);
}

/* sudo_parse_gids — parse comma-separated gid list */
int sudo_parse_gids(const char *gidstr, const gid_t *basegid, gid_t **gidsp) {
    const char *cp = gidstr;
    int ngids = 0, maxgids = 32;
    gid_t *gids;

    gids = reallocarray(NULL, maxgids, sizeof(gid_t));
    if (gids == NULL)
        return -1;

    if (basegid != NULL)
        gids[ngids++] = *basegid;

    while (*cp != '\0') {
        char *ep;
        unsigned long ul = strtoul(cp, &ep, 10);
        if (ep == cp) break;
        if (ngids >= maxgids) {
            maxgids *= 2;
            gid_t *tmp = reallocarray(gids, maxgids, sizeof(gid_t));
            if (tmp == NULL) { free(gids); return -1; }
            gids = tmp;
        }
        gids[ngids++] = (gid_t)ul;
        if (*ep == ',') ep++;
        cp = ep;
    }
    *gidsp = gids;
    return ngids;
}

int sudo_parse_gids_v1(const char *gidstr, const gid_t *basegid, gid_t **gidsp) {
    return sudo_parse_gids(gidstr, basegid, gidsp);
}

/* sudo_get_ttysize */
void sudo_get_ttysize(int *rows, int *cols);
void sudo_get_ttysize_v1(int *rows, int *cols) {
    sudo_get_ttysize(rows, cols);
}

/* sudo_ev_base_alloc */
struct sudo_event_base *sudo_ev_base_alloc(void);
struct sudo_event_base *sudo_ev_base_alloc_v1(void) {
    return sudo_ev_base_alloc();
}

/* sudo_ev_get_fd */
int sudo_ev_get_fd(struct sudo_event *ev) {
    return ev ? ev->fd : -1;
}

/* sudo_term_is_raw */
bool sudo_term_is_raw(int fd);
bool sudo_term_is_raw_v1(int fd) {
    return sudo_term_is_raw(fd);
}

/* sudo_lbuf */
void sudo_lbuf_init_v1(void *lbuf, int (*output)(const char *),
    int indent, const char *continuation, int cols) {
    (void)lbuf; (void)output; (void)indent; (void)continuation; (void)cols;
}
void sudo_lbuf_destroy_v1(void *lbuf) { (void)lbuf; }
bool sudo_lbuf_append_v1(void *lbuf, const char *fmt, ...) {
    (void)lbuf; (void)fmt;
    return true;
}
void sudo_lbuf_print_v1(void *lbuf) { (void)lbuf; }

/* sudo_debug_update_fd */
void sudo_debug_update_fd_v1(int ofd, int nfd) { (void)ofd; (void)nfd; }

/* sudo_conf_debug_files */
struct sudo_conf_debug_file_list *sudo_conf_debug_files_v1(const char *prog) {
    (void)prog;
    return NULL;
}

/* sudo_conf_plugins */
struct plugin_info {
    TAILQ_ENTRY(plugin_info) entries;
    char *path;
    char *symbol_name;
    char **options;
    unsigned int lineno;
};
TAILQ_HEAD(plugin_info_list, plugin_info);

struct plugin_info_list *sudo_conf_plugins_v1(void) {
    static struct plugin_info_list empty = TAILQ_HEAD_INITIALIZER(empty);
    return &empty;
}

/* sudo_ttyname_dev */
char *sudo_ttyname_dev_v1(dev_t dev, char *buf, size_t buflen) {
    (void)dev;
    if (buf && buflen > 0) buf[0] = '\0';
    return NULL;
}

/* sudo_freezero */
void sudo_freezero(void *ptr, size_t size) {
    if (ptr) {
        memset_s(ptr, size, 0, size);
        free(ptr);
    }
}

/* sudo_vwarnx_nodebug */
void sudo_vwarnx_nodebug(const char *fmt, va_list ap) {
    fprintf(stderr, "sudo: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
}

/* ===================================================================
 * I/O logging stubs
 * =================================================================== */

struct io_buffer_list iobufs = SLIST_HEAD_INITIALIZER(iobufs);
int io_fds[6] = {-1, -1, -1, -1, -1, -1};
int ttymode = TERM_COOKED;

bool log_ttyin(const char *buf, unsigned int n, struct io_buffer *iob) {
    (void)buf; (void)n; (void)iob; return true;
}
bool log_ttyout(const char *buf, unsigned int n, struct io_buffer *iob) {
    (void)buf; (void)n; (void)iob; return true;
}
bool log_stdin(const char *buf, unsigned int n, struct io_buffer *iob) {
    (void)buf; (void)n; (void)iob; return true;
}
bool log_stdout(const char *buf, unsigned int n, struct io_buffer *iob) {
    (void)buf; (void)n; (void)iob; return true;
}
bool log_stderr(const char *buf, unsigned int n, struct io_buffer *iob) {
    (void)buf; (void)n; (void)iob; return true;
}
void log_suspend(struct exec_closure *ec, int signo) { (void)ec; (void)signo; }
void log_winchange(struct exec_closure *ec, unsigned int r, unsigned int c) {
    (void)ec; (void)r; (void)c;
}

void init_ttyblock(void) {}

void add_io_events(struct sudo_event_base *evbase) { (void)evbase; }
void del_io_events(bool nonblocking) { (void)nonblocking; }
void free_io_bufs(void) {}

void io_buf_new(int rfd, int wfd,
    bool (*action)(const char *, unsigned int, struct io_buffer *),
    void (*read_cb)(int, int, void *),
    void (*write_cb)(int, int, void *),
    struct exec_closure *ec, struct io_buffer_list *head) {
    (void)rfd; (void)wfd; (void)action; (void)read_cb;
    (void)write_cb; (void)ec; (void)head;
}

int safe_close(int fd) { return close(fd); }
void ev_free_by_fd(struct sudo_event_base *evbase, int fd) {
    (void)evbase; (void)fd;
}

/* ===================================================================
 * Intercept stubs
 * =================================================================== */

void *intercept_setup(int fd, struct sudo_event_base *evbase,
    struct command_details *details) {
    (void)fd; (void)evbase; (void)details;
    return NULL;
}

void intercept_cleanup(void) {}

/* ===================================================================
 * Red-black tree stubs
 * =================================================================== */

struct rbtree {
    struct rbnode *root;
    int (*compar)(const void *, const void *);
    int count;
};

struct rbtree *rbcreate(int (*compar)(const void *, const void *)) {
    struct rbtree *t = calloc(1, sizeof(*t));
    if (t) t->compar = compar;
    return t;
}

void rbdestroy(struct rbtree *tree, void (*destroy)(void *)) {
    (void)destroy;
    free(tree);
}

struct rbnode *rbfind(struct rbtree *tree, void *key) {
    (void)tree; (void)key;
    return NULL;
}

int rbinsert(struct rbtree *tree, void *data, struct rbnode **node) {
    (void)tree; (void)data;
    if (node) *node = NULL;
    return 0;
}

void *rbdelete(struct rbtree *tree, struct rbnode *node) {
    (void)tree; (void)node;
    return NULL;
}

int rbisempty(struct rbtree *tree) {
    return tree == NULL || tree->count == 0;
}

void rbapply(struct rbtree *tree, int (*func)(void *, void *),
    void *cookie, int order) {
    (void)tree; (void)func; (void)cookie; (void)order;
}

/* ===================================================================
 * Misc stubs
 * =================================================================== */

/* utmp — session record keeping */
bool utmp_login(const char *from_line, const char *to_line, int ttyfd,
    const char *user) {
    (void)from_line; (void)to_line; (void)ttyfd; (void)user;
    return true;
}

bool utmp_logout(const char *line, int status) {
    (void)line; (void)status;
    return true;
}

/* tcsetpgrp_nobg — set foreground pgrp without SIGTTOU */
int tcsetpgrp_nobg(int fd, pid_t pgrp) {
    sigset_t set, oset;
    int ret;
    sigemptyset(&set);
    sigaddset(&set, SIGTTOU);
    sigprocmask(SIG_BLOCK, &set, &oset);
    ret = tcsetpgrp(fd, pgrp);
    sigprocmask(SIG_SETMASK, &oset, NULL);
    return ret;
}

/* sudo_edit — sudoedit mode */
int sudo_edit(struct command_details *details) {
    (void)details;
    fprintf(stderr, "sudoedit: not yet implemented in consolidated build\n");
    return 1;
}

/* log_warning */
void log_warning(int flags, const char *fmt, ...) {
    va_list ap;
    (void)flags;
    fprintf(stderr, "sudo: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
}

/* get_boottime / get_starttime */
int get_boottime(struct timespec *ts) {
    ts->tv_sec = 0;
    ts->tv_nsec = 0;
    /* On macOS, use sysctl to get kern.boottime */
    struct timeval btv;
    size_t len = sizeof(btv);
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    if (sysctl(mib, 2, &btv, &len, NULL, 0) == 0) {
        ts->tv_sec = btv.tv_sec;
        ts->tv_nsec = btv.tv_usec * 1000;
        return 0;
    }
    return -1;
}

int get_starttime(pid_t pid, struct timespec *ts) {
    struct kinfo_proc kp;
    size_t len = sizeof(kp);
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (sysctl(mib, 4, &kp, &len, NULL, 0) == 0) {
        ts->tv_sec = kp.kp_proc.p_starttime.tv_sec;
        ts->tv_nsec = kp.kp_proc.p_starttime.tv_usec * 1000;
        return 0;
    }
    ts->tv_sec = 0;
    ts->tv_nsec = 0;
    return -1;
}
