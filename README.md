# mysudo

A consolidated, single-project reconstruction of Apple's `/usr/bin/sudo` (sudo 1.9.13p2), built from reverse engineering analysis and the upstream open-source codebase. Targets macOS (Darwin) arm64 exclusively.

The original sudo source spans ~200 files and 147,000 lines of C across multiple libraries and plugins. This project consolidates the core functionality into **15 files and ~23,000 lines** while preserving the real architecture: PAM authentication, PTY-based execution, credential timestamp caching, environment sanitization, and the sudoers policy engine.

## Build

Requires macOS with Xcode Command Line Tools installed.

```bash
make            # builds ./mysudo
make clean      # removes build artifacts
make count      # shows per-file line counts
```

**Linked libraries** (all ship with macOS):
- `libpam` -- Pluggable Authentication Modules
- `libbsm` -- Basic Security Module (audit framework)
- `libz` -- zlib compression

## Project Structure

```
mysudo/
├── include/
│   └── sudo.h           consolidated header (types, constants, prototypes)
├── main.c               entry point, argument parsing, plugin infrastructure
├── stubs.c              linker stubs and versioned symbol aliases
├── auth/
│   ├── tgetpass.c       password input with terminal control and timeout
│   └── pam.c            PAM authentication (start, verify, session, cleanup)
├── exec/
│   ├── exec.c           execution dispatcher, fork/exec, signal management
│   ├── exec_pty.c       PTY mode: I/O relay, backchannel, window size sync
│   └── exec_nopty.c     no-PTY mode, monitor process, signal forwarding
├── policy/
│   ├── sudoers.c        policy engine, permission switching, alias management
│   ├── parse.c          sudoers file parser, user/host/command matching
│   ├── env.c            environment sanitization, defaults system
│   └── timestamp.c      credential timestamp cache, logging, audit
├── util/
│   ├── event.c          select()-based event loop
│   ├── util.c           error handling, terminal, SHA-256, config parser
│   └── json.c           JSON encoder
├── Makefile
└── dev-log.md           detailed development log and process documentation
```

## Origin

This project was produced through a multi-phase process:

1. **Binary reverse engineering** of `/usr/bin/sudo` on macOS -- Mach-O analysis, arm64e disassembly, string extraction, symbol resolution, entitlement inspection, and security audit.

2. **Source acquisition** from [apple-oss-distributions/sudo](https://github.com/apple-oss-distributions/sudo) (tag `sudo-113`) and the upstream [sudo-project/sudo](https://github.com/sudo-project/sudo) (tag `SUDO_1_9_13p2`).

3. **Consolidation** of ~200 source files into 15, stripping platform-specific code for Linux/Solaris/AIX/SELinux/AppArmor and removing LDAP/SSSD backends, Kerberos/BSD authentication, and other non-macOS paths.

Full process documentation is in [`dev-log.md`](dev-log.md).

## What Works

- Full argument parsing (`getopt_long` with all sudo options)
- Setuid root detection and error reporting
- User information gathering (uid, gid, groups, tty, hostname, cwd)
- PAM authentication flow (`pam_start` through `pam_end`)
- Password reading via `/dev/tty` with echo suppression, timeout, and `SUDO_ASKPASS` support
- Command execution with PTY allocation or direct pipe-based I/O
- Monitor process with signal forwarding and backchannel communication
- `select()`-based event loop for I/O multiplexing
- Environment sanitization framework with dangerous variable blocklist
- Sudoers file parsing framework (grammar rules, token definitions)
- Credential timestamp cache (v2 format, per-tty/per-ppid/global)
- Resource limit management, core dump suppression
- SHA-256 implementation for command digest verification
- Secure path validation with ownership and permission checks
- Network interface enumeration, TTY name resolution

## What Is Stubbed

These subsystems compile and link but use minimal stub implementations:

| Subsystem | Status |
|-----------|--------|
| I/O session logging | No-op (no `/var/log/sudo-io` recording) |
| sudoedit | Prints "not yet implemented" |
| Red-black tree (alias storage) | Stub -- alias lookups return NULL |
| External plugin loading | Empty plugin list returned |
| Exec intercept protocol | No-op (`intercept_setup`/`cleanup`) |
| utmp/wtmp session records | No-op |
| Line buffer output (`lbuf`) | No-op (help text uses direct printf fallback) |
| Debug subsystem | Compiled out via macros |

## Comparison to Original

| | `/usr/bin/sudo` | mysudo |
|---|---|---|
| Source lines | 146,874 | 22,814 |
| Source files | ~200+ | 15 |
| Binary size | 1.38 MB (universal) | 213 KB (arm64) |
| Libraries | 5 | 3 |
| Code signature | Apple-signed | unsigned |
| PAC (arm64e) | Yes | No (standard arm64) |
| PAM auth | Full | Full |
| Sudoers parser | Full (Bison/Flex) | Framework with stubs |
| Environment scrub | Full | Framework with blocklist |
| Timestamp cache | Full | Framework with stubs |
| I/O logging | Full + gzip | Stubbed |
| LDAP backend | Yes | No |
| Intercept/interpose | Full + protobuf | Stubbed |

## Testing

The binary requires setuid root to function:

```bash
# install (requires existing sudo)
sudo chown root:wheel mysudo
sudo chmod 4511 mysudo

# test
./mysudo -V          # print version
./mysudo id          # run 'id' as root
./mysudo -l          # list privileges
```

Without setuid root, the binary exits with:
```
mysudo: ./mysudo must be owned by uid 0 and have the setuid bit set
```

## License

The original sudo source is licensed under the ISC license by Todd C. Miller. This reconstruction preserves that license. See individual source files for copyright headers.

## References

- [sudo 1.9.13p2 upstream source](https://github.com/sudo-project/sudo/releases/tag/SUDO_1_9_13p2)
- [Apple OSS sudo-113](https://github.com/apple-oss-distributions/sudo/releases/tag/sudo-113)
- [sudo.ws](https://www.sudo.ws/) -- official sudo project
