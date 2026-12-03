//! `avisor` command-line interface.
//!
//! Subcommands:
//!
//! * `run <binary> [args…]` — load a static or dynamically linked x86_64 ELF
//!   into a sandboxed child and supervise every syscall it makes. The process
//!   exit code is the sandbox's exit code.
//! * `demo-getpid` — the Stage 0 milestone, kept as a regression demo: a
//!   child's `getpid` returns a supervisor-invented value
//!   (`docs/stages/stage-0-foundations.md`).
//!
//! The CLI itself is a thin shell: all mechanism lives in
//! `avisor-sentry`, all ABI vocabulary in `avisor-abi`.

use std::io;
use std::process::ExitCode;

use avisor_sentry::supervisor;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("run") => run_command(&args[1..]),
        Some("demo-getpid") => supervisor::demo_getpid().map(|()| ExitCode::SUCCESS),
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("avisor: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "avisor — a user-space kernel built for AI agents (gVisor's ideas, in Rust)\n\
         \n\
         USAGE:\n\
         \x20   avisor run [FLAGS] <binary> [args...]   run an x86_64 binary in a container\n\
         \x20   avisor demo-getpid              run the Stage 0 milestone demo\n\
         \n\
         CONTAINER FLAGS:\n\
         \x20   --root DIR          container rootfs (default /); the binary path\n\
         \x20                       resolves INSIDE it (container semantics)\n\
         \x20   --hostname NAME     UTS hostname (default avisor; sethostname works)\n\
         \x20   --domainname NAME   UTS domainname (default empty)\n\
         \x20   --env K=V           set/override an environment variable (repeatable)\n\
         \x20   --env-clear         start from an empty env (a default PATH is seeded)\n\
         \x20   --workdir DIR       initial working directory (created when missing)\n\
         \x20   --user UID[:GID]    initial virtual user (default 0:0 — rootless root;\n\
         \x20                       the host side always stays unprivileged)\n\
         \x20   --read-only         read-only root: mutations fail with EROFS\n\
         \x20   --tmpfs PATH        mount an empty tmpfs at PATH (repeatable)\n\
         \x20   --mask PATH         mask a path: dir -> empty ro tmpfs, file -> /dev/null\n\
         \x20                       (repeatable, runc MaskedPaths semantics)\n\
         \n\
         RUNTIME FLAGS:\n\
         \x20   --net I=C[,GW]      bridge IFACE; sandbox address CIDR\n\
         \x20                       (e.g. --net mv1=10.0.0.2/30,10.0.0.1;\n\
         \x20                       requires CAP_NET_RAW, or tap:IFACE=... for a\n\
         \x20                       sudo-less persistent tap)\n\
         \x20   --trace-log FILE    write Sentry+Gofer trace lines to FILE\n\
         \x20                       instead of stderr (implies tracing on)\n\
         \n\
         ENVIRONMENT:\n\
         \x20   RUST_LOG=trace      log every intercepted syscall to stderr"
    );
}

/// Parse `--net [tap:]IFACE=CIDR[,GW]` into a NetConfig. The `tap:` prefix
/// selects the sudo-less TUN/TAP backend (a persistent tap owned by the
/// current user, created once by root); the default is AF_PACKET, which
/// needs CAP_NET_RAW.
fn parse_net(spec: &str) -> Result<avisor_netstack::NetConfig, String> {
    let (backend, spec) = match spec.strip_prefix("tap:") {
        Some(rest) => (avisor_netstack::Backend::Tap, rest),
        None => (avisor_netstack::Backend::Packet, spec),
    };
    let (iface, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("--net expects [tap:]IFACE=CIDR[,GW], got {spec:?}"))?;
    let (cidr, gw) = match rest.split_once(',') {
        Some((c, g)) => (c, Some(g)),
        None => (rest, None),
    };
    let (ip, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| format!("--net CIDR needs a prefix length, got {cidr:?}"))?;
    Ok(avisor_netstack::NetConfig {
        backend,
        iface: iface.to_string(),
        ip: ip.parse().map_err(|_| format!("bad IP {ip:?}"))?,
        prefix: prefix.parse().map_err(|_| format!("bad prefix {prefix:?}"))?,
        gateway: match gw {
            Some(g) => Some(g.parse().map_err(|_| format!("bad gateway {g:?}"))?),
            None => None,
        },
    })
}

/// `avisor run [flags] <binary> [args...]`: build the container spec from
/// the flags, prepare it, spawn the sandbox, supervise it to completion,
/// and propagate its exit status.
fn run_command(args: &[String]) -> io::Result<ExitCode> {
    // Accept an optional `--` separator: `avisor run -- /bin/hello a b`.
    let mut args = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };

    // Parse the optional flags (order-independent, before the binary) into
    // the Stage 16 container spec.
    let mut spec = avisor_sentry::container::ContainerSpec {
        rootfs: std::path::PathBuf::from("/"),
        ..Default::default()
    };
    let mut trace_log = None;
    // A tiny helper for the flag loop: every value-taking flag needs its
    // value present, else usage + exit 2.
    macro_rules! value {
        ($args:expr) => {
            match $args.get(1) {
                Some(v) => v,
                None => {
                    print_usage();
                    return Ok(ExitCode::from(2));
                }
            }
        };
    }
    loop {
        match args.first().map(String::as_str) {
            Some("--root") => {
                spec.rootfs = std::path::PathBuf::from(value!(args));
                args = &args[2..];
            }
            Some("--hostname") => {
                spec.hostname = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--domainname") => {
                spec.domainname = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--env") => {
                spec.env.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--env-clear") => {
                spec.env_clear = true;
                args = &args[1..];
            }
            Some("--workdir") => {
                spec.cwd = value!(args).clone();
                args = &args[2..];
            }
            Some("--user") => {
                spec.user = Some(value!(args).clone());
                args = &args[2..];
            }
            Some("--read-only") => {
                spec.read_only = true;
                args = &args[1..];
            }
            Some("--tmpfs") => {
                spec.tmpfs.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--mask") => {
                spec.masked.push(value!(args).clone());
                args = &args[2..];
            }
            Some("--trace-log") => {
                trace_log = Some(std::path::PathBuf::from(value!(args)));
                args = &args[2..];
            }
            Some("--net") => {
                match parse_net(value!(args)) {
                    Ok(cfg) => spec.net = Some(cfg),
                    Err(msg) => {
                        eprintln!("avisor: {msg}");
                        return Ok(ExitCode::from(2));
                    }
                }
                args = &args[2..];
            }
            _ => break,
        }
    }
    let Some(program) = args.first() else {
        print_usage();
        return Ok(ExitCode::from(2));
    };
    spec.program = program.clone();
    spec.argv = args.to_vec();

    // Install the trace file before spawning: `spawn` forks the Gofer, which
    // inherits the installed handle and logs there too.
    if let Some(path) = &trace_log {
        avisor_sentry::set_trace_file(path)?;
    }

    // Stage 16: validate and materialize the container environment before
    // any process exists (kiri-init's prepare discipline).
    let prepared = avisor_sentry::container::prepare(spec)?;

    supervisor::install_shutdown_handlers()?;
    let sandbox = supervisor::spawn(prepared)?;
    let status = sandbox.run()?;
    Ok(exit_code_of(&status))
}

/// Translate the sandbox's exit status into our own exit code, following
/// shell conventions: its code if it exited, 128 + signal if a signal
/// killed it (e.g. a segfaulting sandbox yields 139, as a shell would).
fn exit_code_of(status: &std::process::ExitStatus) -> ExitCode {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        ExitCode::from(code as u8)
    } else if let Some(sig) = status.signal() {
        ExitCode::from((128 + sig) as u8)
    } else {
        // Stopped/continued states cannot occur: we never wait with WUNTRACED.
        ExitCode::FAILURE
    }
}
