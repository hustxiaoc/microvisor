//! `microvisor` command-line interface.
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
//! `microvisor-sentry`, all ABI vocabulary in `microvisor-abi`.

use std::io;
use std::process::ExitCode;

use microvisor_sentry::supervisor;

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
            eprintln!("microvisor: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "microvisor — a learning-oriented gVisor reimplementation in Rust\n\
         \n\
         USAGE:\n\
         \x20   microvisor run [--root DIR] [--net IFACE=CIDR[,GW]] <binary> [args...]\n\
         \x20                                   run an x86_64 binary in the sandbox\n\
         \x20                                     --root DIR      sandbox file-system root (default /);\n\
         \x20                                                     the binary path resolves INSIDE it\n\
         \x20                                                     (container semantics: /bin/sh is the\n\
         \x20                                                     rootfs's bin/sh, symlinks stay confined)\n\
         \x20                                     --net I=C[,GW]  bridge IFACE; sandbox address CIDR\n\
         \x20                                                     (e.g. --net mv1=10.0.0.2/30,10.0.0.1)\n\
         \x20                                                     requires CAP_NET_RAW (e.g. sudo)\n\
         \x20                                     --trace-log FILE  write Sentry+Gofer trace lines to FILE\n\
         \x20                                                     instead of stderr (implies tracing on)\n\
         \x20   microvisor demo-getpid          run the Stage 0 milestone demo\n\
         \n\
         ENVIRONMENT:\n\
         \x20   RUST_LOG=trace                  log every intercepted syscall to stderr"
    );
}

/// Parse `--net [tap:]IFACE=CIDR[,GW]` into a NetConfig. The `tap:` prefix
/// selects the sudo-less TUN/TAP backend (a persistent tap owned by the
/// current user, created once by root); the default is AF_PACKET, which
/// needs CAP_NET_RAW.
fn parse_net(spec: &str) -> Result<microvisor_netstack::NetConfig, String> {
    let (backend, spec) = match spec.strip_prefix("tap:") {
        Some(rest) => (microvisor_netstack::Backend::Tap, rest),
        None => (microvisor_netstack::Backend::Packet, spec),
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
    Ok(microvisor_netstack::NetConfig {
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

/// `microvisor run [--root DIR] [--net ...] <binary> [args...]`: spawn the
/// sandbox, supervise it to completion, and propagate its exit status.
fn run_command(args: &[String]) -> io::Result<ExitCode> {
    // Accept an optional `--` separator: `microvisor run -- /bin/hello a b`.
    let mut args = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };

    // Parse the optional flags (order-independent, before the binary).
    let mut root = std::path::PathBuf::from("/");
    let mut net = None;
    let mut trace_log = None;
    loop {
        match args.first().map(String::as_str) {
            Some("--root") => {
                let Some(dir) = args.get(1) else {
                    print_usage();
                    return Ok(ExitCode::from(2));
                };
                root = std::path::PathBuf::from(dir);
                args = &args[2..];
            }
            Some("--trace-log") => {
                let Some(path) = args.get(1) else {
                    print_usage();
                    return Ok(ExitCode::from(2));
                };
                trace_log = Some(std::path::PathBuf::from(path));
                args = &args[2..];
            }
            Some("--net") => {
                let Some(spec) = args.get(1) else {
                    print_usage();
                    return Ok(ExitCode::from(2));
                };
                match parse_net(spec) {
                    Ok(cfg) => net = Some(cfg),
                    Err(msg) => {
                        eprintln!("microvisor: {msg}");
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

    // Install the trace file before spawning: `spawn` forks the Gofer, which
    // inherits the installed handle and logs there too.
    if let Some(path) = &trace_log {
        microvisor_sentry::set_trace_file(path)?;
    }

    // The sandbox inherits our environment: predictable for a learning tool,
    // and harmless because the sandbox cannot exec or affect the host.
    let envp: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();

    supervisor::install_shutdown_handlers()?;
    let sandbox = supervisor::spawn(program, args, &envp, &root, net.as_ref())?;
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
