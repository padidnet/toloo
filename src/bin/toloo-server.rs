//! Bare-metal Linux / OpenWrt relay entry point.
//!
//! TODO(server): the relay daemon, storage pool, router, and optional TUI are
//! intentionally stubbed for now. This binary only provides help and version
//! output while the new protocol is being rolled out.

const HELP: &str = "\
toloo-server — Paddi.net relay daemon

Usage: toloo-server [OPTIONS]

Options:
  -h, --help       Show this help message
  -V, --version    Show the server version

The relay daemon, storage pool, router, and optional `--tui` operator
dashboard will be implemented after the new protocol specification is frozen.
";

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("-h") | Some("--help") => {
            print!("{HELP}");
        }
        Some("-V") | Some("--version") => {
            println!("toloo-server {}", env!("CARGO_PKG_VERSION"));
        }
        Some(other) => {
            eprintln!("error: unknown option `{other}`\n");
            eprint!("{HELP}");
            std::process::exit(2);
        }
    }

    if let Some(extra) = args.next() {
        eprintln!("error: unexpected argument `{extra}`");
        std::process::exit(2);
    }
}
