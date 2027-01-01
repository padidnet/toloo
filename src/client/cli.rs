//! Command-line parsing for the `toloo` client binary.

use core::fmt;
use std::path::PathBuf;

/// User-facing help text.
pub const HELP_TEXT: &str = "\
toloo — blazing-fast, text-first chat client

Usage:
  toloo [OPTIONS]
  toloo keygen [--force] [--print-seed] [OPTIONS]
  toloo identity [OPTIONS]
  toloo paths [OPTIONS]
  toloo --help
  toloo --version

Options:
  --mock                 Launch with the deterministic offline mock corpus
  --data-dir <path>      Override the data directory (default: XDG data dir/toloo)
  --proxy-list <path>    Multi-proxy list (direct/socks5/socks5h/http)
  --transport <mode>     auto | proxy | wss | ws | ssh | native (default: auto)
  --slow                 Force conservative cadence (auto-adaptive by default)
  -v, --verbose          Increase diagnostic logging (repeatable: -vv, -vvv)
  -V, --version          Print version and exit
  -h, --help             Show this help message and exit

Commands:
  bundle export --room <id> [--thread <id>] [--limit 100] --out <file.fanak> [--uri]
  bundle import <file.fanak | fanak://b/...>
  bundle inspect <file.fanak | fanak://b/...>
  optical-export <file.fanak> --preset phone|tv|webcam --format webp|pdf|svg --out <path>
  keygen                 Generate and store an Ed25519 identity in the data directory
    --force              Replace an existing stored identity
    --print-seed         Also print the private seed (use only for secure backup)
  identity               Show stored identity public keys and database path
  paths                  Show resolved platform/XDG paths
  help                   Show this help message

Standard directories:
  Linux/BSD:  $XDG_DATA_HOME/toloo or ~/.local/share/toloo
              $XDG_CONFIG_HOME/toloo or ~/.config/toloo
              $XDG_CACHE_HOME/toloo or ~/.cache/toloo
              $XDG_STATE_HOME/toloo or ~/.local/state/toloo
  macOS:      ~/Library/Application Support/toloo and ~/Library/Caches/toloo
  Windows:    %LOCALAPPDATA%\\toloo and %APPDATA%\\toloo
";

/// Error parsing client command-line arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    UnknownArgument(String),
    UnexpectedArgument(String),
    MissingValue(&'static str),
    InvalidValue(&'static str),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownArgument(argument) => write!(f, "unknown option `{argument}`"),
            Self::UnexpectedArgument(argument) => write!(f, "unexpected argument `{argument}`"),
            Self::MissingValue(flag) => write!(f, "{flag} requires a value"),
            Self::InvalidValue(flag) => write!(f, "invalid value for {flag}"),
        }
    }
}

impl std::error::Error for CliError {}

/// Selected client subcommand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ClientCommand {
    #[default]
    Run,
    Help,
    Version,
    Keygen {
        force: bool,
        print_seed: bool,
    },
    Identity,
    Paths,
    BundleExport {
        room: String,
        thread: Option<String>,
        limit: usize,
        out: PathBuf,
        uri: bool,
    },
    BundleImport {
        source: String,
    },
    BundleInspect {
        source: String,
    },
    OpticalExport {
        input: PathBuf,
        preset: String,
        format: String,
        out: PathBuf,
    },
}

/// Forced bootstrap transport selection from `--transport`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootstrapTransport {
    #[default]
    Auto,
    Proxy,
    Wss,
    Ws,
    Ssh,
    Native,
}

impl BootstrapTransport {
    pub fn parse(value: &str) -> Result<Self, CliError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "proxy" => Ok(Self::Proxy),
            "wss" => Ok(Self::Wss),
            "ws" => Ok(Self::Ws),
            "ssh" | "ssh-mimic" | "ssh_mimic" => Ok(Self::Ssh),
            "native" => Ok(Self::Native),
            _ => Err(CliError::InvalidValue("--transport")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Proxy => "proxy",
            Self::Wss => "wss",
            Self::Ws => "ws",
            Self::Ssh => "ssh",
            Self::Native => "native",
        }
    }
}

/// Fully parsed client invocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientCli {
    pub command: ClientCommand,
    pub mock: bool,
    pub verbose: u8,
    pub data_dir: Option<PathBuf>,
    pub proxy_list: Option<PathBuf>,
    pub transport: BootstrapTransport,
    pub slow: bool,
}

impl ClientCli {
    /// Parse arguments (excluding argv[0]).
    pub fn parse<I>(args: I) -> Result<Self, CliError>
    where
        I: IntoIterator<Item = String>,
    {
        let args: Vec<String> = args.into_iter().collect();
        if let Some(position) = args
            .iter()
            .position(|arg| arg == "bundle" || arg == "optical-export")
        {
            let mut prefix = Self::default();
            let mut index = 0usize;
            while index < position {
                let arg = &args[index];
                if let Some(value) = arg.strip_prefix("--data-dir=") {
                    set_data_dir(&mut prefix, value)?;
                } else if arg == "--data-dir" {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--data-dir"));
                    };
                    set_data_dir(&mut prefix, value)?;
                } else if let Some(value) = arg.strip_prefix("--proxy-list=") {
                    set_proxy_list(&mut prefix, value)?;
                } else if arg == "--proxy-list" {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--proxy-list"));
                    };
                    set_proxy_list(&mut prefix, value)?;
                } else if let Some(value) = arg.strip_prefix("--transport=") {
                    prefix.transport = BootstrapTransport::parse(value)?;
                } else if arg == "--transport" {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--transport"));
                    };
                    prefix.transport = BootstrapTransport::parse(value)?;
                } else if arg == "--slow" {
                    prefix.slow = true;
                } else if arg == "-v" || arg == "--verbose" {
                    prefix.verbose = prefix.verbose.saturating_add(1);
                } else if arg.starts_with('-')
                    && arg.len() > 1
                    && arg[1..].chars().all(|character| character == 'v')
                {
                    prefix.verbose = prefix.verbose.saturating_add((arg.len() - 1) as u8);
                } else {
                    return Err(CliError::UnknownArgument(arg.clone()));
                }
                index += 1;
            }
            let mut cli = if args[position] == "bundle" {
                Self::parse_bundle(&args[position + 1..])?
            } else {
                Self::parse_optical_export(&args[position + 1..])?
            };
            if prefix.data_dir.is_some() {
                cli.data_dir = prefix.data_dir;
            }
            if prefix.proxy_list.is_some() {
                cli.proxy_list = prefix.proxy_list;
            }
            if prefix.transport != BootstrapTransport::Auto {
                cli.transport = prefix.transport;
            }
            cli.slow |= prefix.slow;
            cli.verbose = cli.verbose.saturating_add(prefix.verbose);
            return Ok(cli);
        }
        let mut cli = Self::default();
        let mut index = 0usize;
        while index < args.len() {
            let arg = &args[index];
            if let Some(value) = arg.strip_prefix("--data-dir=") {
                set_data_dir(&mut cli, value)?;
                index += 1;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--proxy-list=") {
                set_proxy_list(&mut cli, value)?;
                index += 1;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--transport=") {
                cli.transport = BootstrapTransport::parse(value)?;
                index += 1;
                continue;
            }
            match arg.as_str() {
                "-h" | "--help" | "help" => {
                    return Ok(Self {
                        command: ClientCommand::Help,
                        ..cli
                    });
                }
                "-V" | "--version" => {
                    return Ok(Self {
                        command: ClientCommand::Version,
                        ..cli
                    });
                }
                "--mock" => cli.mock = true,
                "--slow" => cli.slow = true,
                "-v" | "--verbose" => cli.verbose = cli.verbose.saturating_add(1),
                "--data-dir" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--data-dir"));
                    };
                    set_data_dir(&mut cli, value)?;
                }
                "--proxy-list" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--proxy-list"));
                    };
                    set_proxy_list(&mut cli, value)?;
                }
                "--transport" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--transport"));
                    };
                    cli.transport = BootstrapTransport::parse(value)?;
                }
                other
                    if other.starts_with('-')
                        && other.len() > 1
                        && other[1..].chars().all(|character| character == 'v') =>
                {
                    cli.verbose = cli.verbose.saturating_add((other.len() - 1) as u8);
                }
                "keygen" => {
                    if cli.command != ClientCommand::Run {
                        return Err(CliError::UnexpectedArgument(arg.clone()));
                    }
                    cli.command = ClientCommand::Keygen {
                        force: false,
                        print_seed: false,
                    };
                }
                "identity" => {
                    if cli.command != ClientCommand::Run {
                        return Err(CliError::UnexpectedArgument(arg.clone()));
                    }
                    cli.command = ClientCommand::Identity;
                }
                "paths" => {
                    if cli.command != ClientCommand::Run {
                        return Err(CliError::UnexpectedArgument(arg.clone()));
                    }
                    cli.command = ClientCommand::Paths;
                }
                "--force" => match &mut cli.command {
                    ClientCommand::Keygen { force, .. } => *force = true,
                    _ => return Err(CliError::UnknownArgument(arg.clone())),
                },
                "--print-seed" => match &mut cli.command {
                    ClientCommand::Keygen { print_seed, .. } => *print_seed = true,
                    _ => return Err(CliError::UnknownArgument(arg.clone())),
                },
                other if other.starts_with('-') => {
                    return Err(CliError::UnknownArgument(other.to_owned()));
                }
                other => return Err(CliError::UnexpectedArgument(other.to_owned())),
            }
            index += 1;
        }
        Ok(cli)
    }
}

impl ClientCli {
    fn parse_bundle(args: &[String]) -> Result<Self, CliError> {
        let Some(action) = args.first().map(String::as_str) else {
            return Err(CliError::MissingValue("bundle export|import|inspect"));
        };
        let mut cli = Self::default();
        match action {
            "export" => {
                let mut room = None;
                let mut thread = None;
                let mut limit = 100usize;
                let mut out = None;
                let mut uri = false;
                let mut index = 1usize;
                while index < args.len() {
                    match args[index].as_str() {
                        "--room" => {
                            index += 1;
                            room = args.get(index).cloned();
                            if room.is_none() {
                                return Err(CliError::MissingValue("--room"));
                            }
                        }
                        "--thread" => {
                            index += 1;
                            thread = args.get(index).cloned();
                            if thread.is_none() {
                                return Err(CliError::MissingValue("--thread"));
                            }
                        }
                        "--limit" => {
                            index += 1;
                            let Some(value) = args.get(index) else {
                                return Err(CliError::MissingValue("--limit"));
                            };
                            limit = value
                                .parse::<usize>()
                                .map_err(|_| CliError::InvalidValue("--limit"))?;
                            if limit == 0 {
                                return Err(CliError::InvalidValue("--limit"));
                            }
                        }
                        "--out" => {
                            index += 1;
                            let Some(value) = args.get(index) else {
                                return Err(CliError::MissingValue("--out"));
                            };
                            if value.is_empty() {
                                return Err(CliError::InvalidValue("--out"));
                            }
                            out = Some(PathBuf::from(value));
                        }
                        "--uri" => uri = true,
                        "--verbose" | "-v" => cli.verbose = cli.verbose.saturating_add(1),
                        "--data-dir" => {
                            index += 1;
                            let Some(value) = args.get(index) else {
                                return Err(CliError::MissingValue("--data-dir"));
                            };
                            set_data_dir(&mut cli, value)?;
                        }
                        other if other.starts_with("--data-dir=") => {
                            set_data_dir(&mut cli, &other["--data-dir=".len()..])?;
                        }
                        other => return Err(CliError::UnknownArgument(other.to_owned())),
                    }
                    index += 1;
                }
                let room = room.ok_or(CliError::MissingValue("--room"))?;
                let out = out.ok_or(CliError::MissingValue("--out"))?;
                cli.command = ClientCommand::BundleExport {
                    room,
                    thread,
                    limit: limit.min(crate::protocol::bundle::MAX_BUNDLE_EVENTS),
                    out,
                    uri,
                };
                Ok(cli)
            }
            "import" | "inspect" => {
                if args.len() != 2 {
                    return Err(CliError::MissingValue("source"));
                }
                cli.command = if action == "import" {
                    ClientCommand::BundleImport {
                        source: args[1].clone(),
                    }
                } else {
                    ClientCommand::BundleInspect {
                        source: args[1].clone(),
                    }
                };
                Ok(cli)
            }
            other => Err(CliError::UnknownArgument(format!("bundle {other}"))),
        }
    }

    fn parse_optical_export(args: &[String]) -> Result<Self, CliError> {
        let mut input = None;
        let mut preset = None;
        let mut format = None;
        let mut out = None;
        let mut index = 0usize;
        while index < args.len() {
            match args[index].as_str() {
                "--preset" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--preset"));
                    };
                    preset = Some(value.clone());
                }
                "--format" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--format"));
                    };
                    format = Some(value.clone());
                }
                "--out" => {
                    index += 1;
                    let Some(value) = args.get(index) else {
                        return Err(CliError::MissingValue("--out"));
                    };
                    if value.is_empty() {
                        return Err(CliError::InvalidValue("--out"));
                    }
                    out = Some(PathBuf::from(value));
                }
                other if other.starts_with('-') => {
                    return Err(CliError::UnknownArgument(other.to_owned()));
                }
                other => {
                    if input.is_some() {
                        return Err(CliError::UnexpectedArgument(other.to_owned()));
                    }
                    input = Some(PathBuf::from(other));
                }
            }
            index += 1;
        }
        let input = input.ok_or(CliError::MissingValue("file.fanak"))?;
        let preset = preset.ok_or(CliError::MissingValue("--preset"))?;
        let format = format.ok_or(CliError::MissingValue("--format"))?;
        let out = out.ok_or(CliError::MissingValue("--out"))?;
        Ok(Self {
            command: ClientCommand::OpticalExport {
                input,
                preset,
                format,
                out,
            },
            ..Self::default()
        })
    }
}

fn set_data_dir(cli: &mut ClientCli, value: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidValue("--data-dir"));
    }
    cli.data_dir = Some(PathBuf::from(value));
    Ok(())
}

fn set_proxy_list(cli: &mut ClientCli, value: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidValue("--proxy-list"));
    }
    cli.proxy_list = Some(PathBuf::from(value));
    Ok(())
}
