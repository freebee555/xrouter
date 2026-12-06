use std::time::Duration;

use crate::config::parse_go_duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Run(RunArgs),
    Check(CheckArgs),
    Doctor(DoctorArgs),
    Migrate(MigrateArgs),
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    pub rc_file: Option<String>,
    pub listen: Option<String>,
    pub core: Option<i32>,
    pub log_file: Option<String>,
    pub print_ver: bool,
    pub estimate_timeout: bool,
    pub web_addr: Option<String>,
    pub web_auth: Option<String>,
    pub info_log: bool,
    pub debug_log: bool,
    pub err_log: bool,
    pub request_log: bool,
    pub reply_log: bool,
    pub verbose: bool,
    pub color: bool,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            rc_file: None,
            listen: None,
            core: None,
            log_file: None,
            print_ver: false,
            estimate_timeout: true,
            web_addr: None,
            web_auth: None,
            info_log: true,
            debug_log: false,
            err_log: true,
            request_log: false,
            reply_log: false,
            verbose: false,
            color: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckArgs {
    pub rc_file: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MigrateArgs {
    pub rc_file: Option<String>,
    pub out_file: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorArgs {
    pub rc_file: Option<String>,
    pub json: bool,
    pub timeout: Duration,
    pub target: String,
}

impl Default for DoctorArgs {
    fn default() -> Self {
        Self {
            rc_file: None,
            json: false,
            timeout: Duration::from_secs(5),
            target: String::new(),
        }
    }
}

fn split_flag_token(arg: &str) -> Option<(&str, Option<&str>)> {
    if !arg.starts_with('-') || arg == "-" || arg == "--" {
        return None;
    }
    let trimmed = if let Some(s) = arg.strip_prefix("--") {
        s
    } else {
        &arg[1..]
    };
    if let Some(eq) = trimmed.find('=') {
        Some((&trimmed[..eq], Some(&trimmed[eq + 1..])))
    } else {
        Some((trimmed, None))
    }
}

fn parse_bool_str(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "t" | "true" => Ok(true),
        "0" | "f" | "false" => Ok(false),
        _ => Err(format!("invalid boolean value {s:?}")),
    }
}

fn take_value(flag: &str, inline: Option<&str>, args: &[String], idx: &mut usize) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    if *idx + 1 >= args.len() {
        return Err(format!("flag needs an argument: -{flag}"));
    }
    *idx += 1;
    Ok(args[*idx].clone())
}

pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    if let Some(first) = args.first() {
        match first.as_str() {
            "check" => return Ok(CliCommand::Check(parse_check_args(&args[1..])?)),
            "doctor" => return Ok(CliCommand::Doctor(parse_doctor_args(&args[1..])?)),
            "migrate" => return Ok(CliCommand::Migrate(parse_migrate_args(&args[1..])?)),
            _ => {}
        }
    }

    let mut out = RunArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some((name, inline)) = split_flag_token(arg) else {
            i += 1;
            continue;
        };
        match name {
            "h" | "help" => return Ok(CliCommand::Help),
            "rc" | "c" | "config" => out.rc_file = Some(take_value(name, inline, args, &mut i)?),
            "listen" => out.listen = Some(take_value(name, inline, args, &mut i)?),
            "core" => {
                let v = take_value(name, inline, args, &mut i)?;
                let n: i32 = v
                    .parse()
                    .map_err(|_| format!("invalid integer for -core: {v:?}"))?;
                out.core = Some(n);
            }
            "logFile" => out.log_file = Some(take_value(name, inline, args, &mut i)?),
            "version" => {
                out.print_ver = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "estimate" => {
                out.estimate_timeout = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "web" => out.web_addr = Some(take_value(name, inline, args, &mut i)?),
            "webAuth" => out.web_auth = Some(take_value(name, inline, args, &mut i)?),
            "info" => {
                out.info_log = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "debug" => {
                out.debug_log = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "err" => {
                out.err_log = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "request" => {
                out.request_log = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "reply" => {
                out.reply_log = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "v" => {
                out.verbose = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "color" => {
                out.color = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
        i += 1;
    }
    Ok(CliCommand::Run(out))
}

pub fn parse_check_args(args: &[String]) -> Result<CheckArgs, String> {
    let mut out = CheckArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some((name, inline)) = split_flag_token(arg) else {
            return Err(format!("unexpected argument in check: {arg:?}"));
        };
        match name {
            "rc" | "c" | "config" => out.rc_file = Some(take_value(name, inline, args, &mut i)?),
            "json" => {
                out.json = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "h" | "help" => return Err("help".into()),
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
        i += 1;
    }
    Ok(out)
}

pub fn parse_doctor_args(args: &[String]) -> Result<DoctorArgs, String> {
    let mut out = DoctorArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some((name, inline)) = split_flag_token(arg) else {
            return Err(format!("unexpected argument in doctor: {arg:?}"));
        };
        match name {
            "rc" | "c" | "config" => out.rc_file = Some(take_value(name, inline, args, &mut i)?),
            "json" => {
                out.json = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "timeout" => {
                let v = take_value(name, inline, args, &mut i)?;
                out.timeout = parse_go_duration(&v).map_err(|e| e.to_string())?;
            }
            "target" => out.target = take_value(name, inline, args, &mut i)?,
            "h" | "help" => return Err("help".into()),
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
        i += 1;
    }
    Ok(out)
}

pub fn parse_migrate_args(args: &[String]) -> Result<MigrateArgs, String> {
    let mut out = MigrateArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some((name, inline)) = split_flag_token(arg) else {
            return Err(format!("unexpected argument in migrate: {arg:?}"));
        };
        match name {
            "rc" | "c" | "config" => out.rc_file = Some(take_value(name, inline, args, &mut i)?),
            "out" | "o" => out.out_file = Some(take_value(name, inline, args, &mut i)?),
            "force" | "f" => {
                out.force = match inline {
                    Some(v) => parse_bool_str(v)?,
                    None => true,
                };
            }
            "h" | "help" => return Err("help".into()),
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
        i += 1;
    }
    Ok(out)
}

pub fn print_usage() {
    eprintln!(
        "Usage of xrouter:\n  \
         -c / -rc string    config file (JSON/JSONC or legacy rc), defaults to $HOME/.xrouter/config.json or rc\n  \
         -listen string     listen address, disables listen in config\n  \
         -core int          number of cores to use (default 2)\n  \
         -logFile string    write output to file\n  \
         -version           print version\n  \
         -estimate          enable/disable estimate timeout (default true)\n  \
         -web string        web dashboard listen address (e.g. 0.0.0.0:7778)\n  \
         -webAuth string    web dashboard auth (user:password)\n  \
         -info              info log (default true)\n  \
         -debug             debug log\n  \
         -err               error log (default true)\n  \
         -request           request log\n  \
         -reply             reply log\n  \
         -v                 more info in request/response logging\n  \
         -color             colorize log output\n\n\
         Subcommands:\n  \
         xrouter check [-c ...] [-json]\n  \
         xrouter doctor [-c ...] [-json] [-timeout 5s] [-target host:port]\n  \
         xrouter migrate [-c ...] [-out config.json] [-force]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_dash_multichar_flags() {
        let args: Vec<String> = [
            "-rc",
            "/tmp/rc",
            "-web=0.0.0.0:7778",
            "-webAuth",
            "admin:pass",
            "-estimate=false",
            "-debug",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        match parse_cli_args(&args).unwrap() {
            CliCommand::Run(r) => {
                assert_eq!(r.rc_file.as_deref(), Some("/tmp/rc"));
                assert_eq!(r.web_addr.as_deref(), Some("0.0.0.0:7778"));
                assert_eq!(r.web_auth.as_deref(), Some("admin:pass"));
                assert!(!r.estimate_timeout);
                assert!(r.debug_log);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn test_subcommands() {
        let args: Vec<String> = ["check", "-rc", "/tmp/rc", "-json"]
            .into_iter()
            .map(String::from)
            .collect();
        match parse_cli_args(&args).unwrap() {
            CliCommand::Check(c) => {
                assert_eq!(c.rc_file.as_deref(), Some("/tmp/rc"));
                assert!(c.json);
            }
            _ => panic!("expected Check"),
        }

        let dargs: Vec<String> = [
            "doctor",
            "-rc=/tmp/rc",
            "-json",
            "-timeout",
            "1500ms",
            "-target",
            "example.com:443",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        match parse_cli_args(&dargs).unwrap() {
            CliCommand::Doctor(d) => {
                assert_eq!(d.rc_file.as_deref(), Some("/tmp/rc"));
                assert!(d.json);
                assert_eq!(d.timeout, Duration::from_millis(1500));
                assert_eq!(d.target, "example.com:443");
            }
            _ => panic!("expected Doctor"),
        }

        let margs: Vec<String> = [
            "migrate",
            "--config",
            "/tmp/rc",
            "-out",
            "/tmp/config.json",
            "-force",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        match parse_cli_args(&margs).unwrap() {
            CliCommand::Migrate(m) => {
                assert_eq!(m.rc_file.as_deref(), Some("/tmp/rc"));
                assert_eq!(m.out_file.as_deref(), Some("/tmp/config.json"));
                assert!(m.force);
            }
            _ => panic!("expected Migrate"),
        }

        let cargs: Vec<String> = ["-c", "/tmp/config.json"]
            .into_iter()
            .map(String::from)
            .collect();
        match parse_cli_args(&cargs).unwrap() {
            CliCommand::Run(r) => {
                assert_eq!(r.rc_file.as_deref(), Some("/tmp/config.json"));
            }
            _ => panic!("expected Run"),
        }
    }
}
