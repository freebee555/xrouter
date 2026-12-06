use std::path::Path;

use crate::cli::args::MigrateArgs;
use crate::config::get_default_rc_file;
use crate::config::json::config_to_json_string;
use crate::config::parser::parse_config_file;
use crate::url::expand_tilde;

pub fn run_migrate_cli(args: &MigrateArgs) -> i32 {
    let rc_path = match &args.rc_file {
        Some(p) if !p.trim().is_empty() => expand_tilde(p),
        _ => get_default_rc_file(),
    };

    let parsed = match parse_config_file(&rc_path, None) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("migrate failed: cannot parse {rc_path}: {e}");
            return 1;
        }
    };

    let json_out = match config_to_json_string(&parsed.config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("migrate failed: {e}");
            return 1;
        }
    };

    match &args.out_file {
        None => {
            print!("{json_out}");
            0
        }
        Some(raw_out) if raw_out.trim().is_empty() => {
            print!("{json_out}");
            0
        }
        Some(raw_out) => {
            let out_path = expand_tilde(raw_out.trim());
            let p = Path::new(&out_path);
            if p.exists() && !args.force {
                eprintln!(
                    "migrate failed: destination {out_path} already exists (pass -force to overwrite)"
                );
                return 1;
            }
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!("migrate failed: cannot create parent dir: {e}");
                        return 1;
                    }
                }
            }
            if let Err(e) = std::fs::write(p, &json_out) {
                eprintln!("migrate failed: cannot write {out_path}: {e}");
                return 1;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let has_secret = !parsed.config.web_auth.is_empty()
                    || !parsed.config.user_passwd.is_empty()
                    || parsed.config.parents.iter().any(|x| !x.passwd.is_empty())
                    || parsed.config.named_parents.iter().any(|x| !x.passwd.is_empty());
                if has_secret {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
                }
            }
            println!("Migrated {rc_path} -> {out_path}");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_migrate_cli_to_file_and_force() {
        let dir = std::env::temp_dir().join(format!("xrouter_cli_mig_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let rc = dir.join("rc");
        let out = dir.join("config.json");
        std::fs::write(
            &rc,
            "listen = mixed://127.0.0.1:7777\nwebAddr = 127.0.0.1:7778\nwebAuth = admin:pw\n",
        )
        .unwrap();

        let code = run_migrate_cli(&MigrateArgs {
            rc_file: Some(rc.to_string_lossy().into_owned()),
            out_file: Some(out.to_string_lossy().into_owned()),
            force: false,
        });
        assert_eq!(code, 0);
        assert!(out.exists());

        // Second run without -force must refuse overwrite
        let code2 = run_migrate_cli(&MigrateArgs {
            rc_file: Some(rc.to_string_lossy().into_owned()),
            out_file: Some(out.to_string_lossy().into_owned()),
            force: false,
        });
        assert_eq!(code2, 1);

        // With -force succeeds
        let code3 = run_migrate_cli(&MigrateArgs {
            rc_file: Some(rc.to_string_lossy().into_owned()),
            out_file: Some(out.to_string_lossy().into_owned()),
            force: true,
        });
        assert_eq!(code3, 0);

        let parsed = parse_config_file(out.to_str().unwrap(), None).unwrap();
        assert_eq!(parsed.config.web_auth, "admin:pw");
        assert_eq!(
            parsed.config.web_session_ttl,
            crate::config::DEFAULT_WEB_SESSION_TTL
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
