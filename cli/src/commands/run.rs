use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::process::Command;

use obsidian_vault::{AccountCredential, Unlock, VaultStore};
use zeroize::Zeroizing;

use super::dotenv::{self, Entries};
use super::reference::Reference;
use super::{init, reference};
use crate::args::{Cli, RunArgs};
use crate::error::CliError;
use crate::paths::Paths;
use crate::secret::SecretJson;
use crate::session::client;
use crate::session::protocol::Request;

const CODE_CHOOSING_PREFIXES: [&str; 4] = ["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG"];

const CODE_CHOOSING_NAMES: [&str; 61] = [
    "PATH",
    "CDPATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "BASHOPTS",
    "SHELLOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "FPATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONEXECUTABLE",
    "PYTHONUSERBASE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "CLASSPATH",
    "JAVA_HOME",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "NIS_PATH",
    "MALLOC_TRACE",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "GLIBC_TUNABLES",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_SEQUENCE_EDITOR",
    "GIT_TEMPLATE_DIR",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "SHELL",
    "MAKEFLAGS",
    "RUSTC_WRAPPER",
    "CC",
    "CXX",
    "BROWSER",
    "PAGER",
    "MANPAGER",
    "EDITOR",
    "VISUAL",
];

pub fn exec(cli: &Cli, args: &RunArgs) -> (CliError, u8) {
    match start(cli, args) {
        Err(error) => (error, 1),
        Ok(failure) => {
            let code = match failure.kind() {
                ErrorKind::NotFound | ErrorKind::NotADirectory => 127,
                _ => 126,
            };
            (
                CliError::Invalid(format!("cannot run {}: {failure}", args.command[0])),
                code,
            )
        }
    }
}

pub fn refuse_code_choosing(entries: &Entries, source: &str) -> Result<(), CliError> {
    refuse(entries, |name| {
        format!(
            "{source} sets {name}, which chooses or injects the code that would receive the secrets; take it out of {source} and set it in the environment instead"
        )
    })
}

fn refuse_environment_references(entries: &Entries) -> Result<(), CliError> {
    refuse(entries, |name| {
        format!(
            "the environment sets {name} to a secret reference, and {name} chooses or injects the code that would receive the secrets; unset it or give it a plain value"
        )
    })
}

fn refuse(entries: &Entries, message: impl Fn(&str) -> String) -> Result<(), CliError> {
    for (name, _) in entries {
        if chooses_code(name) {
            return Err(CliError::Invalid(message(name)));
        }
    }
    Ok(())
}

fn chooses_code(name: &str) -> bool {
    CODE_CHOOSING_NAMES.contains(&name)
        || CODE_CHOOSING_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn start(cli: &Cli, args: &RunArgs) -> Result<std::io::Error, CliError> {
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    for item in &args.items {
        if Reference::parse(item)?.field().is_some() {
            return Err(CliError::Invalid(format!(
                "--item takes a whole env-file item, not one field; drop the field from {item}"
            )));
        }
    }
    let mut named: Entries = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(_, value)| reference::looks_like_one(value))
        .map(|(name, value)| (name, Zeroizing::new(value)))
        .collect();
    refuse_environment_references(&named)?;
    if let Some(file) = &args.env_file {
        let source = file.display().to_string();
        let entries = dotenv::parse(&dotenv::read(file)?, &source)?;
        refuse_code_choosing(&entries, &source)?;
        named.retain(|(name, _)| !entries.iter().any(|(set, _)| set == name));
        named.extend(entries);
    }
    let mut wanted: Vec<String> = args.items.clone();
    wanted.extend(
        named
            .iter()
            .filter(|(_, value)| reference::looks_like_one(value))
            .map(|(_, value)| value.as_str().to_owned()),
    );
    let resolved = match wanted.is_empty() {
        true => SecretJson::default(),
        false => resolved(cli, &wanted)?,
    };
    let mut environment: Entries = Vec::new();
    for (name, value) in named {
        match reference::looks_like_one(&value) {
            true => environment.push((name, value_of(&resolved, &value)?)),
            false => environment.push((name, value)),
        }
    }
    for item in &args.items {
        let contents = value_of(&resolved, item)?;
        let entries = dotenv::parse(&contents, item)?;
        refuse_code_choosing(&entries, item)?;
        environment.extend(entries);
    }
    let mut child = Command::new(&args.command[0]);
    child.args(&args.command[1..]);
    for (name, value) in &environment {
        child.env(name, value.as_str());
    }
    Ok(child.exec())
}

fn value_of(resolved: &SecretJson, reference: &str) -> Result<Zeroizing<String>, CliError> {
    resolved[reference]
        .as_str()
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or_else(|| CliError::NotFound(format!("reference {reference}")))
}

fn resolved(cli: &Cli, references: &[String]) -> Result<SecretJson, CliError> {
    let paths = Paths::from_env()?;
    crate::initialised(&paths)?;
    if let Some(stream) = client::connect(&paths) {
        let argv = ["obsidian", "--json", "__resolve"]
            .into_iter()
            .chain(references.iter().map(String::as_str))
            .map(|word| Zeroizing::new(word.to_owned()))
            .collect();
        let response = client::call(
            stream,
            &Request {
                argv,
                secrets: Vec::new(),
                cwd: None,
            },
        )?;
        return match response.error {
            Some(error) => Err(CliError::Invalid(error)),
            None => Ok(response.json),
        };
    }
    let password = crate::master_password(cli)?;
    let secret_key = init::read_secret_key(&paths)?;
    let store = VaultStore::unlock(
        &paths.store(),
        Unlock::Account(AccountCredential {
            secret_key: &secret_key,
            password: &password,
        }),
    )?;
    Ok(reference::resolve_all(&store, references)?.json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(name: &str) -> Entries {
        vec![(name.to_owned(), Zeroizing::new("value-canary".to_owned()))]
    }

    #[test]
    fn names_that_choose_or_inject_code_are_refused() {
        for name in [
            "PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "BASH_FUNC_ls%%",
            "BASH_ENV",
            "ENV",
            "IFS",
            "SHELL",
            "GLIBC_TUNABLES",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PYTHONSTARTUP",
            "PYTHONUSERBASE",
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "JAVA_HOME",
            "GCONV_PATH",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_GLOBAL",
            "GIT_SSH_COMMAND",
            "GIT_EXEC_PATH",
            "GIT_ASKPASS",
            "GIT_TEMPLATE_DIR",
            "SSH_ASKPASS",
            "SUDO_ASKPASS",
            "MAKEFLAGS",
            "RUSTC_WRAPPER",
            "CC",
            "CXX",
            "BROWSER",
            "PAGER",
        ] {
            let error = refuse_code_choosing(&entries(name), ".env")
                .unwrap_err()
                .to_string();
            assert!(error.contains(name), "{error}");
            assert!(error.contains(".env"), "{error}");
            assert!(!error.contains("value-canary"), "{error}");
        }
    }

    #[test]
    fn ordinary_names_are_kept() {
        for name in [
            "DATABASE_URL",
            "API_TOKEN",
            "PATHS",
            "MY_PATH",
            "NODE_ENV",
            "EDITOR_THEME",
            "OLD_PATH",
            "GITHUB_TOKEN",
            "CCACHE_DIR",
            "SHELL_KIND",
            "CCS",
        ] {
            assert!(
                refuse_code_choosing(&entries(name), ".env").is_ok(),
                "{name}"
            );
        }
    }
}
