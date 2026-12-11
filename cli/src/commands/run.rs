use std::convert::Infallible;
use std::os::unix::process::CommandExt;
use std::process::Command;

use obsidian_vault::{AccountCredential, Unlock, VaultStore};
use zeroize::Zeroizing;

use super::dotenv::{self, Entries};
use super::{init, reference};
use crate::args::{Cli, RunArgs};
use crate::error::CliError;
use crate::paths::Paths;
use crate::secret::SecretJson;
use crate::session::client;
use crate::session::protocol::Request;

pub fn exec(cli: &Cli, args: &RunArgs) -> Result<Infallible, CliError> {
    let mut named: Entries = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(_, value)| reference::looks_like_one(value))
        .map(|(name, value)| (name, Zeroizing::new(value)))
        .collect();
    if let Some(file) = &args.env_file {
        named.extend(dotenv::parse(
            &dotenv::read(file)?,
            &file.display().to_string(),
        )?);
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
        environment.extend(dotenv::parse(&contents, item)?);
    }
    let mut child = Command::new(&args.command[0]);
    child.args(&args.command[1..]);
    for (name, value) in &environment {
        child.env(name, value.as_str());
    }
    Err(CliError::Invalid(format!(
        "cannot run {}: {}",
        args.command[0],
        child.exec()
    )))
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
        let mut argv = vec![
            "obsidian".to_owned(),
            "--json".to_owned(),
            "__resolve".to_owned(),
        ];
        argv.extend(references.iter().cloned());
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
