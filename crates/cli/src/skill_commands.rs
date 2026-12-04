//! `starlingsctl skill ...`: pack, sign, verify, install and manage skills.
//!
//! These commands work on files and on the local data directory. They do not
//! use the wire protocol: `pack`, `keygen` and `verify --public-key` touch
//! only files; the others open the kernel's storage in the configured data
//! directory (`--data-dir` overrides it) and therefore need the storage
//! lease, so they cannot run while a kernel process has the same data
//! directory open.
//!
//! Enabling, trusting and installing a skill are deliberately commands and
//! not agent tools: they are the user's decisions.

use std::io::{Read, Write};
use std::path::Path;

use chrono::{DateTime, Utc};
use kernel::package::{
    PackageArchive, PackageRegistry, PackageSigningKey, PackageTrustInput, PackageTrustKey,
    MAX_ARCHIVE_BYTES,
};
use kernel::skills::{SkillBundle, SkillRecord, SkillScope, SkillSigner, SkillStore};
use serde_json::{json, Value};

/// Usage text for the skill commands.
pub const SKILL_USAGE: &str = "skill commands (local; see docs/SKILLS.md):\n\
  starlingsctl skill keygen PUBLISHER KEY_ID PRIVATE_KEY_FILE PUBLIC_KEY_FILE\n\
  starlingsctl skill pack SKILL_DIR --key PRIVATE_KEY_FILE --publisher PUBLISHER --key-id KEY_ID [--out FILE]\n\
  starlingsctl skill verify ARCHIVE --public-key PUBLIC_KEY_FILE\n\
  starlingsctl skill verify ARCHIVE [STORE OPTIONS]\n\
  starlingsctl skill trust-key PUBLISHER KEY_ID PUBLIC_KEY_FILE [STORE OPTIONS]\n\
  starlingsctl skill install ARCHIVE_OR_DIR [--scope SCOPE] [STORE OPTIONS]\n\
  starlingsctl skill list [STORE OPTIONS]\n\
  starlingsctl skill show NAME [--scope SCOPE] [STORE OPTIONS]\n\
  starlingsctl skill enable|disable|trust|untrust|remove NAME [--scope SCOPE] [STORE OPTIONS]\n\
  starlingsctl skill export NAME OUTPUT_FILE [--scope SCOPE] [STORE OPTIONS]\n\
  STORE OPTIONS are [--data-dir DIR] [--skill-tenant TENANT_ID].\n\
  SCOPE is global (default), project:KEY or agent:AGENT_ID.\n\
  An unsigned directory installs as a local skill marked unsigned and untrusted.";

/// A failed skill command: the message for stderr.
#[derive(Debug)]
pub struct SkillCommandError(pub String);

impl std::fmt::Display for SkillCommandError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn error(message: impl std::fmt::Display) -> SkillCommandError {
    SkillCommandError(message.to_string())
}

fn usage_error() -> SkillCommandError {
    SkillCommandError(format!("usage error\n{SKILL_USAGE}"))
}

#[derive(Default)]
struct Options {
    positional: Vec<String>,
    key: Option<String>,
    publisher: Option<String>,
    key_id: Option<String>,
    out: Option<String>,
    public_key: Option<String>,
    scope: Option<String>,
    data_dir: Option<String>,
    tenant: Option<String>,
}

fn parse(arguments: &[String]) -> Result<Options, SkillCommandError> {
    let mut options = Options::default();
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        let slot = match argument.as_str() {
            "--key" => &mut options.key,
            "--publisher" => &mut options.publisher,
            "--key-id" => &mut options.key_id,
            "--out" => &mut options.out,
            "--public-key" => &mut options.public_key,
            "--scope" => &mut options.scope,
            "--data-dir" => &mut options.data_dir,
            "--skill-tenant" => &mut options.tenant,
            other if other.starts_with("--") => return Err(usage_error()),
            _ => {
                options.positional.push(argument.clone());
                continue;
            }
        };
        if slot.is_some() {
            return Err(usage_error());
        }
        *slot = Some(iterator.next().ok_or_else(usage_error)?.clone());
    }
    Ok(options)
}

fn read_file(path: &str, limit: usize, label: &str) -> Result<Vec<u8>, SkillCommandError> {
    let file = std::fs::File::open(path)
        .map_err(|source| error(format!("failed to open {label} {path}: {source}")))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| error(format!("failed to read {label} {path}: {source}")))?;
    if bytes.len() > limit {
        return Err(error(format!("{label} {path} exceeds {limit} bytes")));
    }
    Ok(bytes)
}

fn write_new(
    path: &str,
    bytes: &[u8],
    label: &str,
    private: bool,
) -> Result<(), SkillCommandError> {
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = open.open(path).map_err(|source| {
        error(format!(
            "failed to create {label} {path} without overwriting an existing file: {source}"
        ))
    })?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| error(format!("failed to write {label} {path}: {source}")))
}

fn record_json(record: &SkillRecord) -> Value {
    json!({
        "name": record.name,
        "version": record.version.to_string(),
        "description": record.description,
        "signer": record.signer.label(),
        "signed": matches!(record.signer, SkillSigner::Signed { .. }),
        "claimed_signer": record.claimed_signer.as_ref().map(|(key, publisher)| json!({"key_id": key, "publisher": publisher, "verified": false})),
        "trust": record.trust,
        "enabled": record.enabled,
        "scope": record.scope.label(),
        "source": record.source,
        "digest": record.digest,
        "license": record.license,
        "declared": {
            "instructions_only": record.instructions_only(),
            "tools": record.effective_tools(),
            "capabilities": record.declared.as_ref().map(|d| d.capabilities.clone()).unwrap_or_default(),
            "network_hosts": record.declared.as_ref().map(|d| d.network_hosts.clone()).unwrap_or_default(),
            "runs_scripts": record.runs_scripts(),
        },
        "files": record.files,
        "proposed_by": record.proposed_by,
        "installed_at": record.installed_at,
        "updated_at": record.updated_at,
    })
}

fn bundle_json(bundle: &SkillBundle) -> Value {
    json!({
        "name": bundle.manifest.name,
        "version": bundle.version.to_string(),
        "description": bundle.manifest.description,
        "digest": bundle.content_digest(),
        "declared": {
            "instructions_only": bundle.declaration.is_none(),
            "tools": bundle.effective_tools(),
            "capabilities": bundle.declaration.as_ref().map(|d| d.capabilities.clone()).unwrap_or_default(),
            "network_hosts": bundle.declaration.as_ref().map(|d| d.network_hosts.clone()).unwrap_or_default(),
            "runs_scripts": bundle.runs_scripts(),
        },
        "files": bundle.files.iter().map(|file| file.path.clone()).collect::<Vec<_>>(),
        "ignored_front_matter_keys": bundle.manifest.ignored_keys,
    })
}

struct Store {
    // Keeps the storage lease for as long as the store is used.
    _kernel: kernel::AgentKernelImpl,
    skills: SkillStore,
    registry: PackageRegistry,
    tenant: String,
}

fn open_store(options: &Options) -> Result<Store, SkillCommandError> {
    let mut config = kernel::config::Config::try_load().map_err(error)?;
    if let Some(data_dir) = &options.data_dir {
        config.data_dir = data_dir.into();
    }
    let kernel = kernel::AgentKernelImpl::from_config(&config).map_err(|source| {
        error(format!(
            "cannot open the data directory {} (is a Starlings process using it?): {source}",
            config.data_dir.display()
        ))
    })?;
    let context = kernel.context_manager.clone();
    Ok(Store {
        skills: SkillStore::from_store(context.clone()),
        registry: PackageRegistry::from_store(context),
        tenant: options
            .tenant
            .clone()
            .unwrap_or_else(|| kernel::context::DEFAULT_TENANT.to_string()),
        _kernel: kernel,
    })
}

fn scope(options: &Options) -> Result<Option<SkillScope>, SkillCommandError> {
    options
        .scope
        .as_deref()
        .map(|text| {
            SkillScope::parse(text)
                .ok_or_else(|| error("SCOPE must be global, project:KEY or agent:AGENT_ID"))
        })
        .transpose()
}

fn exactly<const N: usize>(options: &Options) -> Result<[String; N], SkillCommandError> {
    <[String; N]>::try_from(options.positional.clone()).map_err(|_| usage_error())
}

/// Run one `starlingsctl skill` command and return its JSON result.
pub fn run(arguments: &[String]) -> Result<Value, SkillCommandError> {
    let (command, rest) = arguments.split_first().ok_or_else(usage_error)?;
    let options = parse(rest)?;
    match command.as_str() {
        "keygen" => {
            let [publisher, key_id, private_file, public_file] = exactly(&options)?;
            let (key, pkcs8) = PackageSigningKey::generate(&publisher, &key_id).map_err(error)?;
            write_new(&private_file, &pkcs8, "private signing key", true)?;
            write_new(&public_file, &key.public_key(), "public key", false)?;
            Ok(
                json!({"publisher": publisher, "key_id": key_id, "private_key": private_file, "public_key": public_file}),
            )
        }
        "pack" => {
            let [directory] = exactly(&options)?;
            let (Some(key_file), Some(publisher), Some(key_id)) =
                (&options.key, &options.publisher, &options.key_id)
            else {
                return Err(error(
                    "pack needs --key, --publisher and --key-id: a skill archive is always signed",
                ));
            };
            let pkcs8 = read_file(key_file, 16 * 1024, "private signing key")?;
            let key = PackageSigningKey::from_pkcs8(publisher, key_id, &pkcs8).map_err(error)?;
            let bundle = SkillBundle::from_dir(&directory).map_err(error)?;
            let archive = bundle.sign(&key).map_err(error)?;
            let out = options.out.clone().unwrap_or_else(|| {
                format!("{}-{}.skill.agent", bundle.manifest.name, bundle.version)
            });
            write_new(&out, &archive, "skill archive", false)?;
            let mut result = bundle_json(&bundle);
            result["archive"] = json!(out);
            result["signer"] = json!(format!("{key_id} ({publisher})"));
            result["bytes"] = json!(archive.len());
            Ok(result)
        }
        "verify" => {
            let [archive_file] = exactly(&options)?;
            let archive = read_file(&archive_file, MAX_ARCHIVE_BYTES, "skill archive")?;
            let (key_id, publisher) = PackageArchive::identity(&archive)
                .map(|(key_id, publisher)| (key_id.to_string(), publisher.to_string()))
                .map_err(error)?;
            let trust = match &options.public_key {
                Some(public_key_file) => PackageTrustKey {
                    tenant_id: String::new(),
                    key_id: key_id.clone(),
                    publisher: publisher.clone(),
                    public_key: read_file(public_key_file, 4 * 1024, "public key")?,
                    status: "trusted".into(),
                    valid_from: DateTime::<Utc>::UNIX_EPOCH.to_rfc3339(),
                    valid_until: None,
                    superseded_by: None,
                },
                None => {
                    let store = open_store(&options)?;
                    store
                        .registry
                        .trusted_key(&store.tenant, &key_id)
                        .map_err(error)?
                        .ok_or_else(|| {
                            error(format!(
                                "the archive is signed with key {key_id} ({publisher}), which is not trusted here; installing it would mark the skill unsigned and untrusted"
                            ))
                        })?
                }
            };
            let verified = PackageArchive::verify(&archive, &trust, Utc::now()).map_err(error)?;
            let bundle = SkillBundle::from_payload(&verified.payload).map_err(error)?;
            let mut result = bundle_json(&bundle);
            result["verified"] = json!(true);
            result["signer"] = json!(format!("{} ({})", verified.key_id, verified.publisher));
            result["archive_digest"] = json!(verified.digest);
            Ok(result)
        }
        "trust-key" => {
            let [publisher, key_id, public_key_file] = exactly(&options)?;
            let store = open_store(&options)?;
            store
                .registry
                .trust_key(
                    &store.tenant,
                    "system",
                    &PackageTrustInput {
                        publisher: publisher.clone(),
                        key_id: key_id.clone(),
                        public_key: read_file(&public_key_file, 4 * 1024, "public key")?,
                        valid_from: Utc::now(),
                        valid_until: None,
                        supersedes: None,
                    },
                )
                .map_err(error)?;
            Ok(json!({"key_id": key_id, "publisher": publisher, "status": "trusted"}))
        }
        "install" => {
            let [source] = exactly(&options)?;
            let scope = scope(&options)?.unwrap_or(SkillScope::Global);
            let store = open_store(&options)?;
            let record = if Path::new(&source).is_dir() {
                let bundle = SkillBundle::from_dir(&source).map_err(error)?;
                store
                    .skills
                    .install_unsigned(&store.tenant, "system", &bundle, scope)
            } else {
                let archive = read_file(&source, MAX_ARCHIVE_BYTES, "skill archive")?;
                store
                    .skills
                    .install_archive(&store.tenant, "system", &archive, scope)
            }
            .map_err(error)?;
            let mut result = record_json(&record);
            if !matches!(record.signer, SkillSigner::Signed { .. }) {
                result["warning"] = json!("installed as a local skill: unsigned and untrusted. It is listed to agents as unverified, cannot be exported, and loading it limits the turn to read-only tools plus the tools it declares.");
            }
            Ok(result)
        }
        "list" => {
            let [] = exactly(&options)?;
            let store = open_store(&options)?;
            let skills: Vec<Value> = store
                .skills
                .list(&store.tenant)
                .map_err(error)?
                .iter()
                .map(|record| {
                    json!({
                        "name": record.name,
                        "version": record.version.to_string(),
                        "description": record.description,
                        "signer": record.signer.label(),
                        "trust": record.trust,
                        "enabled": record.enabled,
                        "scope": record.scope.label(),
                        "source": record.source,
                    })
                })
                .collect();
            Ok(json!({"skills": skills}))
        }
        "show" => {
            let [name] = exactly(&options)?;
            let scope = scope(&options)?;
            let store = open_store(&options)?;
            let record = store
                .skills
                .get(&store.tenant, scope.as_ref(), &name)
                .map_err(error)?;
            let bundle = store.skills.bundle(&store.tenant, &record).map_err(error)?;
            let mut result = record_json(&record);
            result["body"] = json!(bundle.body);
            Ok(result)
        }
        "enable" | "disable" | "trust" | "untrust" | "remove" => {
            let [name] = exactly(&options)?;
            let scope = scope(&options)?;
            let store = open_store(&options)?;
            let (tenant, scope) = (store.tenant.as_str(), scope.as_ref());
            let record = match command.as_str() {
                "enable" => store
                    .skills
                    .set_enabled(tenant, "system", scope, &name, true),
                "disable" => store
                    .skills
                    .set_enabled(tenant, "system", scope, &name, false),
                "trust" => store
                    .skills
                    .set_user_trust(tenant, "system", scope, &name, true),
                "untrust" => store
                    .skills
                    .set_user_trust(tenant, "system", scope, &name, false),
                _ => store.skills.remove(tenant, "system", scope, &name),
            }
            .map_err(error)?;
            let mut result = record_json(&record);
            if command == "remove" {
                result["removed"] = json!(true);
            }
            Ok(result)
        }
        "export" => {
            let [name, out] = exactly(&options)?;
            let scope = scope(&options)?;
            let store = open_store(&options)?;
            let archive = store
                .skills
                .export_archive(&store.tenant, scope.as_ref(), &name)
                .map_err(error)?;
            write_new(&out, &archive, "skill archive", false)?;
            Ok(json!({"name": name, "archive": out, "bytes": archive.len()}))
        }
        _ => Err(usage_error()),
    }
}
