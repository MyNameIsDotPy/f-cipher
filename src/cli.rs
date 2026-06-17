use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::Paths;
use crate::container;
use crate::crypto::asymmetric::public_key_from_hex;
use crate::identity;
use crate::signing;
use crate::tools;

#[derive(Parser)]
#[command(
    name = "f-cipher",
    about = "Encrypt, sign and secure your files",
    long_about = None,
    version,
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Encrypt a file with a passphrase (AES-256-GCM + Argon2id)
    Encrypt {
        /// Input file or directory
        #[arg(short, long)]
        input: PathBuf,

        /// Output path (default: <input>.fcph)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Passphrase (prompted if omitted)
        #[arg(short, long)]
        password: Option<String>,

        /// Folder mode: single (default), archive, per-file
        #[arg(short, long, default_value = "single")]
        mode: String,
    },

    /// Encrypt a file to a recipient's public key (X25519 ECDH)
    EncryptTo {
        /// Input file
        #[arg(short, long)]
        input: PathBuf,

        /// Output path (default: <input>.fcph)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Recipient's public key (64 hex chars)
        #[arg(short, long)]
        recipient: String,
    },

    /// Decrypt a .fcph file (auto-detects symmetric / asymmetric)
    Decrypt {
        /// Encrypted input file or directory
        #[arg(short, long)]
        input: PathBuf,

        /// Output path (default: derived from input name)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Passphrase for symmetric containers (prompted if omitted)
        #[arg(short, long)]
        password: Option<String>,
    },

    /// Sign a file with your Ed25519 identity key
    Sign {
        /// File to sign
        #[arg(short, long)]
        file: PathBuf,
    },

    /// Verify a file's Ed25519 signature
    Verify {
        /// File to verify
        #[arg(short, long)]
        file: PathBuf,

        /// Signature file (default: <file>.sig)
        #[arg(short, long)]
        sig: Option<PathBuf>,
    },

    /// Hash a file or directory and optionally save a manifest
    Hash {
        /// File or directory path
        #[arg(short, long)]
        path: PathBuf,

        /// Algorithm: sha256 (default) or blake3
        #[arg(short, long, default_value = "sha256")]
        algo: String,
    },

    /// Verify a previously-computed hash manifest (.fcphash)
    VerifyHash {
        /// Manifest file (.fcphash)
        #[arg(short, long)]
        manifest: PathBuf,
    },

    /// Securely overwrite and delete a file
    Shred {
        /// File to destroy
        #[arg(short, long)]
        file: PathBuf,

        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },

    /// Generate a random password
    Genpass {
        /// Password length
        #[arg(short, long, default_value = "20")]
        length: usize,

        /// Character classes: l=lower u=upper d=digits s=symbols (default: all)
        #[arg(short, long)]
        classes: Option<String>,
    },

    /// Print your public keys (X25519 encryption key + Ed25519 signing key)
    Keys,
}

pub fn run(cli: Cli) -> anyhow::Result<()> {
    let paths = Paths::discover()?;

    match cli.command {
        Command::Encrypt { input, output, password, mode } => {
            let password = resolve_password(password, "Passphrase: ")?;
            let output = output.unwrap_or_else(|| {
                let mut p = input.clone();
                let mut name = p.file_name().unwrap_or_default().to_os_string();
                name.push(".fcph");
                p.set_file_name(name);
                p
            });
            let msg = match mode.as_str() {
                "archive" => crate::folder::archive_mode::encrypt_folder_archive(
                    &input, &output, &password, |_| {},
                )?,
                "per-file" => crate::folder::per_file_mode::encrypt_folder_per_file(
                    &input, &output, &password,
                )?,
                _ => {
                    container::encrypt_file_with_password(&input, &output, &password, |_| {})?;
                    format!("encrypted -> {}", output.display())
                }
            };
            println!("{msg}");
        }

        Command::EncryptTo { input, output, recipient } => {
            let recipient_key = public_key_from_hex(&recipient)
                .ok_or_else(|| anyhow::anyhow!("recipient must be 64 hex chars"))?;
            let output = output.unwrap_or_else(|| {
                let mut p = input.clone();
                let mut name = p.file_name().unwrap_or_default().to_os_string();
                name.push(".fcph");
                p.set_file_name(name);
                p
            });
            container::encrypt_file_to_recipient(&input, &output, &recipient_key, |_| {})?;
            println!("encrypted -> {}", output.display());
        }

        Command::Decrypt { input, output, password } => {
            let password = resolve_password(password, "Passphrase (leave blank for asymmetric): ")?;
            let output = output.unwrap_or_else(|| derive_decrypt_output(&input));
            let msg = if input.is_dir() {
                crate::folder::per_file_mode::decrypt_folder_per_file(&input, &output, &password)?
            } else {
                container::decrypt_auto(&input, &output, &password, &paths.keys_dir, |_| {})?
            };
            println!("{msg}");
        }

        Command::Sign { file } => {
            let identity = signing::ed25519::load_or_create(&paths.keys_dir)?;
            let sig_path = signing::sigfile::sign_file(&file, &identity)?;
            println!("signed -> {}", sig_path.display());
        }

        Command::Verify { file, sig } => {
            let sig_path = sig.unwrap_or_else(|| signing::sigfile::sig_path_for(&file));
            let outcome = signing::sigfile::verify_file(&file, &sig_path)?;
            if outcome.is_fully_valid() {
                println!("VALID — signed by {}", outcome.signer_public_key_hex);
            } else if !outcome.hash_matches {
                eprintln!("INVALID — file content does not match what was signed");
                std::process::exit(1);
            } else {
                eprintln!("INVALID — signature does not verify");
                std::process::exit(1);
            }
        }

        Command::Hash { path, algo } => {
            let algo = match algo.as_str() {
                "blake3" => tools::hash::HashAlgo::Blake3,
                _ => tools::hash::HashAlgo::Sha256,
            };
            let result = tools::hash::compute(&path, algo)?;
            println!("{result}");
        }

        Command::VerifyHash { manifest } => {
            let report = tools::hash::verify(&manifest)?;
            println!("{}", report.summary());
        }

        Command::Shred { file, yes } => {
            if !yes {
                eprint!("Permanently delete {}? Type YES to confirm: ", file.display());
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                if input.trim() != "YES" {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            let msg = tools::shred::shred_file(&file)?;
            println!("{msg}");
        }

        Command::Genpass { length, classes } => {
            let classes_str = classes.as_deref().unwrap_or("");
            let options = tools::passgen::CharsetOptions::from_classes(classes_str);
            let password = tools::passgen::generate(length, &options)?;
            println!("{password}");
        }

        Command::Keys => {
            let enc_identity = identity::load_or_create(&paths.keys_dir)?;
            let sign_identity = signing::ed25519::load_or_create(&paths.keys_dir)?;
            println!(
                "X25519 (encryption) : {}",
                crate::crypto::asymmetric::public_key_to_hex(&enc_identity.public)
            );
            println!("Ed25519 (signing)    : {}", sign_identity.public_key_hex());
        }
    }

    Ok(())
}

fn resolve_password(provided: Option<String>, prompt: &str) -> anyhow::Result<String> {
    if let Some(p) = provided {
        return Ok(p);
    }
    Ok(rpassword::prompt_password(prompt)?)
}

fn derive_decrypt_output(input: &PathBuf) -> PathBuf {
    if input.is_dir() {
        let mut p = input.clone();
        let mut name = p.file_name().unwrap_or_default().to_os_string();
        name.push("_decrypted");
        p.set_file_name(name);
        return p;
    }
    let s = input.to_string_lossy();
    if let Some(stem) = s.strip_suffix(".fcph") {
        return PathBuf::from(stem);
    }
    let mut out = input.clone();
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(".dec");
    out.set_file_name(name);
    out
}
