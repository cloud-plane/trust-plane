// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao csr`

use clap::Args as ClapArgs;
use trust_ops_bao::config::{Authed, PKI_MOUNTS, Subject, csr};
use trust_ops_core::audit::Outcome;

use super::session::{read_token, record, text_detail};
use crate::commands::connect::{AuditArgs, ConnectArgs, build_client, load_manifest, start_audit};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
    /// The audit directory and the actor.
    #[command(flatten)]
    audit: AuditArgs,
    /// The mount whose intermediate is wanted.
    #[arg(long, value_parser = PKI_MOUNTS)]
    mount: String,
    /// The Tier 0 document's `ca_names.organization`, if it has one.
    #[arg(long)]
    organization: Option<String>,
    /// The Tier 0 document's `ca_names.unit`, if it has one.
    #[arg(long)]
    unit: Option<String>,
    /// The Tier 0 document's `ca_names.country`, if it has one.
    #[arg(long)]
    country: Option<String>,
}

/// Generate the key in OpenBao and print the request.
pub fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(&args.audit, &args.connect.site, &loaded, &client, "bao-csr")?;
    let actor = args.audit.actor.as_str();
    let token = read_token()?;
    let api = Authed {
        client: &client,
        token: &token,
    };
    let env = format!("{:?}", loaded.manifest.env).to_ascii_lowercase();
    // the name `trust-ops-tier0 ca sign` expects of an intermediate
    let subject = Subject {
        common_name: format!("{} {env}-{} CA", loaded.manifest.root_of_trust, args.mount),
        organization: args.organization.as_deref(),
        unit: args.unit.as_deref(),
        country: args.country.as_deref(),
    };
    record(&mut log, actor, &args.mount, Outcome::Started, None)?;
    match csr(&api, &args.mount, &subject) {
        Ok(request) => {
            record(&mut log, actor, &args.mount, Outcome::Ok, None)?;
            info!("subject_cn of the signing ticket: {}", subject.common_name);
            println!("{}", request.trim());
            Ok(())
        }
        Err(e) => {
            let message = e.to_string();
            let _ = record(
                &mut log,
                actor,
                &args.mount,
                Outcome::Failed,
                text_detail("error", &message).ok(),
            );
            Err(message)
        }
    }
}
