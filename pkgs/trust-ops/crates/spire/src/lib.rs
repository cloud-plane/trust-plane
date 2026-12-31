// SPDX-License-Identifier: Apache-2.0
//! Declared SPIRE registration entries (design 14.1, 14.3). No I/O: the caller
//! reads the file and runs `spire-server`.

mod declaration;
mod live;
mod plan;
mod reconcile;
mod source;

pub use declaration::{Declaration, Entry, Refused, Site, parse};
pub use live::{Live, LiveError, parse_show};
pub use plan::{Plan, TooManyDeletions, Update, data_json, plan};
pub use reconcile::{Mode, ReconcileError, Report, Settings, reconcile};
pub use source::{Config, Pick, Source, SourceError};
