// SPDX-License-Identifier: Apache-2.0
//! What `spire-server entry show -output json` prints (design 14.3).

use serde_json::{Map, Value};

/// One entry SPIRE holds, with every field it printed.
#[derive(Debug, Clone)]
pub struct Live {
    /// Entry ID.
    pub id: String,
    /// The entry as printed.
    pub fields: Map<String, Value>,
}

/// The listing cannot be trusted to be whole, so nothing is compared.
#[derive(Debug, thiserror::Error)]
#[error("spire-server entry show: {0}")]
pub struct LiveError(pub String);

/// Reads the listing. A partial one is refused: the comparison is closed.
pub fn parse_show(json: &[u8]) -> Result<Vec<Live>, LiveError> {
    let mut shown: Value = serde_json::from_slice(json).map_err(|e| LiveError(e.to_string()))?;
    if shown["next_page_token"].as_str() != Some("") {
        return Err(LiveError("the listing is not the whole list".into()));
    }
    let Value::Array(entries) = shown["entries"].take() else {
        return Err(LiveError("no list of entries".into()));
    };
    entries
        .into_iter()
        .map(|entry| match entry {
            Value::Object(fields) => match fields.get("id").and_then(Value::as_str) {
                Some(id) => Ok(Live {
                    id: id.to_owned(),
                    fields,
                }),
                None => Err(LiveError("an entry without an id".into())),
            },
            _ => Err(LiveError("an entry that is not an object".into())),
        })
        .collect()
}
