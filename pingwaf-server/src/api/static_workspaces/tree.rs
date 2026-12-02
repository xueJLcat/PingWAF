use super::{ApiError, bad, conflict, missing, sha};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
    sync::Arc,
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

#[derive(Clone, PartialEq)]
pub(super) struct Entry {
    pub(super) body: Option<Arc<[u8]>>,
    // Original path within the immutable base. A moved file can reference its
    // original bytes without storing another copy in the overlay.
    pub(super) source: Option<String>,
}
pub(super) type Tree = BTreeMap<String, Entry>;

pub(super) fn path(value: &str) -> Result<&str, ApiError> {
    if value.len() > 512
        || value.is_empty()
        || value.contains(['\\', ':'])
        || value.chars().any(char::is_control)
        || value.split('/').any(|p| p.is_empty() || p.starts_with('.'))
    {
        return Err(bad("invalid relative content path"));
    }
    Ok(value)
}

fn parents(tree: &mut Tree, name: &str) -> Result<(), ApiError> {
    for (i, _) in name.match_indices('/') {
        let key = &name[..i];
        if tree
            .entry(key.to_owned())
            .or_insert(Entry {
                body: None,
                source: None,
            })
            .body
            .is_some()
        {
            return Err(conflict("parent path is a file"));
        }
    }
    Ok(())
}

pub(super) fn decode(bytes: &[u8]) -> Result<Tree, ApiError> {
    pingwaf_content::inspect_managed(bytes, None).map_err(bad)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(bad)?;
    let mut tree = Tree::new();
    for i in 0..archive.len() {
        let mut item = archive.by_index(i).map_err(bad)?;
        let name = item.name().trim_end_matches('/').to_owned();
        parents(&mut tree, &name)?;
        let body = if item.is_dir() {
            None
        } else {
            let mut bytes = Vec::with_capacity(item.size() as usize);
            item.read_to_end(&mut bytes).map_err(bad)?;
            Some(Arc::from(bytes))
        };
        tree.insert(
            name.clone(),
            Entry {
                body,
                source: Some(name),
            },
        );
    }
    for (name, entry) in &mut tree {
        entry.source.get_or_insert_with(|| name.clone());
    }
    Ok(tree)
}

fn stored_entry(tree: &Tree, name: &str, entry: &Entry) -> bool {
    entry.body.is_some()
        || !tree
            .range(format!("{name}/")..)
            .next()
            .is_some_and(|(p, _)| p.starts_with(&format!("{name}/")))
}

pub(super) fn bounds(tree: &Tree) -> Result<(), ApiError> {
    let mut bytes = 0u64;
    let mut count = 0;
    for (p, e) in tree {
        bytes += e.body.as_ref().map_or(0, |b| b.len() as u64);
        count += usize::from(stored_entry(tree, p, e));
    }
    if bytes > pingwaf_content::MAX_EXPANDED || count > 2048 {
        return Err(bad("workspace exceeds 32 MiB or 2048 ZIP entries"));
    }
    Ok(())
}

pub(super) fn encode(tree: &Tree) -> Result<Vec<u8>, ApiError> {
    bounds(tree)?;
    if tree
        .get("index.html")
        .and_then(|e| e.body.as_ref())
        .is_none()
    {
        return Err(bad("publication requires index.html at the root"));
    }
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());
    for (name, e) in tree {
        if let Some(bytes) = &e.body {
            zip.start_file(name, opts).map_err(bad)?;
            zip.write_all(bytes).map_err(bad)?;
        } else if stored_entry(tree, name, e) {
            zip.add_directory(format!("{name}/"), opts).map_err(bad)?;
        }
    }
    let bytes = zip.finish().map_err(bad)?.into_inner();
    pingwaf_content::inspect_managed(&bytes, None).map_err(bad)?;
    Ok(bytes)
}

pub(super) fn check_mode(
    tree: &Tree,
    name: &str,
    mode: &str,
) -> Result<(), ApiError> {
    path(name)?;
    match (mode, tree.get(name)) {
        ("create", None) => Ok(()),
        ("replace", Some(e)) if e.body.is_some() => Ok(()),
        ("create", Some(_)) => Err(conflict("destination already exists")),
        ("replace", None) => Err(missing("file not found")),
        ("replace", Some(_)) => Err(conflict("destination is a directory")),
        _ => Err(bad("mode must be create or replace")),
    }
}
pub(super) fn put(
    tree: &mut Tree,
    name: &str,
    mode: &str,
    body: Vec<u8>,
) -> Result<(), ApiError> {
    check_mode(tree, name, mode)?;
    parents(tree, name)?;
    let source = tree.get(name).and_then(|e| e.source.clone());
    tree.insert(
        name.into(),
        Entry {
            body: Some(body.into()),
            source,
        },
    );
    bounds(tree)
}
pub(super) fn mkdir(tree: &mut Tree, name: &str) -> Result<(), ApiError> {
    path(name)?;
    if tree.contains_key(name) {
        return Err(conflict("destination already exists"));
    }
    parents(tree, name)?;
    tree.insert(
        name.into(),
        Entry {
            body: None,
            source: None,
        },
    );
    bounds(tree)
}
fn keys(tree: &Tree, name: &str) -> Result<Vec<String>, ApiError> {
    path(name)?;
    if !tree.contains_key(name) {
        return Err(missing("entry not found"));
    }
    let prefix = format!("{name}/");
    Ok(std::iter::once(name.to_owned())
        .chain(
            tree.range(prefix.clone()..)
                .take_while(|(p, _)| p.starts_with(&prefix))
                .map(|(p, _)| p.clone()),
        )
        .collect())
}
pub(super) fn remove(
    tree: &mut Tree,
    name: &str,
    recursive: bool,
) -> Result<(), ApiError> {
    let keys = keys(tree, name)?;
    if keys.len() > 1 && !recursive {
        return Err(conflict("directory is not empty"));
    }
    for key in keys {
        tree.remove(&key);
    }
    Ok(())
}
pub(super) fn move_entry(
    tree: &mut Tree,
    from: &str,
    to: &str,
) -> Result<(), ApiError> {
    let keys = keys(tree, from)?;
    path(to)?;
    if tree.contains_key(to) || to.starts_with(&format!("{from}/")) {
        return Err(conflict("invalid or occupied move destination"));
    }
    parents(tree, to)?;
    for key in keys {
        let target = format!("{to}{}", &key[from.len()..]);
        path(&target)?;
        let entry = tree.remove(&key).expect("selected tree entry");
        tree.insert(target, entry);
    }
    bounds(tree)
}
pub(super) fn listing(base: &Tree, tree: &Tree, revision: i64) -> Value {
    let mut changes = Vec::new();
    let mut moved_from = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for (p, e) in tree {
        let from = e.source.as_deref().filter(|src| *src != p);
        let change = if let Some(src) = from {
            moved_from.insert(src);
            Some("moved")
        } else if !base.contains_key(p) {
            Some("added")
        } else if base.get(p) != Some(e) {
            Some("modified")
        } else {
            None
        };
        if let Some(change) = change {
            changes.push(json!({"path":p,"change":change,"from":from}));
        }
        entries.push(json!({"path":p,"kind":if e.body.is_some(){"file"}else{"directory"},
            "size":e.body.as_ref().map_or(0,|b|b.len()),"sha256":e.body.as_ref().map(|b|sha(b)),
            "change":change,"from":from}));
    }
    changes.extend(
        base.keys()
            .filter(|p| {
                !tree.contains_key(*p) && !moved_from.contains(p.as_str())
            })
            .map(|p| json!({"path":p,"change":"deleted"})),
    );
    json!({"revision":revision,"entries":entries,"changes":changes})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn move_binary_and_empty_directory_round_trip() {
        let mut t = Tree::new();
        put(&mut t, "index.html", "create", b"ok".to_vec()).unwrap();
        put(&mut t, "assets/blob", "create", vec![0, 255]).unwrap();
        mkdir(&mut t, "assets/empty").unwrap();
        let a = encode(&t).unwrap();
        let mut old = decode(&a).unwrap();
        assert!(remove(&mut old, "assets", false).is_err());
        move_entry(&mut old, "assets", "new").unwrap();
        let final_tree = decode(&encode(&old).unwrap()).unwrap();
        assert_eq!(final_tree["new/blob"].body.as_deref(), Some(&[0, 255][..]));
        assert!(
            final_tree.contains_key("new/empty")
                && !final_tree.contains_key("assets")
        );
    }
}
