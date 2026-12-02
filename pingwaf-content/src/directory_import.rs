//! Transport for a private, bounded snapshot of an operator-registered tree.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Read},
    path::Path,
};
use zip::{DateTime, ZipArchive, ZipWriter, write::SimpleFileOptions};

/// Only accepts a newly staged tree already copied by the descriptor-based node scanner.
pub fn pack_staged(root: &Path) -> io::Result<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());
    fn append(
        root: &Path,
        parent: &str,
        w: &mut ZipWriter<Cursor<Vec<u8>>>,
        opts: SimpleFileOptions,
    ) -> io::Result<()> {
        let mut entries =
            fs::read_dir(root.join(parent))?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| super::invalid("invalid file name"))?;
            let path = format!("{parent}{name}");
            let kind = entry.file_type()?;
            if kind.is_dir() {
                let subdir = format!("{path}/");
                w.add_directory(&subdir, opts)?;
                append(root, &subdir, w, opts)?;
            } else if kind.is_file() {
                w.start_file(&path, opts)?;
                io::copy(&mut fs::File::open(entry.path())?, w)?;
            } else {
                return Err(super::invalid("invalid staged entry"));
            }
        }
        Ok(())
    }
    append(root, "", &mut writer, options)?;
    let bytes = writer.finish()?.into_inner();
    if bytes.len() > super::MAX_MANAGED_ARCHIVE {
        return Err(super::invalid("managed archive exceeds size limit"));
    }
    Ok(bytes)
}

/// Recompute the legacy node fingerprint independently of ZIP metadata and file order.
pub fn verified_tree_digest(bytes: &[u8]) -> io::Result<String> {
    super::inspect_managed(bytes, None)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let mut hashes = BTreeMap::new();
    let mut buffer = [0; 16384];
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        if !file.is_dir() {
            let mut hash = Sha256::new();
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hash.update(&buffer[..read]);
            }
            hashes.insert(file.name().to_owned(), hash.finalize());
        }
    }
    let mut tree = Sha256::new();
    for (name, digest) in hashes {
        tree.update((name.len() as u32).to_be_bytes());
        tree.update(name.as_bytes());
        tree.update(digest);
    }
    Ok(hex::encode(tree.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn staged_snapshot_preserves_empty_directories_and_stable_legacy_file_hash()
    {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("index.html"), b"index\r\n").unwrap();
        fs::create_dir(root.path().join("empty")).unwrap();
        let first = pack_staged(root.path()).unwrap();
        assert_eq!(pack_staged(root.path()).unwrap(), first);
        let unpacked = tempfile::tempdir().unwrap();
        crate::inspect_managed(&first, Some(unpacked.path())).unwrap();
        assert!(unpacked.path().join("empty").is_dir());
        assert_eq!(
            fs::read(unpacked.path().join("index.html")).unwrap(),
            b"index\r\n"
        );
        fs::remove_dir(root.path().join("empty")).unwrap();
        let second = pack_staged(root.path()).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            verified_tree_digest(&first).unwrap(),
            verified_tree_digest(&second).unwrap()
        );
        fs::write(root.path().join("index.html"), b"new").unwrap();
        assert_ne!(
            verified_tree_digest(&second).unwrap(),
            verified_tree_digest(&pack_staged(root.path()).unwrap()).unwrap()
        );
    }

    #[test]
    fn large_tier_keeps_standard_upload_and_expansion_limits() {
        let stored = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let mut file = ZipWriter::new(Cursor::new(Vec::new()));
        file.start_file("index.html", stored).unwrap();
        file.write_all(&vec![0; crate::MAX_UPLOAD]).unwrap();
        let archive = file.finish().unwrap().into_inner();
        assert!(archive.len() > crate::MAX_UPLOAD);
        assert!(crate::inspect(&archive, None).is_err());
        assert!(verified_tree_digest(&archive).is_ok());
        assert!(
            crate::inspect_managed(
                &vec![0; crate::MAX_MANAGED_ARCHIVE + 1],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn managed_archive_accepts_exact_tree_bounds_and_rejects_the_next_entry_or_byte()
     {
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let block = vec![b'a'; 65536];
        for (entries, extra_byte, valid) in [
            (2048, false, true),
            (2049, false, false),
            (2048, true, false),
        ] {
            let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
            archive.start_file("index.html", options).unwrap();
            for _ in 0..(crate::MAX_EXPANDED as usize / block.len()) {
                archive.write_all(&block).unwrap();
            }
            if extra_byte {
                archive.write_all(b"z").unwrap();
            }
            for i in 1..entries {
                archive.start_file(format!("asset-{i}"), options).unwrap();
            }
            let bytes = archive.finish().unwrap().into_inner();
            assert_eq!(crate::inspect_managed(&bytes, None).is_ok(), valid);
        }
    }
}
