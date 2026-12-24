use super::Plugin;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_ENTRIES: usize = 500;

#[derive(Debug, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub kind: &'static str,
}

pub struct FilesPlugin {
    allow_root: Option<PathBuf>,
}

impl FilesPlugin {
    pub fn new(allow_root: Option<PathBuf>) -> Self {
        Self { allow_root }
    }
}

impl Plugin for FilesPlugin {
    fn name(&self) -> &'static str {
        "files"
    }

    fn operations(&self) -> &'static [&'static str] {
        &["list_files"]
    }

    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String> {
        match op {
            "list_files" => {
                let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                let entries = list_files(self.allow_root.as_deref(), path)?;
                serde_json::to_value(entries).map_err(|_| "failed to encode entries".to_string())
            }
            _ => Err("unsupported operation".to_string()),
        }
    }
}

pub fn validate_root(path: &Path) -> io::Result<PathBuf> {
    let canonical = fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "approved folder must be an existing directory",
        ));
    }
    Ok(canonical)
}

pub fn list_files(allow_root: Option<&Path>, requested: &str) -> Result<Vec<FileEntry>, String> {
    let root = allow_root.ok_or_else(|| "file listing not enabled on this device".to_string())?;
    let trimmed = requested.trim();
    let candidate = if trimmed.is_empty() || trimmed == "." {
        root.to_path_buf()
    } else {
        let p = Path::new(trimmed);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    };
    let canonical = fs::canonicalize(&candidate).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            "path not found".to_string()
        } else {
            "access denied: cannot resolve path".to_string()
        }
    })?;
    if !canonical.starts_with(root) {
        return Err("access denied: path is outside the approved folder".to_string());
    }
    if !canonical.is_dir() {
        return Err("path is not a directory".to_string());
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(&canonical).map_err(|_| "failed to read directory".to_string())?;
    for item in rd {
        let entry = item.map_err(|_| "failed to read directory entry".to_string())?;
        let file_type = entry
            .file_type()
            .map_err(|_| "failed to inspect entry".to_string())?;
        let kind = if file_type.is_dir() {
            "dir"
        } else if file_type.is_file() {
            "file"
        } else {
            "other"
        };
        entries.push(FileEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            kind,
        });
        if entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_approved_folder_boundary() {
        let base = std::env::temp_dir().join(format!("smh-files-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let allowed = base.join("allowed");
        let sub = allowed.join("sub");
        let outside = base.join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(allowed.join("hello.txt"), b"hi").unwrap();
        fs::write(sub.join("nested.txt"), b"ok").unwrap();
        fs::write(outside.join("secret.txt"), b"no").unwrap();

        let root = validate_root(&allowed).unwrap();
        let top = list_files(Some(&root), "").unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].name, "hello.txt");
        assert_eq!(top[0].kind, "file");
        assert_eq!(top[1].name, "sub");
        assert_eq!(top[1].kind, "dir");

        let nested = list_files(Some(&root), "sub").unwrap();
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].name, "nested.txt");

        assert!(list_files(Some(&root), "../outside")
            .unwrap_err()
            .contains("outside"));
        assert!(list_files(Some(&root), outside.to_str().unwrap())
            .unwrap_err()
            .contains("outside"));
        assert!(list_files(None, "").unwrap_err().contains("not enabled"));

        let _ = fs::remove_dir_all(&base);
    }
}
