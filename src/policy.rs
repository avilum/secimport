use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::{Build, Result};

#[derive(Deserialize, Serialize)]
pub struct Module {
    #[serde(default)]
    destructive: bool,
    pub syscall_allowlist: BTreeSet<String>,
}

#[derive(Deserialize, Serialize)]
pub struct Policy {
    pub modules: BTreeMap<String, Module>,
}

#[cfg(any(target_os = "linux", test))]
pub type Names = BTreeMap<u32, String>;

#[cfg(any(target_os = "linux", test))]
pub fn syscall_names() -> Result<Names> {
    let source = match std::env::consts::ARCH {
        "aarch64" => include_str!("../secimport/backends/common/syscalls/aarch64.json"),
        "x86_64" => include_str!("../secimport/backends/common/syscalls/x86_64.json"),
        other => return Err(format!("unsupported architecture {other}").into()),
    };
    Ok(serde_json::from_str(source)?)
}

#[cfg(any(target_os = "linux", test))]
pub fn read_allowlist(path: &Path, names: &Names) -> Result<(String, BTreeSet<u32>)> {
    let file = fs::File::open(path).map_err(|err| format!("policy {}: {err}", path.display()))?;
    let policy: Policy = serde_yaml_ng::from_reader(file)
        .map_err(|err| format!("policy {}: {err}", path.display()))?;
    let numbers: BTreeMap<_, _> = names.iter().map(|(n, name)| (name.as_str(), *n)).collect();
    let mut table = String::new();
    let mut union = BTreeSet::new();
    for (module, config) in policy.modules {
        if module.is_empty() || module.len() >= 255 || module.contains(['\n', '\r', '\t', '\0']) {
            return Err(format!("invalid module name {module:?}").into());
        }
        for syscall in config.syscall_allowlist {
            let id = numbers.get(syscall.trim()).ok_or_else(|| {
                format!("unknown syscall {syscall:?} for {}", std::env::consts::ARCH)
            })?;
            union.insert(*id);
            use std::fmt::Write;
            writeln!(table, "{id}\t{module}")?;
        }
    }
    Ok((table, union))
}

pub type Counts = BTreeMap<String, BTreeMap<String, u64>>;

#[derive(Default, Serialize)]
pub struct Records {
    pub modules: Counts,
    pub violations: Vec<String>,
    #[serde(skip)]
    launched_python: bool,
}

pub fn records(path: &Path) -> Result<Records> {
    parse(
        BufReader::new(fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?),
        true,
    )
}

fn parse(reader: impl BufRead, allow_sandbox: bool) -> Result<Records> {
    let mut records = Records::default();
    let modules = &mut records.modules;
    let mut native = false;
    let mut launched_python = false;
    let mut complete = false;
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if line != "# secimport complete" && line.starts_with("# secimport ") {
            if native || !modules.is_empty() || complete {
                return Err("unexpected trace header".into());
            }
            if line != "# secimport trace v1"
                && !(allow_sandbox && line == "# secimport sandbox v1")
            {
                return Err("expected a trace log".into());
            }
            native = true;
            continue;
        }
        if complete {
            return Err("unexpected data after trace footer".into());
        }
        if line == "# secimport complete" {
            complete = true;
            continue;
        }
        if native && line == "# runtime: cpython" && modules.is_empty() {
            launched_python = true;
            continue;
        }
        if let Some(event) = line.strip_prefix("[SECURITY PROFILE VIOLATED]: ") {
            records.violations.push(event.to_owned());
            continue;
        }
        let Some(record) = line.strip_prefix("@modules_syscalls[") else {
            continue;
        };
        let (key, count) = record
            .rsplit_once("]:")
            .ok_or_else(|| format!("malformed trace record at line {}", i + 1))?;
        let count = count.trim().parse::<u64>()?;
        let (module, name) = key.rsplit_once(',').unwrap_or(("", key));
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return Err(format!("invalid syscall at line {}", i + 1).into());
        }
        let module = if module.is_empty() || module == "None" {
            "general_requirements"
        } else {
            module
        };
        let value = modules
            .entry(module.to_owned())
            .or_default()
            .entry(name.to_owned())
            .or_default();
        *value = value.checked_add(count).ok_or("trace count overflow")?;
    }
    if native && !complete {
        return Err("incomplete native trace".into());
    }
    if modules.is_empty() {
        return Err("trace contains no syscall records".into());
    }
    records.launched_python = launched_python;
    Ok(records)
}

fn collect(reader: impl BufRead, destructive: bool) -> Result<Policy> {
    let records = parse(reader, false)?;
    let mut modules: BTreeMap<_, _> = records
        .modules
        .into_iter()
        .map(|(name, counts)| {
            (
                name,
                Module {
                    destructive,
                    syscall_allowlist: counts.into_keys().collect(),
                },
            )
        })
        .collect();
    if records.launched_python {
        // Heap layout can change when the bootstrap loads the seccomp filter.
        // Expose the allocator requirement in generated policies only. Never
        // add it when reading a policy supplied to run.
        modules
            .entry("general_requirements".into())
            .or_insert_with(|| Module {
                destructive,
                syscall_allowlist: BTreeSet::new(),
            })
            .syscall_allowlist
            .insert("brk".into());
    }
    Ok(Policy { modules })
}

pub fn canonical_destination(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(path.canonicalize()?);
    }
    Ok(parent(path)
        .canonicalize()?
        .join(path.file_name().ok_or("missing filename")?))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub struct BuildSummary {
    pub modules: usize,
    pub unique_syscalls: usize,
    pub policy: Policy,
}

pub fn build(args: Build) -> Result<BuildSummary> {
    let policy = collect(
        BufReader::new(
            fs::File::open(&args.trace_file)
                .map_err(|err| format!("trace {}: {err}", args.trace_file.display()))?,
        ),
        args.destructive,
    )?;
    let summary: BTreeMap<_, _> = policy
        .modules
        .iter()
        .map(|(k, v)| (k, &v.syscall_allowlist))
        .collect();
    let names: BTreeSet<_> = summary
        .values()
        .flat_map(|v| v.iter().map(String::as_str))
        .collect();
    let stats = (
        summary.len() - usize::from(policy.modules.contains_key("general_requirements")),
        names.len(),
    );
    let names = names.into_iter().collect::<Vec<_>>().join(", ");
    let nsjail = format!("#!/bin/sh\nexec nsjail -Ml -Mo --chroot / --port 8000 --user 99999 --group 99999 --seccomp_string 'ALLOW {{ {names} }} DEFAULT KILL' -- python3 -i\n");
    let outputs = [
        (
            args.output_json_file,
            serde_json::to_string_pretty(&summary)?,
            false,
        ),
        (args.output_syscalls_file, names, false),
        (PathBuf::from("nsjail-seccomp-sandbox.sh"), nsjail, true),
        (
            args.output_yaml_file,
            serde_yaml_ng::to_string(&policy)?,
            false,
        ),
    ];
    let mut paths = BTreeSet::from([args.trace_file.canonicalize()?]);
    let mut pending = Vec::new();
    for (path, content, executable) in outputs {
        if !paths.insert(canonical_destination(&path)?) || path.is_dir() {
            return Err(format!("invalid or duplicate output {}", path.display()).into());
        }
        let mut temp = NamedTempFile::new_in(parent(&path))?;
        temp.write_all(content.as_bytes())?;
        if executable {
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        pending.push((temp, path));
    }
    for (temp, path) in pending {
        temp.persist(path)?;
    }
    Ok(BuildSummary {
        modules: stats.0,
        unique_syscalls: stats.1,
        policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowlist_uses_native_numbers_and_rejects_unknown_syscalls() {
        let names = syscall_names().unwrap();
        let f = NamedTempFile::new().unwrap();
        fs::write(f.path(), "modules: {app: {syscall_allowlist: [write]}}").unwrap();
        let (table, union) = read_allowlist(f.path(), &names).unwrap();
        let id = *union.first().unwrap();
        assert_eq!(names[&id], "write");
        assert_eq!(table, format!("{id}\tapp\n"));
        fs::write(
            f.path(),
            "modules: {app: {syscall_allowlist: [unknown_call]}}",
        )
        .unwrap();
        assert!(read_allowlist(f.path(), &names).is_err());
    }

    #[test]
    fn only_launched_python_gets_the_heap_requirement() {
        let records = "@modules_syscalls[app.py, write]: 1\n# secimport complete\n";
        for marker in ["", "# runtime: cpython\n"] {
            let trace = format!("# secimport trace v1\n{marker}{records}");
            let policy = collect(trace.as_bytes(), false).unwrap();
            assert_eq!(
                policy
                    .modules
                    .get("general_requirements")
                    .is_some_and(|m| m.syscall_allowlist.contains("brk")),
                !marker.is_empty()
            );
        }
    }

    #[test]
    fn incomplete_trace_is_rejected() {
        assert!(collect(
            &b"# secimport trace v1\n@modules_syscalls[, read]: 1\n"[..],
            false
        )
        .is_err());
    }
    #[test]
    fn leading_blank_line_cannot_hide_an_incomplete_trace() {
        assert!(collect(
            &b"\n# secimport trace v1\n@modules_syscalls[, read]: 1\n"[..],
            false
        )
        .is_err());
    }

    #[test]
    fn punctuation_and_legacy_records() {
        let p = collect(
            &b"@modules_syscalls[a,b].py, write]: 2\n@modules_syscalls[read]: 1"[..],
            true,
        )
        .unwrap();
        assert!(p.modules["a,b].py"].syscall_allowlist.contains("write"));
        assert!(p.modules["general_requirements"].destructive);
    }
}
