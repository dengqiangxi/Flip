use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::store::Store;
use crate::store::entities::{GroupInput, HostInput, MoshConfig, SshConfigData};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermiusHostDraft {
    pub row_index: usize,
    pub label: String,
    pub group_path: Option<String>,
    pub address: String,
    pub port: u16,
    pub username: Option<String>,
    pub protocol: String,
    pub tags: Vec<String>,
    pub has_password: bool,
    pub already_exists: bool,
    pub supported: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermiusImportPreview {
    pub source_path: String,
    pub hosts: Vec<TermiusHostDraft>,
    pub new_groups: Vec<String>,
    pub total_rows: usize,
    pub unsupported_rows: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermiusImportResult {
    pub created_groups: usize,
    pub imported_hosts: usize,
    pub updated_hosts: usize,
    pub skipped_hosts: usize,
    pub warnings: Vec<String>,
}

struct ParsedRow {
    row_index: usize,
    label: String,
    group_path: Option<String>,
    address: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    protocol: String,
    tags: Vec<String>,
    supported: bool,
    warnings: Vec<String>,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// RFC 4180 CSV parser supporting UTF-8 BOM, quoted commas/newlines, and `""` escaped quotes.
fn parse_csv_records(raw: &str) -> Vec<Vec<String>> {
    let input = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|cell| !cell.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|cell| !cell.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => field.push(other),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|cell| !cell.trim().is_empty()) {
            records.push(row);
        }
    }
    records
}

fn normalize_group_path(raw: &str) -> Option<String> {
    let segments: Vec<&str> = raw
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn parse_termius_csv_text(text: &str) -> FlipResult<(Vec<ParsedRow>, Vec<String>)> {
    let records = parse_csv_records(text);
    if records.is_empty() {
        return Err(FlipError::InvalidArgument("CSV file is empty".into()));
    }
    let header = &records[0];
    let mut cols: HashMap<String, usize> = HashMap::new();
    for (idx, h) in header.iter().enumerate() {
        let norm = h.trim().to_ascii_lowercase();
        cols.insert(norm, idx);
    }

    let find_col = |names: &[&str]| -> Option<usize> {
        for n in names {
            if let Some(&idx) = cols.get(*n) {
                return Some(idx);
            }
        }
        None
    };

    let idx_groups = find_col(&["groups", "group", "folder"]);
    let idx_label = find_col(&["label", "name", "title", "alias"]);
    let idx_tags = find_col(&["tags", "tag"]);
    let idx_host = find_col(&["hostname/ip", "hostname", "address", "host", "ip"]);
    let idx_proto = find_col(&["protocol", "type"]);
    let idx_port = find_col(&["port"]);
    let idx_user = find_col(&["username", "user", "login"]);
    let idx_pass = find_col(&["password", "pass"]);

    if idx_host.is_none() {
        return Err(FlipError::InvalidArgument(
            "CSV header missing required 'Hostname/IP' (or 'Address' / 'Host') column".into(),
        ));
    }

    let cell = |row: &[String], idx: Option<usize>| -> String {
        idx.and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let mut out = Vec::new();
    let mut global_warnings = Vec::new();

    for (i, rec) in records.iter().skip(1).enumerate() {
        let row_num = i + 2;
        let address = cell(rec, idx_host);
        if address.is_empty() {
            global_warnings.push(format!("Row {row_num}: skipped empty Hostname/IP"));
            continue;
        }
        let label_raw = cell(rec, idx_label);
        let label = if label_raw.is_empty() {
            address.clone()
        } else {
            label_raw
        };
        let group_path = normalize_group_path(&cell(rec, idx_groups));
        let proto_raw = cell(rec, idx_proto);
        let protocol = if proto_raw.is_empty() {
            "ssh".to_string()
        } else {
            proto_raw.to_ascii_lowercase()
        };

        let mut warnings = Vec::new();
        let supported = matches!(protocol.as_str(), "ssh" | "sftp" | "mosh");
        if !supported {
            warnings.push(format!("Unsupported protocol '{protocol}' (skipped)"));
        }

        let port_raw = cell(rec, idx_port);
        let port = if port_raw.is_empty() {
            22
        } else if let Ok(p) = port_raw.parse::<u16>()
            && p > 0
        {
            p
        } else {
            warnings.push(format!("Invalid port '{port_raw}', defaulting to 22"));
            22
        };

        let username = {
            let u = cell(rec, idx_user);
            if u.is_empty() { None } else { Some(u) }
        };
        let password = {
            let p = cell(rec, idx_pass);
            if p.is_empty() { None } else { Some(p) }
        };
        let tags: Vec<String> = cell(rec, idx_tags)
            .split([',', ';', '|'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        out.push(ParsedRow {
            row_index: i,
            label,
            group_path,
            address,
            port,
            username,
            password,
            protocol,
            tags,
            supported,
            warnings,
        });
    }

    Ok((out, global_warnings))
}

fn build_existing_group_paths(store: &Store) -> FlipResult<HashMap<String, String>> {
    let groups = store.list_groups()?;
    let by_id: HashMap<String, (String, Option<String>)> = groups
        .iter()
        .map(|g| (g.id.clone(), (g.label.clone(), g.parent_group_id.clone())))
        .collect();
    let mut path_to_id = HashMap::new();
    for g in &groups {
        let mut parts = vec![g.label.clone()];
        let mut cur_parent = g.parent_group_id.clone();
        let mut guard = 0;
        while let Some(pid) = cur_parent
            && guard < 32
        {
            guard += 1;
            if let Some((plabel, next_parent)) = by_id.get(&pid) {
                parts.push(plabel.clone());
                cur_parent = next_parent.clone();
            } else {
                break;
            }
        }
        parts.reverse();
        path_to_id.insert(parts.join("/"), g.id.clone());
    }
    Ok(path_to_id)
}

pub fn preview_termius_csv_import(
    store: &Store,
    csv_path: &str,
) -> FlipResult<TermiusImportPreview> {
    let expanded = expand_tilde(csv_path.trim());
    if !expanded.exists() {
        return Err(FlipError::NotFound(format!(
            "Termius CSV file not found: {}",
            expanded.display()
        )));
    }
    let text = fs::read_to_string(&expanded)?;
    let (rows, warnings) = parse_termius_csv_text(&text)?;

    let existing_group_paths = build_existing_group_paths(store)?;
    let existing_hosts = store.list_hosts()?;
    let mut group_id_to_path: HashMap<String, String> = HashMap::new();
    for (p, id) in &existing_group_paths {
        group_id_to_path.insert(id.clone(), p.clone());
    }

    let existing_keys: HashSet<(String, String, u16, Option<String>)> = existing_hosts
        .iter()
        .map(|h| {
            let gp = h
                .group_id
                .as_ref()
                .and_then(|gid| group_id_to_path.get(gid))
                .cloned();
            (h.label.clone(), h.address.clone(), h.port, gp)
        })
        .collect();

    let mut new_groups = BTreeSet::new();
    let mut drafts = Vec::with_capacity(rows.len());
    let mut unsupported_rows = 0usize;

    for row in rows {
        if !row.supported {
            unsupported_rows += 1;
        }
        if row.supported
            && let Some(ref gp) = row.group_path
        {
            let mut prefix = String::new();
            for seg in gp.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if !existing_group_paths.contains_key(&prefix) {
                    new_groups.insert(prefix.clone());
                }
            }
        }
        let already_exists = existing_keys.contains(&(
            row.label.clone(),
            row.address.clone(),
            row.port,
            row.group_path.clone(),
        ));
        drafts.push(TermiusHostDraft {
            row_index: row.row_index,
            label: row.label,
            group_path: row.group_path,
            address: row.address,
            port: row.port,
            username: row.username,
            protocol: row.protocol,
            tags: row.tags,
            has_password: row.password.is_some(),
            already_exists,
            supported: row.supported,
            warnings: row.warnings,
        });
    }

    Ok(TermiusImportPreview {
        source_path: expanded.display().to_string(),
        total_rows: drafts.len(),
        unsupported_rows,
        hosts: drafts,
        new_groups: new_groups.into_iter().collect(),
        warnings,
    })
}

pub fn apply_termius_csv_import(
    store: &Store,
    csv_path: &str,
    skip_existing: bool,
    selected_indices: Option<Vec<usize>>,
) -> FlipResult<TermiusImportResult> {
    let expanded = expand_tilde(csv_path.trim());
    if !expanded.exists() {
        return Err(FlipError::NotFound(format!(
            "Termius CSV file not found: {}",
            expanded.display()
        )));
    }
    let text = fs::read_to_string(&expanded)?;
    let (rows, mut warnings) = parse_termius_csv_text(&text)?;
    let selected_set: Option<HashSet<usize>> = selected_indices.map(|v| v.into_iter().collect());

    let mut group_path_to_id = build_existing_group_paths(store)?;
    let mut group_id_to_path: HashMap<String, String> = group_path_to_id
        .iter()
        .map(|(p, id)| (id.clone(), p.clone()))
        .collect();

    let existing_hosts = store.list_hosts()?;
    let mut existing_by_key: HashMap<(String, String, u16, Option<String>), String> =
        HashMap::new();
    for h in &existing_hosts {
        let gp = h
            .group_id
            .as_ref()
            .and_then(|gid| group_id_to_path.get(gid))
            .cloned();
        existing_by_key.insert(
            (h.label.clone(), h.address.clone(), h.port, gp),
            h.id.clone(),
        );
    }

    let mut created_groups = 0usize;
    let mut imported_hosts = 0usize;
    let mut updated_hosts = 0usize;
    let mut skipped_hosts = 0usize;

    for row in rows {
        if let Some(ref sel) = selected_set
            && !sel.contains(&row.row_index)
        {
            continue;
        }
        if !row.supported {
            skipped_hosts += 1;
            warnings.push(format!(
                "Skipped '{}' ({}): unsupported protocol '{}'",
                row.label, row.address, row.protocol
            ));
            continue;
        }

        // Ensure nested group hierarchy exists
        let mut group_id: Option<String> = None;
        if let Some(ref gp) = row.group_path {
            let mut prefix = String::new();
            let mut parent_id: Option<String> = None;
            for seg in gp.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if let Some(existing_id) = group_path_to_id.get(&prefix) {
                    parent_id = Some(existing_id.clone());
                } else {
                    let created = store.save_group(&GroupInput {
                        id: None,
                        label: seg.to_string(),
                        parent_group_id: parent_id.clone(),
                        ssh_config: SshConfigData::default(),
                        password: None,
                        clear_password: false,
                        proxy_password: None,
                        clear_proxy_password: false,
                        ..Default::default()
                    })?;
                    created_groups += 1;
                    group_path_to_id.insert(prefix.clone(), created.id.clone());
                    group_id_to_path.insert(created.id.clone(), prefix.clone());
                    parent_id = Some(created.id);
                }
            }
            group_id = parent_id;
        }

        let key = (
            row.label.clone(),
            row.address.clone(),
            row.port,
            row.group_path.clone(),
        );
        if let Some(existing_id) = existing_by_key.get(&key).cloned() {
            if skip_existing {
                skipped_hosts += 1;
                continue;
            }
            // Update existing host preserving unspecified fields
            if let Ok(cur) = store.get_host(&existing_id) {
                let mut ssh_cfg = cur.ssh_config;
                if row.username.is_some() {
                    ssh_cfg.username = row.username;
                }
                if row.protocol == "mosh" {
                    let mut mosh = ssh_cfg.mosh.unwrap_or_default();
                    mosh.enabled = true;
                    ssh_cfg.mosh = Some(mosh);
                }
                let mut tags = cur.tags;
                for tg in row.tags {
                    if !tags.contains(&tg) {
                        tags.push(tg);
                    }
                }
                store.save_host(&HostInput {
                    id: Some(existing_id),
                    label: row.label,
                    address: row.address,
                    port: row.port,
                    group_id,
                    environment: cur.environment,
                    protection_mode: cur.protection_mode,
                    ip_version: cur.ip_version,
                    os_name: cur.os_name,
                    is_favorite: cur.is_favorite,
                    notes: cur.notes,
                    owner: cur.owner,
                    purpose: cur.purpose,
                    ssh_config: ssh_cfg,
                    password: row.password,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags,
                })?;
                updated_hosts += 1;
            }
            continue;
        }

        let mut ssh_cfg = SshConfigData {
            username: row.username,
            ..Default::default()
        };
        if row.protocol == "mosh" {
            ssh_cfg.mosh = Some(MoshConfig {
                enabled: true,
                ..Default::default()
            });
        }
        let saved = store.save_host(&HostInput {
            id: None,
            label: row.label,
            address: row.address,
            port: row.port,
            group_id,
            ip_version: None,
            os_name: None,
            ssh_config: ssh_cfg,
            password: row.password,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: row.tags,
            ..Default::default()
        })?;
        existing_by_key.insert(key, saved.id);
        imported_hosts += 1;
    }

    Ok(TermiusImportResult {
        created_groups,
        imported_hosts,
        updated_hosts,
        skipped_hosts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use std::sync::Arc;

    fn temp_store(name: &str) -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!(
            "flip_termius_test_{}_{}",
            name,
            uuid::Uuid::now_v7()
        ));
        let paths = FlipPaths::from_data_dir(dir.clone());
        paths.ensure_dirs().unwrap();
        let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();
        (dir, store)
    }

    #[test]
    fn parses_bom_nested_groups_quoted_fields_and_applies_idempotently() {
        let (dir, store) = temp_store("basic");
        let csv_path = dir.join("termius.csv");
        let csv = "\u{FEFF}Groups,Label,Tags,Hostname/IP,Protocol,Port,Username,Password\r\n\
                   ts/es,es-node-1,\"prod, search\",10.0.0.11,ssh,2222,elastic,s3cret\r\n\
                   ts,gateway,,10.0.0.1,ssh,22,root,\r\n\
                   ,roam-box,dev,10.0.0.2,mosh,22,ubuntu,\r\n\
                   ,legacy,,10.0.0.3,telnet,23,admin,\r\n";
        fs::write(&csv_path, csv).unwrap();

        let prev = preview_termius_csv_import(&store, &csv_path.display().to_string()).unwrap();
        assert_eq!(prev.total_rows, 4);
        assert_eq!(prev.unsupported_rows, 1);
        assert_eq!(prev.new_groups, vec!["ts", "ts/es"]);
        assert_eq!(prev.hosts[0].tags, vec!["prod", "search"]);
        assert!(prev.hosts[0].has_password);
        assert!(!prev.hosts[3].supported);

        let res =
            apply_termius_csv_import(&store, &csv_path.display().to_string(), true, None).unwrap();
        assert_eq!(res.created_groups, 2);
        assert_eq!(res.imported_hosts, 3);
        assert_eq!(res.skipped_hosts, 1);

        // Second run with skip_existing=true skips all 3 existing + 1 unsupported
        let res2 =
            apply_termius_csv_import(&store, &csv_path.display().to_string(), true, None).unwrap();
        assert_eq!(res2.created_groups, 0);
        assert_eq!(res2.imported_hosts, 0);
        assert_eq!(res2.skipped_hosts, 4);

        let hosts = store.list_hosts().unwrap();
        let es = hosts.iter().find(|h| h.label == "es-node-1").unwrap();
        assert!(es.has_password);
        assert_eq!(es.port, 2222);
        assert_eq!(es.tags, vec!["prod", "search"]);
        let roam = hosts.iter().find(|h| h.label == "roam-box").unwrap();
        assert!(roam.ssh_config.mosh.as_ref().is_some_and(|m| m.enabled));

        let _ = fs::remove_dir_all(dir);
    }
}
