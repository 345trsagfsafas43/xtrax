//! Native scan: archive summary, class-file structure and rule-driven signals.

use crate::classfile::{parse_class, parse_manifest, ClassInfo, ACC_NATIVE, ACC_SYNTHETIC};
use crate::sha256::sha256_bytes;
use crate::zip::Archive;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

const MARKER_MAGIC: [u8; 4] = [0xCA, 0xFE, 0xBA, 0xBE];
const MAX_GLOBAL_TOKENS: usize = 400_000;

fn normalize_entry_name(name: &str) -> String {
    name.replace('\\', "/")
}

fn multi_release_parts(name: &str) -> Option<(u32, String)> {
    let norm = normalize_entry_name(name);
    let rest = norm.strip_prefix("META-INF/versions/")?;
    let (version, inner) = rest.split_once('/')?;
    if inner.is_empty() || !version.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let value: u32 = version.parse().ok()?;
    if value == 0 {
        return None;
    }
    if inner.split('/').any(|part| part == "..") {
        return None;
    }
    Some((value, inner.to_string()))
}

fn is_unsafe_name(name: &str) -> bool {
    let norm = normalize_entry_name(name);
    if norm.starts_with('/') {
        return true;
    }
    if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        return true;
    }
    norm.split('/').any(|part| part == "..")
}

fn runtime_major() -> u32 {
    std::env::var("XTRAX_RUNTIME_MAJOR")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|value| *value >= 45)
        .unwrap_or(65)
}

fn round_to(v: f64, digits: i32) -> f64 {
    // Match Python's round(): decimal conversion with ties-to-even.
    match format!("{:.*}", digits.max(0) as usize, v).parse::<f64>() {
        Ok(parsed) => parsed,
        Err(_) => v,
    }
}

fn human_bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    for unit in units.iter().skip(1) {
        value /= 1024.0;
        if value < 1024.0 || *unit == "TB" {
            return format!("{value:.1} {unit}");
        }
    }
    format!("{n} B")
}

fn major_to_jdk(major: Option<u16>) -> Value {
    let Some(m) = major else {
        return Value::Null;
    };
    let jdk = match m {
        45 => "1.1",
        46 => "1.2",
        47 => "1.3",
        48 => "1.4",
        49 => "5",
        50 => "6",
        51 => "7",
        52 => "8",
        53 => "9",
        54 => "10",
        55 => "11",
        56 => "12",
        57 => "13",
        58 => "14",
        59 => "15",
        60 => "16",
        61 => "17",
        62 => "18",
        63 => "19",
        64 => "20",
        65 => "21",
        66 => "22",
        67 => "23",
        68 => "24",
        69 => "25",
        other => return json!(format!("major {other}")),
    };
    json!(jdk)
}

fn top_counts<'a, I>(pairs: I, limit: usize) -> Value
where
    I: IntoIterator<Item = (&'a String, &'a usize)>,
{
    let mut items: Vec<(String, usize)> = pairs.into_iter().map(|(k, v)| (k.clone(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    Value::Array(
        items
            .into_iter()
            .map(|(name, count)| json!({"name": name, "count": count}))
            .collect(),
    )
}

fn inc(map: &mut HashMap<String, usize>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

fn structure(classes: &[&ClassInfo]) -> Map<String, Value> {
    let total = classes.len().max(1) as f64;
    let mut method_total = 0usize;
    let mut cls_syn = 0usize;
    let mut m_syn = 0usize;
    let mut clinit = 0usize;
    let mut srcfile = 0usize;
    let mut throwable = 0usize;
    let mut longs = 0usize;
    let mut cipher = 0usize;
    let mut random_cls = 0usize;
    for c in classes {
        if c.access & ACC_SYNTHETIC != 0 {
            cls_syn += 1;
        }
        if c.source_file.is_some() {
            srcfile += 1;
        } else {
            let simple = c.simple_name();
            let base = simple.split('$').next().unwrap_or("");
            if base.chars().count() >= 10
                && base.chars().all(|ch| ch.is_ascii_alphabetic())
                && base.chars().all(|ch| ch.is_ascii_lowercase())
            {
                random_cls += 1;
            }
        }
        if c.super_name.as_deref() == Some("java/lang/Throwable") {
            throwable += 1;
        }
        let mut has_clinit = false;
        for (name, _desc, access) in &c.methods {
            method_total += 1;
            if access & ACC_SYNTHETIC != 0 {
                m_syn += 1;
            }
            if name == "<clinit>" {
                has_clinit = true;
            }
        }
        if has_clinit {
            clinit += 1;
        }
        for s in &c.strings {
            let len = s.chars().count();
            if len >= 6 {
                longs += 1;
                let weird = s
                    .chars()
                    .filter(|ch| (*ch as u32) > 126 || (*ch as u32) < 32)
                    .count();
                if (weird as f64) / (len as f64) > 0.25 {
                    cipher += 1;
                }
            }
        }
    }
    let mtotal = method_total.max(1) as f64;
    let ltotal = longs.max(1) as f64;
    let mut out = Map::new();
    out.insert("classes".into(), json!(classes.len()));
    out.insert("methods".into(), json!(method_total));
    out.insert("synthetic_classes".into(), json!(cls_syn));
    out.insert("synthetic_methods".into(), json!(m_syn));
    out.insert(
        "class_synthetic_ratio".into(),
        json!(round_to(cls_syn as f64 / total, 4)),
    );
    out.insert(
        "method_synthetic_ratio".into(),
        json!(round_to(m_syn as f64 / mtotal, 4)),
    );
    out.insert(
        "source_file_ratio".into(),
        json!(round_to(srcfile as f64 / total, 4)),
    );
    out.insert(
        "clinit_ratio".into(),
        json!(round_to(clinit as f64 / total, 4)),
    );
    out.insert(
        "throwable_super_ratio".into(),
        json!(round_to(throwable as f64 / total, 4)),
    );
    out.insert("long_strings".into(), json!(longs));
    out.insert("encrypted_strings".into(), json!(cipher));
    out.insert(
        "encrypted_string_ratio".into(),
        json!(round_to(cipher as f64 / ltotal, 4)),
    );
    out.insert("random_class_count".into(), json!(random_cls));
    out
}

struct EvidenceCtx<'a> {
    string_blob: &'a str,
    string_set: &'a std::collections::HashSet<String>,
    name_blob: &'a str,
    names: &'a [String],
    attr_blob: &'a str,
    attr_set: &'a std::collections::HashSet<String>,
    manifest_blob: &'a str,
    structure: &'a Map<String, Value>,
}

fn match_evidence(ev: &Value, ctx: &EvidenceCtx) -> Option<Value> {
    let kind = ev.get("kind").and_then(Value::as_str).unwrap_or("");
    let pattern = ev.get("pattern").and_then(Value::as_str).unwrap_or("");
    if pattern.is_empty() {
        return None;
    }
    match kind {
        "string_contains" => {
            let hits = ctx.string_blob.matches(pattern).count();
            if hits > 0 {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": hits.min(9999)}));
            }
        }
        "string_equals" => {
            if ctx.string_set.contains(pattern) {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": 1}));
            }
        }
        "class_prefix" => {
            let hits = ctx.names.iter().filter(|n| n.starts_with(pattern)).count();
            if hits > 0 {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": hits}));
            }
        }
        "class_contains" => {
            let hits = ctx.name_blob.matches(pattern).count();
            if hits > 0 {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": hits.min(9999)}));
            }
        }
        "attr_equals" => {
            if ctx.attr_set.contains(pattern) {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": 1}));
            }
        }
        "attr_contains" => {
            let hits = ctx.attr_blob.matches(pattern).count();
            if hits > 0 {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": hits.min(9999)}));
            }
        }
        "manifest_value_contains" => {
            if ctx.manifest_blob.contains(pattern) {
                return Some(json!({"kind": kind, "pattern": pattern, "hits": 1}));
            }
        }
        "structure_at_least" | "structure_at_most" => {
            let (metric, raw) = pattern.split_once(':')?;
            let threshold: f64 = raw.parse().ok()?;
            let value = ctx.structure.get(metric)?.as_f64()?;
            let matched = if kind == "structure_at_least" {
                value >= threshold
            } else {
                value <= threshold
            };
            if matched {
                return Some(json!({
                    "kind": kind,
                    "pattern": pattern,
                    "metric": metric,
                    "value": round_to(value, 4),
                    "hits": 1
                }));
            }
        }
        _ => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::round_to;

    #[test]
    fn round_to_matches_python_ties_to_even() {
        // Python round(0.03125, 4) == 0.0312
        assert_eq!(round_to(0.03125, 4), 0.0312);
        assert_eq!(round_to(0.99996, 4), 1.0);
        assert_eq!(round_to(0.5, 3), 0.5);
    }
}

pub fn scan(jar: &Path, rules: &Value) -> Result<Value, String> {
    let started = Instant::now();
    let jar = jar
        .canonicalize()
        .map_err(|e| format!("jar not found: {e}"))?;
    let data = std::fs::read(&jar).map_err(|e| format!("cannot read jar: {e}"))?;
    let size = data.len() as u64;
    let sha = sha256_bytes(&data);
    let archive = Archive::open(data)?;
    let runtime = runtime_major();
    let runtime_release = runtime - 44;
    let mut duplicate_entries: Vec<String> = Vec::new();
    let mut unsafe_entries: Vec<String> = Vec::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut groups: HashMap<String, Vec<(usize, String, Option<u32>)>> = HashMap::new();
    let mut group_order: Vec<String> = Vec::new();
    for (idx, entry) in archive.entries.iter().enumerate() {
        if entry.is_dir {
            continue;
        }
        let norm = normalize_entry_name(&entry.name);
        if seen_names.contains(&norm) && !duplicate_entries.contains(&norm) {
            duplicate_entries.push(norm.clone());
        }
        seen_names.insert(norm.clone());
        if is_unsafe_name(&entry.name) && !unsafe_entries.contains(&norm) {
            unsafe_entries.push(norm.clone());
        }
        if !norm.ends_with(".class") || norm.ends_with('/') {
            continue;
        }
        let (base, version) = match multi_release_parts(&norm) {
            Some((value, inner)) => (inner, Some(value)),
            None => (norm.clone(), None),
        };
        if !groups.contains_key(&base) {
            group_order.push(base.clone());
        }
        groups.entry(base).or_default().push((idx, norm, version));
    }
    let mut selected: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut mr_selected: Vec<Value> = Vec::new();
    let mut mr_skipped: Vec<Value> = Vec::new();
    let mut module_info_entries: Vec<String> = Vec::new();
    for base in &group_order {
        let mut base_entry: Option<(usize, String)> = None;
        let mut best: Option<(u32, usize, String)> = None;
        if let Some(members) = groups.get(base) {
            for (idx, norm, version) in members {
                match version {
                    None => {
                        if base_entry.is_none() {
                            base_entry = Some((*idx, norm.clone()));
                        }
                    }
                    Some(value) => {
                        if *value <= runtime_release {
                            let take = match &best {
                                None => true,
                                Some((best_version, _, _)) => value > best_version,
                            };
                            if take {
                                best = Some((*value, *idx, norm.clone()));
                            }
                        } else {
                            mr_skipped.push(json!({
                                "entry": norm,
                                "base": base,
                                "version": value,
                                "runtime_major": runtime
                            }));
                        }
                    }
                }
            }
        }
        let winner = match (best, base_entry) {
            (Some((value, idx, norm)), _) => {
                mr_selected.push(json!({
                    "entry": norm,
                    "base": base,
                    "version": value,
                    "runtime_major": runtime
                }));
                Some((idx, norm))
            }
            (None, Some(pair)) => Some(pair),
            (None, None) => None,
        };
        if let Some((idx, norm)) = winner {
            selected.insert(idx);
            if norm.rsplit('/').next() == Some("module-info.class")
                && !module_info_entries.contains(&norm)
            {
                module_info_entries.push(norm);
            }
        }
    }

    let mut encrypted: Vec<Value> = Vec::new();
    let mut nested: Vec<Value> = Vec::new();
    let mut parse_errors: Vec<Value> = Vec::new();
    let mut classes: Vec<ClassInfo> = Vec::new();
    let mut class_index: HashMap<String, usize> = HashMap::new();
    let mut version_hist: HashMap<String, usize> = HashMap::new();
    let mut package_hist: HashMap<String, usize> = HashMap::new();
    let mut super_hist: HashMap<String, usize> = HashMap::new();
    let mut attr_hist: HashMap<String, usize> = HashMap::new();
    let mut source_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut string_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut string_parts: Vec<String> = Vec::new();
    let mut name_parts: Vec<String> = Vec::new();
    let mut attr_parts: Vec<String> = Vec::new();
    let mut native_classes: Vec<String> = Vec::new();
    let mut resource_count = 0usize;
    let mut manifest_entry: Option<Vec<u8>> = None;
    let mut multi_release_classes = 0usize;
    // Audit XT-12: aggregate decompression budget across the whole scan.
    let mut total_decompressed: u64 = 0;

    for (idx, entry) in archive.entries.iter().enumerate() {
        let norm_name = normalize_entry_name(&entry.name);
        let name = &norm_name;
        if entry.is_dir {
            continue;
        }
        if name.ends_with(".class") && multi_release_parts(name).is_some() {
            multi_release_classes += 1;
        }
        if name == "META-INF/MANIFEST.MF" {
            if let Ok(raw) = archive.read(entry) {
                manifest_entry = Some(raw);
            }
        }
        let lower = name.to_ascii_lowercase();
        if !name.starts_with("META-INF/")
            && (lower.ends_with(".jar")
                || lower.ends_with(".zip")
                || lower.ends_with(".war")
                || lower.ends_with(".ear"))
        {
            nested.push(json!({"entry": name, "bytes": entry.uncompressed_size}));
            continue;
        }
        if !name.ends_with(".class") {
            resource_count += 1;
            continue;
        }
        if !selected.contains(&idx) {
            continue;
        }
        if entry.flags & 0x1 != 0 {
            encrypted.push(json!({
                "entry": name,
                "bytes": entry.uncompressed_size,
                "head": "",
                "encrypted": true
            }));
            continue;
        }
        if total_decompressed.saturating_add(entry.uncompressed_size) > crate::zip::MAX_TOTAL_BYTES
        {
            parse_errors
                .push(json!({"entry": name, "error": "archive decompression budget exceeded"}));
            continue;
        }
        let bytes = match archive.read(entry) {
            Ok(b) => b,
            Err(e) => {
                parse_errors.push(json!({"entry": name, "error": format!("read error: {e}")}));
                continue;
            }
        };
        total_decompressed = total_decompressed.saturating_add(bytes.len() as u64);
        if bytes.len() < 4 || bytes[..4] != MARKER_MAGIC {
            let head: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02x}")).collect();
            encrypted.push(json!({
                "entry": name,
                "bytes": entry.uncompressed_size,
                "head": head.join("")
            }));
            continue;
        }
        let parsed = match parse_class(&bytes) {
            Ok(c) => c,
            Err(e) => {
                parse_errors.push(json!({"entry": name, "error": e}));
                continue;
            }
        };
        inc(&mut version_hist, &parsed.major.to_string());
        let package = parsed.package();
        inc(&mut package_hist, &package);
        inc(
            &mut super_hist,
            parsed.super_name.as_deref().unwrap_or("<none>"),
        );
        for attr in &parsed.attrs {
            inc(&mut attr_hist, attr);
            attr_parts.push(attr.clone());
        }
        if let Some(sf) = &parsed.source_file {
            source_files.insert(sf.clone());
        }
        if parsed.methods.iter().any(|(_, _, a)| a & ACC_NATIVE != 0) {
            native_classes.push(parsed.name.clone());
        }
        for value in parsed.strings.iter().chain(parsed.utf8.iter()) {
            if string_set.len() >= MAX_GLOBAL_TOKENS {
                break;
            }
            if string_set.insert(value.clone()) {
                string_parts.push(value.clone());
            }
        }
        name_parts.push(parsed.name.clone());
        if let Some(&idx) = class_index.get(&parsed.name) {
            classes[idx] = parsed;
        } else {
            class_index.insert(parsed.name.clone(), classes.len());
            classes.push(parsed);
        }
    }

    let manifest_pairs = parse_manifest(&[(
        "META-INF/MANIFEST.MF".to_string(),
        manifest_entry.unwrap_or_default(),
    )]);
    let manifest_blob = manifest_pairs
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut manifest_obj = Map::new();
    for (k, v) in &manifest_pairs {
        manifest_obj.insert(k.clone(), json!(v));
    }

    let names: Vec<String> = classes.iter().map(|c| c.name.clone()).collect();
    let name_blob = name_parts.join("\n");
    let string_blob = string_parts.join("\n");
    let attr_blob = attr_parts.join("\n");
    let attr_set: std::collections::HashSet<String> = attr_hist.keys().cloned().collect();
    let struct_map = structure(&classes.iter().collect::<Vec<_>>());

    let mut signals: Vec<Value> = Vec::new();
    let ctx = EvidenceCtx {
        string_blob: &string_blob,
        string_set: &string_set,
        name_blob: &name_blob,
        names: &names,
        attr_blob: &attr_blob,
        attr_set: &attr_set,
        manifest_blob: &manifest_blob,
        structure: &struct_map,
    };
    if let Some(rule_list) = rules.get("rules").and_then(Value::as_array) {
        for rule in rule_list {
            let evidence = rule
                .get("evidence")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut hits: Vec<Value> = evidence
                .iter()
                .filter_map(|e| match_evidence(e, &ctx))
                .collect();
            let mode = rule.get("mode").and_then(Value::as_str).unwrap_or("any");
            if mode == "all" && hits.len() < evidence.len() {
                hits.clear();
            }
            if hits.is_empty() {
                continue;
            }
            let weight = rule.get("weight").and_then(Value::as_i64).unwrap_or(50);
            let mut confidence = round_to((weight as f64 / 100.0).min(0.99), 2);
            if mode == "all" && !evidence.is_empty() {
                let coverage = hits.len() as f64 / evidence.len() as f64;
                confidence = round_to((confidence * (0.55 + 0.45 * coverage)).min(0.99), 2);
            }
            signals.push(json!({
                "id": rule.get("id").and_then(Value::as_str).unwrap_or("unknown"),
                "label": rule.get("label").and_then(Value::as_str)
                    .unwrap_or(rule.get("id").and_then(Value::as_str).unwrap_or("unknown")),
                "weight": weight,
                "confidence": confidence,
                "mode": mode,
                "source": rule.get("source").and_then(Value::as_str).unwrap_or(""),
                "evidence": hits
            }));
        }
    }
    signals.sort_by(|a, b| {
        let wa = a["weight"].as_i64().unwrap_or(0);
        let wb = b["weight"].as_i64().unwrap_or(0);
        wb.cmp(&wa).then_with(|| {
            a["id"]
                .as_str()
                .unwrap_or("")
                .cmp(b["id"].as_str().unwrap_or(""))
        })
    });

    // Classloader chain: direct or transitive subclasses of java/lang/ClassLoader.
    let mut loaders: Vec<String> = Vec::new();
    let mut loader_named: Vec<String> = Vec::new();
    for c in &classes {
        let simple = c.simple_name();
        if simple.contains("Loader") || simple.contains("ClassLoader") {
            loader_named.push(c.name.clone());
        }
        let mut cursor = c.super_name.clone();
        let mut hops = 0;
        while let Some(parent_name) = cursor {
            if hops >= 32 {
                break;
            }
            if parent_name == "java/lang/ClassLoader" {
                loaders.push(c.name.clone());
                break;
            }
            match class_index
                .get(&parent_name)
                .and_then(|idx| classes.get(*idx))
            {
                Some(parent) => cursor = parent.super_name.clone(),
                None => break,
            }
            hops += 1;
        }
    }

    // Name shape.
    let mut single = 0usize;
    let mut short = 0usize;
    let mut numeric = 0usize;
    for full in &names {
        let simple = full.rsplit('/').next().unwrap_or(full);
        let base = simple.split('$').next().unwrap_or(simple);
        let len = base.chars().count();
        if len == 1 {
            single += 1;
        }
        if len <= 2 && base.chars().all(|ch| ch.is_alphanumeric()) {
            short += 1;
        }
        let segments: Vec<&str> = full.split('/').collect();
        if segments.len() > 1
            && segments[..segments.len() - 1]
                .iter()
                .any(|seg| !seg.is_empty() && seg.chars().all(|ch| ch.is_ascii_digit()))
        {
            numeric += 1;
        }
    }
    let total_classes = names.len();
    let total_f = total_classes.max(1) as f64;
    let shape = json!({
        "single_char": single,
        "short_alnum": short,
        "numeric_package": numeric,
        "single_char_ratio": round_to(single as f64 / total_f, 3),
        "short_alnum_ratio": round_to(short as f64 / total_f, 3)
    });

    let mut tags: Vec<Value> = Vec::new();
    let mut tag = |id: &str, label: &str, detail: Value, severity: &str| {
        tags.push(json!({"id": id, "label": label, "detail": detail, "severity": severity}));
    };
    if !encrypted.is_empty() {
        tag(
            "encrypted-class-entries",
            "class entries are not class files",
            json!(encrypted.len()),
            "high",
        );
    }
    if !nested.is_empty() {
        tag(
            "nested-archive",
            "archive carries nested archives",
            json!(nested.len()),
            "high",
        );
    }
    if !loaders.is_empty() {
        tag(
            "custom-classloader",
            "classes extend java.lang.ClassLoader",
            json!(loaders.iter().take(10).collect::<Vec<_>>()),
            "high",
        );
    } else if !loader_named.is_empty() {
        tag(
            "loader-named",
            "classes named for loading",
            json!(loader_named.iter().take(10).collect::<Vec<_>>()),
            "medium",
        );
    }
    if !native_classes.is_empty() {
        tag(
            "native-methods",
            "classes declare native methods",
            json!(native_classes.len()),
            "medium",
        );
    }
    if numeric > 0 {
        tag(
            "numeric-rename",
            "package segments are numeric",
            json!(numeric),
            "medium",
        );
    }
    let short_ratio = round_to(short as f64 / total_f, 3);
    if total_classes > 0 && short_ratio >= 0.7 {
        tag(
            "short-name-rename",
            "most class names are one or two characters",
            json!(short_ratio),
            "medium",
        );
    }
    let root_classes = *package_hist.get("").unwrap_or(&0);
    if total_classes > 0 && (root_classes as f64) / (total_classes as f64) >= 0.5 {
        tag(
            "root-package-dump",
            "most classes sit in the default package",
            json!(root_classes),
            "medium",
        );
    }
    if total_classes >= 100 && source_files.len() <= 2 {
        let mut sf: Vec<&String> = source_files.iter().collect();
        sf.sort();
        sf.truncate(4);
        tag(
            "debug-stripped",
            "source file names removed or flattened",
            json!(sf),
            "low",
        );
    }
    let strong: Vec<&Value> = signals
        .iter()
        .filter(|s| s["weight"].as_i64().unwrap_or(0) >= 80)
        .collect();
    if strong.len() >= 2 {
        let ids: Vec<&Value> = strong.iter().map(|s| &s["id"]).collect();
        tag(
            "stacked-obfuscation",
            "more than one strong marker present",
            json!(ids),
            "high",
        );
    }
    let recovery: Vec<&String> = archive
        .entries
        .iter()
        .map(|e| &e.name)
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            l.contains("recovery") || l.contains("cracked")
        })
        .take(8)
        .collect();
    if !recovery.is_empty() {
        tag(
            "prior-patch-artifacts",
            "archive already carries patched or recovery entries",
            json!(recovery),
            "info",
        );
    }
    let csr = struct_map["class_synthetic_ratio"].as_f64().unwrap_or(0.0);
    let msr = struct_map["method_synthetic_ratio"].as_f64().unwrap_or(0.0);
    if csr >= 0.8 && msr >= 0.6 {
        tag(
            "synthetic-classes",
            "most classes and methods carry ACC_SYNTHETIC",
            json!({"class_ratio": csr, "method_ratio": msr}),
            "medium",
        );
    }

    let (family, family_label, confidence): (String, String, f64) =
        if let Some(primary) = signals.first() {
            (
                primary["id"].as_str().unwrap_or("unknown").to_string(),
                primary["label"].as_str().unwrap_or("").to_string(),
                primary["confidence"].as_f64().unwrap_or(0.0),
            )
        } else if !encrypted.is_empty() {
            (
                "encrypted-loader".into(),
                "encrypted class entries".into(),
                0.55,
            )
        } else if !loaders.is_empty() {
            ("custom-loader".into(), "custom class loader".into(), 0.45)
        } else if total_classes > 0 && short_ratio >= 0.7 {
            (
                "renamed".into(),
                "name-obfuscated, family unknown".into(),
                0.35,
            )
        } else {
            ("unmarked".into(), "no marker found".into(), 0.2)
        };
    let markers: Vec<&str> = signals
        .iter()
        .map(|s| s["id"].as_str().unwrap_or(""))
        .collect();

    let mut version_pairs: Vec<(i64, usize)> = version_hist
        .iter()
        .map(|(k, v)| (k.parse::<i64>().unwrap_or(0), *v))
        .collect();
    version_pairs.sort_by_key(|(k, _)| *k);
    let newest_major = version_pairs.last().map(|(k, _)| *k as u16);
    let mut version_obj = Map::new();
    for (k, v) in &version_pairs {
        version_obj.insert(k.to_string(), json!(v));
    }

    let mut top_packages: Vec<(&String, &usize)> = package_hist.iter().collect();
    top_packages.truncate(package_hist.len());

    let elapsed = started.elapsed().as_secs_f64();
    Ok(json!({
        "stage": "fingerprint",
        "jar": jar.to_string_lossy(),
        "engine": "rust",
        "sha256": sha,
        "size": size,
        "size_human": human_bytes(size),
        "seconds": round_to(elapsed, 3),
        "structure": struct_map,
        "archive": {
            "entries": archive.entries.len(),
            "classes": total_classes,
            "resources": resource_count,
            "multi_release_classes": multi_release_classes,
            "multi_release_selected": mr_selected,
            "multi_release_skipped": mr_skipped,
            "runtime_major": runtime,
            "duplicate_entries": duplicate_entries,
            "unsafe_entries": unsafe_entries,
            "module_info_entries": module_info_entries,
            "nested_archives": nested,
            "encrypted_entries": encrypted.iter().take(50).collect::<Vec<_>>(),
            "encrypted_entry_count": encrypted.len(),
            "manifest": manifest_obj
        },
        "class_version": {
            "histogram": version_obj,
            "newest_major": newest_major,
            "newest_jdk": major_to_jdk(newest_major)
        },
        "names": {
            "shape": shape,
            "top_packages": top_counts(top_packages, 15),
            "package_count": package_hist.len()
        },
        "hierarchy": {
            "top_superclasses": top_counts(super_hist.iter(), 10),
            "classloaders": loaders.iter().take(20).collect::<Vec<_>>(),
            "classloader_named": loader_named.iter().take(20).collect::<Vec<_>>(),
            "native_classes": native_classes.iter().take(20).collect::<Vec<_>>()
        },
        "attributes": top_counts(attr_hist.iter(), 12),
        "signals": signals,
        "tags": tags,
        "verdict": {
            "family": family,
            "label": family_label,
            "confidence": confidence,
            "markers": markers
        },
        "errors": parse_errors.iter().take(50).collect::<Vec<_>>(),
        "error_count": parse_errors.len()
    }))
}
