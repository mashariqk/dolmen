// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug)]
struct GuardError(String);
impl fmt::Display for GuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for GuardError {}

#[test]
fn architecture_and_supply_chain_guards_hold() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates = root.join("crates");
    if !crates.exists() {
        return Ok(());
    }
    let mut files = Vec::new();
    collect(&root, &mut files)?;
    let mut failures = Vec::new();
    let banned_ui = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "createContextualFragment",
        "document.write",
        "eval(",
        "new Function",
        "window.alert",
        "window.confirm",
        "window.prompt",
        "srcdoc",
        "http://",
        "https://",
    ];
    let banned_rust = [".unwrap(", ".expect(", "panic!("];
    let forbidden = ["#", "!["].concat() + "forbid(unsafe_code)]";
    let unsafe_keyword = String::from("un") + "safe ";
    for file in &files {
        if !matches!(
            file.extension().and_then(|extension| extension.to_str()),
            Some("rs" | "js" | "css" | "html" | "json" | "toml" | "md" | "yml" | "yaml")
        ) {
            continue;
        }
        let content = std::fs::read_to_string(file)?;
        let relative = file.strip_prefix(&root)?;
        if matches!(
            file.extension().and_then(|extension| extension.to_str()),
            Some("rs" | "js" | "css" | "html")
        ) && !content
            .lines()
            .take(8)
            .any(|line| line.contains("SPDX-License-Identifier:"))
        {
            failures.push(format!("{} lacks SPDX", relative.display()));
        }
        if relative.starts_with("apps/dolmen-desktop/ui") {
            for banned in banned_ui {
                if content.contains(banned) {
                    failures.push(format!("{} contains {banned}", relative.display()));
                }
            }
        }
        if file.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            let production = (relative
                .components()
                .any(|component| component.as_os_str() == "crates")
                || relative.starts_with("apps/dolmen-desktop/src-tauri"))
                && !relative
                    .components()
                    .any(|component| component.as_os_str() == "tests");
            let production_content = if production { content.as_str() } else { "" };
            for banned in banned_rust {
                if production_content.contains(banned) {
                    failures.push(format!("{} contains {banned}", relative.display()));
                }
            }
            if production
                && !relative.starts_with("crates/dolmen-memlock")
                && content.contains(&unsafe_keyword)
            {
                failures.push(format!("{} contains unsafe code", relative.display()));
            }
            if production
                && !relative.starts_with("crates/dolmen-memlock")
                && relative
                    .file_name()
                    .is_some_and(|name| name == "lib.rs" || name == "main.rs")
                && !content.contains(&forbidden)
            {
                failures.push(format!(
                    "{} lacks crate-level unsafe prohibition",
                    relative.display()
                ));
            }
        }
    }
    let memlock = std::fs::read_to_string(crates.join("dolmen-memlock/src/lib.rs"))?;
    let lines = memlock
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with("//"))
        .count();
    if lines > 150 {
        failures.push(format!("dolmen-memlock has {lines} non-comment lines"));
    }
    let cli = std::fs::read_to_string(crates.join("dolmen-cli/main.rs"))?;
    for flag in [
        String::from("--pass") + "word",
        String::from("--secret") + "-key",
    ] {
        if cli.contains(&flag) {
            failures.push(format!("CLI defines prohibited {flag}"));
        }
    }
    let html = std::fs::read_to_string(root.join("apps/dolmen-desktop/ui/index.html"))?;
    let mut ids = BTreeSet::new();
    for line in html.lines() {
        for part in line.split(" id=\"").skip(1) {
            if let Some(id) = part.split('"').next()
                && !ids.insert(id.to_owned())
            {
                failures.push(format!("duplicate HTML id {id}"));
            }
        }
    }
    let javascript = std::fs::read_to_string(root.join("apps/dolmen-desktop/ui/app.js"))?;
    let mut functions = BTreeSet::new();
    for line in javascript.lines() {
        let name = line
            .strip_prefix("async function ")
            .or_else(|| line.strip_prefix("function "));
        if let Some(name) = name.and_then(|name| name.split('(').next())
            && !functions.insert(name.trim().to_owned())
        {
            failures.push(format!("duplicate top-level function {name}"));
        }
    }
    let configuration =
        std::fs::read_to_string(root.join("apps/dolmen-desktop/src-tauri/tauri.conf.json"))?;
    if !configuration.contains("connect-src 'none'") {
        failures.push("desktop CSP permits connections".to_owned());
    }
    if !configuration.contains("\"contentProtected\": true") {
        failures.push("desktop content protection is disabled".to_owned());
    }
    if std::fs::metadata(root.join("AGENTS.md"))?.len() >= 12 * 1024 {
        failures.push("AGENTS.md exceeds 12 KiB".to_owned());
    }
    if !failures.is_empty() {
        return Err(Box::new(GuardError(failures.join("\n"))));
    }
    Ok(())
}

fn collect(directory: &Path, output: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    let mut entries = std::fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        if matches!(name.to_str(), Some("target" | "node_modules" | ".git")) {
            continue;
        }
        if path.is_dir() {
            collect(&path, output)?;
        } else {
            output.push(path);
        }
    }
    Ok(())
}
