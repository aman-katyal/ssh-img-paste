use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostEntry {
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
}

pub struct SshConfigCache {
    mtime: Option<SystemTime>,
    entries: Vec<SshHostEntry>,
}

impl SshConfigCache {
    pub fn new() -> Self {
        Self {
            mtime: None,
            entries: Vec::new(),
        }
    }

    pub fn get_entries(&mut self) -> Vec<SshHostEntry> {
        let Some(path) = ssh_config_path() else {
            return Vec::new();
        };

        let Ok(meta) = fs::metadata(&path) else {
            return Vec::new();
        };
        let modified = meta.modified().ok();
        if modified.is_some() && modified == self.mtime {
            return self.entries.clone();
        }

        if let Ok(content) = fs::read_to_string(&path) {
            let parsed = parse_ssh_config_str(&content);
            self.mtime = modified;
            self.entries = parsed;
        }
        self.entries.clone()
    }
}

fn ssh_config_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".ssh").join("config"))
}

pub fn parse_ssh_config_str(content: &str) -> Vec<SshHostEntry> {
    let mut result: Vec<SshHostEntry> = Vec::new();
    let mut current_group_indices: Vec<usize> = Vec::new();

    for raw_line in content.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let Some((key, value)) = split_directive(line) else {
            continue;
        };

        if key.eq_ignore_ascii_case("Host") {
            current_group_indices.clear();
            for pat in value.split_whitespace() {
                if pat.starts_with('!') || pat.contains('*') || pat.contains('?') {
                    continue;
                }
                let idx = result.len();
                result.push(SshHostEntry {
                    alias: pat.to_string(),
                    hostname: pat.to_string(),
                    user: None,
                });
                current_group_indices.push(idx);
            }
        } else if key.eq_ignore_ascii_case("Match") {
            current_group_indices.clear();
        } else if key.eq_ignore_ascii_case("HostName") {
            for &idx in &current_group_indices {
                result[idx].hostname = value.to_string();
            }
        } else if key.eq_ignore_ascii_case("User") {
            for &idx in &current_group_indices {
                result[idx].user = Some(value.to_string());
            }
        }
    }

    result
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let sep = line.find(|c: char| c.is_whitespace() || c == '=')?;
    if sep == 0 {
        return None;
    }
    let key = line[..sep].trim();
    let mut rest = line[sep..].trim();
    if let Some(stripped) = rest.strip_prefix('=') {
        rest = stripped.trim();
    }
    if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
        rest = &rest[1..rest.len() - 1];
    }
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_config() {
        let cfg = "\
# sample config
Host devbox
  HostName devbox.example.com
  User alice

Host jumpbox
  HostName jump.example.com
  User alice

Host *
  ServerAliveInterval 60
";
        let entries = parse_ssh_config_str(cfg);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].alias, "devbox");
        assert_eq!(entries[0].hostname, "devbox.example.com");
        assert_eq!(entries[0].user.as_deref(), Some("alice"));
    }
}
