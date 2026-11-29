//! Static text resources and skills (MCP Skills extension, SEP-2640,
//! `io.modelcontextprotocol/skills`). Both are read-only content an app ships
//! with its binary, served to every authenticated principal: put nothing
//! tenant-specific or secret here.

use std::path::Path;

use rmcp::model::{
    Resource, SKILL_MD, Skill as McpSkill, SkillFrontmatter, SkillResource, SkillResources,
};

use crate::RegistrationError;

/// A text resource served by `resources/list` and `resources/read`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextResource {
    pub uri: String,
    pub name: String,
    pub mime_type: String,
    pub text: String,
}

impl TextResource {
    pub fn new(
        uri: impl Into<String>,
        name: impl Into<String>,
        mime_type: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            uri: uri.into(),
            name: name.into(),
            mime_type: mime_type.into(),
            text: text.into(),
        }
    }

    pub(crate) fn listing(&self) -> Resource {
        Resource::new(self.uri.clone(), self.name.clone())
            .with_mime_type(self.mime_type.clone())
            .with_size(self.text.len() as u64)
    }
}

/// A skill: a `SKILL.md` with YAML frontmatter (`name`, `description`) and
/// optional further files, served at `skill://<name>/<path>`.
#[derive(Clone, Debug)]
pub struct Skill {
    name: String,
    description: String,
    /// `(path relative to the skill root, text)`, `SKILL.md` first.
    files: Vec<(String, String)>,
}

impl Skill {
    /// A skill from its files, e.g. embedded with `include_str!`. Paths are
    /// relative to the skill root (`SKILL.md`, `roles/research.md`).
    pub fn from_files<P: Into<String>, T: Into<String>>(
        files: impl IntoIterator<Item = (P, T)>,
    ) -> Result<Self, RegistrationError> {
        let invalid = |why: &str| RegistrationError::InvalidSkill(why.to_owned());
        let mut files: Vec<(String, String)> = files
            .into_iter()
            .map(|(p, t)| (p.into(), t.into()))
            .collect();
        for (path, _) in &files {
            if path.is_empty()
                || path.starts_with('/')
                || path
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == ".." || s.starts_with('.'))
                || path.contains(['?', '#', '\\'])
            {
                return Err(invalid(
                    "skill file paths are relative, without '.', '..', hidden or empty segments",
                ));
            }
        }
        files.sort_by(|a, b| (a.0 != SKILL_MD, &a.0).cmp(&(b.0 != SKILL_MD, &b.0)));
        files.dedup_by(|a, b| a.0 == b.0);
        let skill_md = files
            .first()
            .filter(|(p, _)| p == SKILL_MD)
            .ok_or_else(|| invalid("a skill needs a SKILL.md"))?;
        let (name, description) = frontmatter(&skill_md.1)
            .ok_or_else(|| invalid("SKILL.md needs YAML frontmatter with name and description"))?;
        let skill = Self {
            name,
            description,
            files,
        };
        skill
            .manifest()
            .validate()
            .map_err(|e| RegistrationError::InvalidSkill(e.to_string()))?;
        Ok(skill)
    }

    /// Every file below `dir` (hidden entries skipped), read once. Blocking I/O:
    /// call at startup.
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, RegistrationError> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) -> std::io::Result<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    walk(root, &path, out)?;
                } else {
                    let rel = path.strip_prefix(root).expect("below the root");
                    let rel = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    out.push((rel, std::fs::read_to_string(&path)?));
                }
            }
            Ok(())
        }
        let dir = dir.as_ref();
        let mut files = Vec::new();
        walk(dir, dir, &mut files).map_err(|e| {
            RegistrationError::InvalidSkill(format!("cannot read {}: {e}", dir.display()))
        })?;
        Self::from_files(files)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    /// `skill://<name>/<path>`.
    pub fn uri(&self, path: &str) -> String {
        format!("skill://{}/{path}", self.name)
    }

    /// The text of one file, by its path relative to the skill root.
    pub fn file(&self, path: &str) -> Option<&str> {
        self.files
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, t)| t.as_str())
    }

    /// The `skills/list` / `skills/get` entry, with SHA-256 digests and sizes.
    pub fn manifest(&self) -> McpSkill {
        McpSkill::new(
            self.uri(SKILL_MD),
            SkillFrontmatter::new(self.name.clone(), self.description.clone()),
            SkillResources::Files(
                self.files
                    .iter()
                    .map(|(p, t)| SkillResource::from_bytes(self.uri(p), t.as_bytes()))
                    .collect(),
            ),
        )
    }

    pub(crate) fn resources(&self) -> impl Iterator<Item = TextResource> + '_ {
        self.files.iter().map(|(p, t)| {
            let mime = if p.ends_with(".md") {
                "text/markdown"
            } else {
                "text/plain"
            };
            TextResource::new(self.uri(p), format!("{}/{p}", self.name), mime, t.clone())
        })
    }
}

/// `(name, description)` from YAML frontmatter. Only single-line scalar
/// values (optionally quoted) are read; other keys are ignored.
pub fn frontmatter(markdown: &str) -> Option<(String, String)> {
    let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    let rest = markdown
        .strip_prefix("---\n")
        .or_else(|| markdown.strip_prefix("---\r\n"))?;
    let end = rest.lines().position(|l| l.trim_end() == "---")?;
    let field = |key: &str| {
        rest.lines().take(end).find_map(|l| {
            let value = l.strip_prefix(key)?.strip_prefix(':')?.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            (!value.is_empty()).then(|| value.to_owned())
        })
    };
    Some((field("name")?, field("description")?))
}

/// `markdown` without its frontmatter.
pub fn body(markdown: &str) -> &str {
    let Some(rest) = markdown.strip_prefix("---\n") else {
        return markdown;
    };
    match rest.find("\n---\n") {
        Some(end) => &rest[end + 5..],
        None => markdown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SKILL: &str =
        "---\nname: notes-helper\ndescription: \"How to use the notes tools.\"\n---\n\n# Notes\n";

    #[test]
    fn a_skill_needs_frontmatter_whose_name_is_its_uri_segment() {
        let skill = Skill::from_files([("SKILL.md", SKILL), ("ref/tips.md", "Tips")]).unwrap();
        assert_eq!(skill.name(), "notes-helper");
        assert_eq!(skill.description(), "How to use the notes tools.");
        let manifest = skill.manifest();
        assert_eq!(manifest.uri, "skill://notes-helper/SKILL.md");
        let SkillResources::Files(files) = &manifest.resources else {
            panic!("a manifest")
        };
        assert_eq!(files.len(), 2);
        assert!(files[0].digest.starts_with("sha256:"));
        assert_eq!(body(SKILL).trim(), "# Notes");
        for bad in [
            vec![("README.md", SKILL)],
            vec![("SKILL.md", "# no frontmatter")],
            vec![("SKILL.md", "---\nname: Notes Helper\ndescription: x\n---\n")],
            vec![("SKILL.md", SKILL), ("../escape.md", "x")],
            vec![("SKILL.md", SKILL), (".hidden", "x")],
        ] {
            assert!(Skill::from_files(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_skill_directory_is_read_without_hidden_entries() {
        let dir = std::env::temp_dir().join(format!("oxidt-agent-skill-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("ref")).unwrap();
        std::fs::write(dir.join("SKILL.md"), SKILL).unwrap();
        std::fs::write(dir.join("ref/tips.md"), "Tips").unwrap();
        std::fs::write(dir.join(".DS_Store"), "x").unwrap();
        let skill = Skill::from_dir(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(skill.file("ref/tips.md"), Some("Tips"));
        assert_eq!(skill.resources().count(), 2);
    }
}
