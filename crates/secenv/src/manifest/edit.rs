//! Source-preserving edits to literal fields. The HOCON parser, not the span
//! finder, decides whether the result has exactly the intended meaning.

use {
    super::{node::Node, Manifest, Variable},
    crate::auth::change::Change,
    anyhow::{Context, Result},
    hocon::Hocon,
    regex::Regex,
    std::{collections::HashMap, ops::Range},
    zeroize::Zeroizing,
};

struct Edit {
    span: Range<usize>,
    text: String,
}

/// An opening brace of the selected profile or its auth object.
struct Object {
    start: usize,
    empty: bool,
}

impl Object {
    fn insert(&self, field: String) -> Edit {
        let separator = if self.empty { "" } else { "," };
        Edit {
            span: self.start..self.start,
            text: format!("\n  {field}{separator}\n"),
        }
    }
}

#[derive(Default)]
struct Fields {
    profile: Option<Object>,
    auth: Option<Object>,
    password: Option<(Range<usize>, Range<usize>)>,
    values: HashMap<String, Range<usize>>,
    root: Option<Object>,
}

impl Fields {
    const AMBIGUOUS: &'static str =
        "Cannot safely edit this profile. Use unique, literal password and sealed value fields";

    /// Skip comments, substitutions and quoted contents. Only object keys and
    /// assignment boundaries matter here. Arrays never contain profile fields.
    fn locate(text: &str, profile: &str) -> Result<Self> {
        let lexer = Regex::new(
            r#"(?s)\x22{3}.*?\x22{3}|\x22(?:\\.|[^\x22\\])*\x22|\$\{[^}]*\}|//[^\n]*|\#[^\n]*|[^\s\x22{}\[\]:=,/#]+|\S"#,
        )?;
        let tokens: Vec<_> = lexer
            .find_iter(text)
            .filter(|token| !token.as_str().starts_with(['#', '/']))
            .collect();
        let mut fields = Self::default();
        let mut path = Vec::new();
        let mut parents = Vec::new();
        let mut arrays = 0usize;
        for (i, token) in tokens.iter().enumerate() {
            let word = token.as_str();
            match word {
                | "[" => {
                    arrays += 1;
                    continue;
                },
                | "]" => {
                    arrays = arrays.checked_sub(1).context(Self::AMBIGUOUS)?;
                    continue;
                },
                | _ if arrays > 0 => continue,
                | "}" => {
                    path.truncate(parents.pop().context(Self::AMBIGUOUS)?);
                    continue;
                },
                | "{" | ":" | "=" => {},
                | _ => continue,
            }
            let base = path.len();
            let mut key_index = i.checked_sub(1);
            if word == "{" && key_index.is_some_and(|k| matches!(tokens[k].as_str(), ":" | "=")) {
                key_index = i.checked_sub(2);
            }
            if let Some(index) = key_index {
                let key = tokens[index].as_str();
                if key.starts_with('"') {
                    path.push(key.trim_matches('"'));
                } else {
                    path.extend(key.split('.'));
                }
            }
            let next = tokens.get(i + 1).context(Self::AMBIGUOUS)?;
            if word == "{" {
                parents.push(base);
                let object = Object {
                    start: token.end(),
                    empty: next.as_str() == "}",
                };
                match path.as_slice() {
                    | [] => fields.root = Some(object),
                    | ["profiles", name] if *name == profile => fields.profile = Some(object),
                    | ["profiles", name, "auth"] if *name == profile => fields.auth = Some(object),
                    | _ => {},
                }
                continue;
            }
            match path.as_slice() {
                | ["profiles", name, "auth", "password"] if *name == profile => {
                    let key = key_index.context(Self::AMBIGUOUS)?;
                    let mut removal = tokens[key].start()..next.end();
                    if let Some(comma) = tokens.get(i + 2).filter(|t| t.as_str() == ",") {
                        removal.end = comma.end();
                    } else if let Some(comma) = key.checked_sub(1).map(|k| tokens[k]).filter(|t| t.as_str() == ",") {
                        removal.start = comma.start();
                    }
                    // The HOCON reader accepts `{}` but can reject `{  }`.
                    // Clear the whitespace of a now-empty object, never comments.
                    if let (Some(open), Some(close)) = (key.checked_sub(1).map(|k| tokens[k]), tokens.get(i + 2)) {
                        if open.as_str() == "{"
                            && close.as_str() == "}"
                            && text[open.end()..removal.start].trim().is_empty()
                            && text[removal.end..close.start()].trim().is_empty()
                        {
                            removal = open.end()..close.start();
                        }
                    }
                    if fields.password.replace((next.range(), removal)).is_some() {
                        anyhow::bail!(Self::AMBIGUOUS);
                    }
                },
                | ["profiles", name, "env", "vars", variable, "sealed", "value"] if *name == profile => {
                    if fields.values.insert(variable.to_string(), next.range()).is_some() {
                        anyhow::bail!(Self::AMBIGUOUS);
                    }
                },
                | _ => {},
            }
            path.truncate(base);
        }
        Ok(fields)
    }

    fn password(&self, name: &str, text: &str, old: Option<&str>, new: Option<&str>) -> Result<Edit> {
        if let Some(old) = old {
            let (value, removal) = self.password.as_ref().context(Self::AMBIGUOUS)?;
            Self::check_literal(text, value, old)?;
            return Ok(match new {
                | Some(new) => Edit {
                    span: value.clone(),
                    text: serde_json::to_string(new)?,
                },
                | None => Edit {
                    span: removal.clone(),
                    text: String::new(),
                },
            });
        }
        let new = serde_json::to_string(new.context(Self::AMBIGUOUS)?)?;
        if let Some(auth) = &self.auth {
            return Ok(auth.insert(format!(r#""password": {new}"#)));
        }
        if let Some(profile) = &self.profile {
            return Ok(profile.insert(format!(r#""auth": {{ "password": {new} }}"#)));
        }
        // A HOCON profile may consist entirely of dotted assignments.
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            anyhow::bail!(Self::AMBIGUOUS);
        }
        let field = format!("profiles.{name}.auth.password = {new}");
        Ok(match &self.root {
            | Some(root) => root.insert(field),
            | None => Edit {
                span: text.len()..text.len(),
                text: format!("\n{field}\n"),
            },
        })
    }

    fn check_literal(text: &str, span: &Range<usize>, expected: &str) -> Result<()> {
        if serde_json::from_str::<String>(&text[span.clone()]).ok().as_deref() != Some(expected) {
            anyhow::bail!(Self::AMBIGUOUS);
        }
        Ok(())
    }

    fn member<'a>(mut node: &'a mut Hocon, path: &[&str]) -> Result<&'a mut Hocon> {
        for key in path {
            let Hocon::Hash(map) = node else {
                anyhow::bail!(Self::AMBIGUOUS)
            };
            node = map.get_mut(*key).context(Self::AMBIGUOUS)?;
        }
        Ok(node)
    }

    fn equivalent(left: &Hocon, right: &Hocon) -> bool {
        match (left, right) {
            | (Hocon::Hash(a), Hocon::Hash(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(key, value)| b.get(key).is_some_and(|other| Self::equivalent(value, other)))
            },
            | _ => left == right,
        }
    }
}

impl Manifest {
    pub(crate) fn edit_password(&self, text: &str, name: &str, change: &Change) -> Result<Zeroizing<String>> {
        let fields = Fields::locate(text, name)?;
        let mut expected = Node::parse(text).ok().context(Fields::AMBIGUOUS)?.into_value();
        let profile = Fields::member(&mut expected, &["profiles", name])?;
        let mut edits = Vec::new();
        for (key, variable) in &self.profile(name)?.env.vars {
            let Variable::Sealed(value) = variable else { continue };
            let Some(marker) = value
                .reprotect(change)
                .with_context(|| format!("Failed to update sealed variable '{key}'"))?
            else {
                continue;
            };
            let span = fields.values.get(key.as_str()).context(Fields::AMBIGUOUS)?;
            let Hocon::String(previous) = Fields::member(profile, &["env", "vars", key.as_str(), "sealed", "value"])?
            else {
                anyhow::bail!(Fields::AMBIGUOUS);
            };
            Fields::check_literal(text, span, previous)?;
            *previous = marker.to_string();
            edits.push(Edit {
                span: span.clone(),
                text: serde_json::to_string(previous)?,
            });
        }
        let Hocon::Hash(properties) = profile else {
            anyhow::bail!(Fields::AMBIGUOUS)
        };
        let auth = properties
            .entry("auth".to_owned())
            .or_insert_with(|| Hocon::Hash(Default::default()));
        let Hocon::Hash(auth) = auth else {
            anyhow::bail!(Fields::AMBIGUOUS)
        };
        let old = auth.remove("password").and_then(|v| v.as_string());
        edits.push(fields.password(name, text, old.as_deref(), change.verifier())?);
        if let Some(new) = change.verifier() {
            auth.insert("password".to_owned(), Hocon::String(new.to_owned()));
        } else if auth.is_empty() && fields.auth.is_none() {
            properties.remove("auth");
        }
        edits.sort_by_key(|edit| edit.span.start);
        let mut result = Zeroizing::new(String::with_capacity(
            text.len() + edits.iter().map(|e| e.text.len()).sum::<usize>(),
        ));
        let mut cursor = 0;
        for edit in edits {
            result.push_str(text.get(cursor..edit.span.start).context(Fields::AMBIGUOUS)?);
            result.push_str(&edit.text);
            cursor = edit.span.end;
        }
        result.push_str(&text[cursor..]);
        let actual = Node::parse(&result).ok().context(Fields::AMBIGUOUS)?.into_value();
        if !Fields::equivalent(&expected, &actual) {
            anyhow::bail!("Password edit affects other settings or profiles. Check shared HOCON substitutions");
        }
        Self::parse(&result, self.directory.clone())?;
        Ok(result)
    }
}
