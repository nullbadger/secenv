//! Reads the parsed HOCON tree into the config types.
//!
//! The deserializer of the `hocon` crate picks an enum variant by the name of
//! the field that holds it, so `literal.literal` could not be read. The earlier
//! way around that ignored unknown keys and, of two variants in one entry, took
//! the first. This deserializer is strict instead:
//!
//! - A variant is an object with exactly one key.
//! - `deny_unknown_fields` works on every struct.
//! - An error names the path of the value.
//! - An error never repeats a value. A value in the wrong place is often the
//!   secret itself.

use {
    hocon::{Hocon, HoconLoader},
    serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor},
    std::fmt,
};

/// One value of the config tree.
pub(super) struct Node(Hocon);

impl Node {
    pub(super) fn into_value(self) -> Hocon {
        self.0
    }

    /// Parse `text`. The process environment is not consulted, and a file cannot
    /// include another one.
    pub(super) fn parse(text: &str) -> Result<Self, hocon::Error> {
        HoconLoader::new()
            .no_system()
            .strict()
            // The parser refuses a file whose last line holds only spaces.
            .load_str(text.trim_end())?
            .hocon()
            .map(Self)
    }

    /// True when this is an object with the member `key`.
    pub(super) fn has(&self, key: &str) -> bool {
        matches!(&self.0, Hocon::Hash(members) if members.contains_key(key))
    }

    fn kind(&self) -> &'static str {
        match self.0 {
            | Hocon::Boolean(_) => "a boolean",
            | Hocon::Integer(_) | Hocon::Real(_) => "a number",
            | Hocon::String(_) => "a string",
            | Hocon::Array(_) => "a list",
            | Hocon::Hash(_) => "an object",
            | Hocon::Null => "null",
            | Hocon::BadValue(_) => "an unresolved value",
        }
    }

    fn mismatch(&self, expected: &str) -> Error {
        Error::new(format!("expected {expected}, found {}", self.kind()))
    }
}

/// Why the config was refused, and where.
#[derive(Debug)]
pub(super) struct Error {
    /// From the innermost key outwards.
    path: Vec<String>,
    message: String,
}

impl Error {
    fn new(message: String) -> Self {
        Self {
            path: Vec::new(),
            message,
        }
    }

    fn at(mut self, segment: &str) -> Self {
        let plain = !segment.is_empty()
            && segment
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '[' | ']'));
        self.path.push(if plain {
            segment.to_string()
        } else {
            // A key comes from the file. Quoting keeps a dot or a control character
            // in it from being read as part of the path or by the terminal.
            format!("\"{}\"", segment.escape_default())
        });
        self
    }

    /// What was found instead, by kind only.
    fn found(unexpected: de::Unexpected<'_>) -> &'static str {
        match unexpected {
            | de::Unexpected::Bool(_) => "a boolean",
            | de::Unexpected::Unsigned(_) | de::Unexpected::Signed(_) | de::Unexpected::Float(_) => "a number",
            | de::Unexpected::Char(_) | de::Unexpected::Str(_) | de::Unexpected::Bytes(_) => "a string",
            | de::Unexpected::Unit | de::Unexpected::Option => "null",
            | de::Unexpected::Seq => "a list",
            | de::Unexpected::Map => "an object",
            | _ => "another kind of value",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            return formatter.write_str(&self.message);
        }
        let path: Vec<_> = self.path.iter().rev().map(String::as_str).collect();
        write!(formatter, "{}: {}", path.join("."), self.message)
    }
}

impl std::error::Error for Error {}

impl de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self::new(message.to_string())
    }

    fn invalid_type(unexpected: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!("expected {expected}, found {}", Self::found(unexpected)))
    }

    fn invalid_value(unexpected: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!(
            "expected {expected}, found {} that is not one",
            Self::found(unexpected)
        ))
    }
}

impl<'de> de::Deserializer<'de> for Node {
    type Error = Error;

    serde::forward_to_deserialize_any! {
        i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char bytes byte_buf unit_struct tuple_struct identifier
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::Boolean(value) => visitor.visit_bool(value),
            | Hocon::Integer(value) => visitor.visit_i64(value),
            | Hocon::Real(value) => visitor.visit_f64(value),
            | Hocon::String(value) => visitor.visit_string(value),
            | Hocon::Null => visitor.visit_unit(),
            | Hocon::Array(values) => visitor.visit_seq(Elements {
                values: values.into_iter(),
                index: 0,
            }),
            | Hocon::Hash(members) => visitor.visit_map(Members {
                entries: members.into_iter().collect::<Vec<_>>().into_iter(),
                pending: None,
            }),
            | Hocon::BadValue(_) => Err(Error::new("The value could not be resolved".to_owned())),
        }
    }

    /// HOCON also writes a boolean as `yes`, `no`, `on`, and `off`.
    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match &self.0 {
            | Hocon::Boolean(value) => visitor.visit_bool(*value),
            | Hocon::String(word) if matches!(word.as_str(), "yes" | "on" | "true") => visitor.visit_bool(true),
            | Hocon::String(word) if matches!(word.as_str(), "no" | "off" | "false") => visitor.visit_bool(false),
            | _ => Err(self.mismatch("true or false")),
        }
    }

    /// A number is not turned into text. The parser has already dropped digits
    /// from a value such as `10.10` by then.
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::String(value) => visitor.visit_string(value),
            | Hocon::Integer(_) | Hocon::Real(_) | Hocon::Boolean(_) => {
                Err(self.mismatch("a string (put the value in quotes)"))
            },
            | _ => Err(self.mismatch("a string")),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_string(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::Null => visitor.visit_none(),
            | _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::Null => visitor.visit_unit(),
            | _ => Err(self.mismatch("null")),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::Array(_) => self.deserialize_any(visitor),
            | _ => Err(self.mismatch("a list")),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            | Hocon::Hash(_) => self.deserialize_any(visitor),
            | _ => Err(self.mismatch("an object")),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_map(visitor)
    }

    /// A variant with content is an object with exactly that one key. A second
    /// key would be a second variant, and neither could be preferred.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let choice = variants
            .iter()
            .map(|variant| format!("`{variant}`"))
            .collect::<Vec<_>>()
            .join(", ");
        match self.0 {
            | Hocon::String(name) if variants.contains(&name.as_str()) => {
                visitor.visit_enum(IntoDeserializer::<Error>::into_deserializer(name))
            },
            | Hocon::Hash(members) => {
                let mut entries = members.into_iter();
                match (entries.next(), entries.next()) {
                    | (Some((key, value)), None) => visitor.visit_enum(Variant { key, value }),
                    | (None, _) => Err(Error::new(format!("expected one of {choice}, found an empty object"))),
                    | (Some((first, _)), Some((second, _))) => Err(Error::new(format!(
                        "expected exactly one of {choice}, found `{}` and `{}` together",
                        first.escape_default(),
                        second.escape_default()
                    ))),
                }
            },
            | _ => Err(self.mismatch(&format!("an object with one of {choice}"))),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

/// The members of an object, in the order of the file.
struct Members {
    entries: std::vec::IntoIter<(String, Hocon)>,
    pending: Option<(String, Hocon)>,
}

impl<'de> de::MapAccess<'de> for Members {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        let Some((key, value)) = self.entries.next() else {
            return Ok(None);
        };
        let parsed = seed
            .deserialize(Node(Hocon::String(key.clone())))
            .map_err(|error| error.at(&key))?;
        self.pending = Some((key, value));
        Ok(Some(parsed))
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, Error> {
        let (key, value) = self
            .pending
            .take()
            .ok_or_else(|| Error::new("a value was requested before its key".to_string()))?;
        seed.deserialize(Node(value)).map_err(|error| error.at(&key))
    }
}

/// The elements of a list.
struct Elements {
    values: std::vec::IntoIter<Hocon>,
    index: usize,
}

impl<'de> de::SeqAccess<'de> for Elements {
    type Error = Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>, Error> {
        let Some(value) = self.values.next() else {
            return Ok(None);
        };
        let index = self.index;
        self.index += 1;
        seed.deserialize(Node(value))
            .map(Some)
            .map_err(|error| error.at(&format!("[{index}]")))
    }
}

/// The one member of an object that stands for an enum variant.
struct Variant {
    key: String,
    value: Hocon,
}

impl<'de> de::EnumAccess<'de> for Variant {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self), Error> {
        let name = seed.deserialize(Node(Hocon::String(self.key.clone())))?;
        Ok((name, self))
    }
}

impl<'de> de::VariantAccess<'de> for Variant {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        match self.value {
            | Hocon::Null => Ok(()),
            | other => Err(Node(other).mismatch("no value").at(&self.key)),
        }
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Error> {
        seed.deserialize(Node(self.value)).map_err(|error| error.at(&self.key))
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_seq(Node(self.value), visitor).map_err(|error| error.at(&self.key))
    }

    fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_map(Node(self.value), visitor).map_err(|error| error.at(&self.key))
    }
}

#[cfg(test)]
mod tests {
    use {super::*, serde::Deserialize, std::collections::HashMap};

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    enum Shape {
        Literal(String),
        Pair { left: String, right: Option<u64> },
        Nested(Box<Shape>),
        Unit,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Holder {
        #[serde(default)]
        flag: bool,
        #[serde(default)]
        shapes: HashMap<String, Shape>,
        #[serde(default)]
        list: Vec<Shape>,
    }

    impl Holder {
        fn read(text: &str) -> Result<Self, String> {
            let node = Node::parse(text).map_err(|error| error.to_string())?;
            Self::deserialize(node).map_err(|error| error.to_string())
        }
    }

    #[test]
    fn a_variant_is_an_object_with_exactly_one_key() {
        let holder = Holder::read(
            r#"
            shapes.a.literal = "x"
            shapes.b.pair { left = "l", right = 2 }
            shapes.c.nested.literal = "y"
            shapes.d = unit
            "#,
        )
        .unwrap();
        assert_eq!(holder.shapes["a"], Shape::Literal("x".to_string()));
        assert_eq!(
            holder.shapes["b"],
            Shape::Pair {
                left: "l".to_string(),
                right: Some(2)
            }
        );
        // A variant named like the key that holds it is read as content, not as a name.
        assert_eq!(
            Holder::read(r#"shapes.literal.literal = "z""#).unwrap().shapes["literal"],
            Shape::Literal("z".to_string())
        );
        assert_eq!(
            holder.shapes["c"],
            Shape::Nested(Box::new(Shape::Literal("y".to_string())))
        );
        assert_eq!(holder.shapes["d"], Shape::Unit);

        let two = Holder::read(r#"shapes.a { literal = "x", pair { left = "l" } }"#).unwrap_err();
        assert_eq!(
            two,
            "shapes.a: expected exactly one of `literal`, `pair`, `nested`, `unit`, found `literal` and `pair` \
             together"
        );
        let none = Holder::read("shapes.a {}").unwrap_err();
        assert!(none.contains("found an empty object"), "{none}");
    }

    #[test]
    fn an_unknown_key_is_an_error_with_its_path() {
        let field = Holder::read("flags = true").unwrap_err();
        assert!(field.contains("unknown field `flags`"), "{field}");

        let variant = Holder::read(r#"shapes.a.litteral = "x""#).unwrap_err();
        assert!(variant.starts_with("shapes.a: unknown variant `litteral`"), "{variant}");

        let nested = Holder::read(r#"list = [ { literal = "x" }, { pair { left = "l", rihgt = 1 } } ]"#).unwrap_err();
        assert!(
            nested.starts_with("list.[1].pair.rihgt: unknown field `rihgt`"),
            "{nested}"
        );
    }

    /// Each of these puts a value where the config expects structure. The value
    /// is often the secret, written one level too high.
    #[test]
    fn a_misplaced_value_is_never_repeated_in_the_error() {
        for text in [
            r#"shapes.a = "hunter2-the-secret""#,
            r#"shapes.a.pair = "hunter2-the-secret""#,
            r#"shapes.a.nested = "hunter2-the-secret""#,
            r#"shapes = "hunter2-the-secret""#,
            r#"list = "hunter2-the-secret""#,
            r#"flag = "hunter2-the-secret""#,
            r#"shapes.a.pair { left = "l", right = "hunter2-the-secret" }"#,
            "shapes.a.literal = 20261211",
            "shapes.a.pair.left = 20261211",
        ] {
            let error = Holder::read(text).unwrap_err();
            assert!(
                !error.contains("hunter2") && !error.contains("20261211"),
                "{text}: {error}"
            );
            assert!(error.contains("expected"), "{text}: {error}");
        }
        assert_eq!(
            Holder::read(r#"shapes.a = "hunter2-the-secret""#).unwrap_err(),
            "shapes.a: expected an object with one of `literal`, `pair`, `nested`, `unit`, found a string"
        );
        assert_eq!(
            Holder::read("shapes.a.literal = 20261211").unwrap_err(),
            "shapes.a.literal: expected a string (put the value in quotes), found a number"
        );
    }

    #[test]
    fn hocon_booleans_are_accepted_and_other_words_are_not() {
        for (text, expected) in [
            ("flag = yes", true),
            ("flag = on", true),
            ("flag = off", false),
            ("flag = no", false),
        ] {
            assert_eq!(Holder::read(text).unwrap().flag, expected, "{text}");
        }
        assert_eq!(
            Holder::read("flag = maybe").unwrap_err(),
            "flag: expected true or false, found a string"
        );
    }

    #[test]
    fn a_key_with_a_dot_or_a_control_character_is_quoted_in_the_path() {
        let error = Holder::read("shapes { \"./app.json\\u001b[2K\" = 1 }").unwrap_err();
        assert!(
            error.starts_with("shapes.\"./app.json\\u{1b}[2K\": expected"),
            "{error:?}"
        );
    }

    #[test]
    fn a_substitution_refers_to_the_file_only() {
        let holder = Holder::read(
            r#"
            shared { literal = "x" }
            shapes.a = ${shared}
            "#,
        );
        // `shared` is not a field of the test type. The substitution itself resolves.
        assert!(holder.unwrap_err().contains("unknown field `shared`"));
        assert!(Node::parse("flag = ${HOME}").is_err());
        assert!(Node::parse("include \"other.conf\"").is_err());
    }

    #[test]
    fn a_last_line_of_spaces_is_not_an_error() {
        assert!(Holder::read("flag = true\n    ").unwrap().flag);
        assert!(Holder::read("\n  flag = true\n\n  \n").unwrap().flag);
    }
}
