//! Column decoding helpers: text columns that become typed values (ids, the
//! issuer, enums) through `#[sqlx(try_from = "…")]`, and the constant-time
//! comparison used for secrets the store checks itself.

use sqlx::error::BoxDynError;
use sqlx::postgres::{PgTypeInfo, PgValueRef};
use sqlx::{Decode, Postgres, Type};
use weldid_core::Issuer;
use weldid_core::ids::{
    AuthRequestId, CodeId, FlowId, GrantId, KeyId, RefreshFamilyId, RefreshTokenId,
    RegisteredClientId, SessionId, SsoConnectionId, SsoDomainId, UserId,
};
use weldid_core::locale::Locale;

/// A non-null text column, before it becomes a typed value.
#[derive(Debug)]
pub(crate) struct Text(String);

/// A nullable text column, before it becomes a typed value.
#[derive(Debug)]
pub(crate) struct OptText(Option<String>);

impl Type<Postgres> for Text {
    fn type_info() -> PgTypeInfo {
        <String as Type<Postgres>>::type_info()
    }

    fn compatible(ty: &PgTypeInfo) -> bool {
        <String as Type<Postgres>>::compatible(ty)
    }
}

impl<'r> Decode<'r, Postgres> for Text {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        <String as Decode<'r, Postgres>>::decode(value).map(Text)
    }
}

impl Type<Postgres> for OptText {
    fn type_info() -> PgTypeInfo {
        <String as Type<Postgres>>::type_info()
    }

    fn compatible(ty: &PgTypeInfo) -> bool {
        <String as Type<Postgres>>::compatible(ty)
    }
}

impl<'r> Decode<'r, Postgres> for OptText {
    fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
        <Option<String> as Decode<'r, Postgres>>::decode(value).map(OptText)
    }
}

macro_rules! id_from_text {
    ($($id:ty),* $(,)?) => {$(
        impl From<Text> for $id {
            fn from(value: Text) -> Self {
                <$id>::from_db(value.0)
            }
        }

        impl From<OptText> for Option<$id> {
            fn from(value: OptText) -> Self {
                value.0.map(<$id>::from_db)
            }
        }
    )*};
}

id_from_text!(
    UserId,
    SessionId,
    AuthRequestId,
    FlowId,
    CodeId,
    RefreshTokenId,
    RefreshFamilyId,
    KeyId,
    RegisteredClientId,
    GrantId,
    SsoConnectionId,
    SsoDomainId
);

/// A value in a text column that the code doesn't know.
#[derive(Debug, thiserror::Error)]
#[error("unknown value in column")]
pub(crate) struct UnknownValue;

impl TryFrom<Text> for Issuer {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        Issuer::parse(&value.0).ok_or(UnknownValue)
    }
}

/// Locales are written only through [`Locale`]; anything else reads as
/// "no preference".
impl From<OptText> for Option<Locale> {
    fn from(value: OptText) -> Self {
        value.0.as_deref().and_then(Locale::parse_tag)
    }
}

impl Text {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Compares two secrets (hashes) without an early exit on the first
/// differing byte. The lengths are not secret: every hash the store
/// compares is a SHA-256.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_compares_whole_values() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"xbc"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }
}
