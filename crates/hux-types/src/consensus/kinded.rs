//! Kinded encodings: `kind: u8 ‖ payload`, the shape of every consensus type that is one of
//! several things (G6 · S5; moved here at G7 · S2 so [`super::Evidence`] shares it).
//!
//! Kind codes are explicit, never declaration order, so adding a kind later cannot move a byte of
//! an existing one (data-model §1 rules 6 and 8); `0` is never a kind. The decoder reads the kind
//! first and only then the payload its kind names, so kinds may carry payloads of any shape.
//!
//! The canonical codec writes a two-element tuple as its elements back to back, so
//! `kinded(kind, payload)` is the kind byte followed by the payload's own encoding. A payload that
//! is itself a tuple, `(a, b)`, is therefore `kind ‖ a ‖ b`: byte for byte what a struct
//! `{ kind, a, b }` encodes to, which is how a type written as such a struct can become kinded
//! without moving a byte (`Evidence` at G7 · S2).

use serde::{Deserialize, Serialize, Serializer, de, de::SeqAccess, ser::SerializeTuple};

/// Serialises `(kind, payload)` as a two-element tuple: the kind byte, then the payload.
pub(crate) fn kinded<S: Serializer, T: Serialize>(
    s: S,
    kind: u8,
    payload: &T,
) -> Result<S::Ok, S::Error> {
    let mut t = s.serialize_tuple(2)?;
    t.serialize_element(&kind)?;
    t.serialize_element(payload)?;
    t.end()
}

/// Reads the next element of a kinded tuple, or fails as a short one.
pub(crate) fn element<'de, A: SeqAccess<'de>, T: Deserialize<'de>>(
    seq: &mut A,
    at: usize,
) -> Result<T, A::Error> {
    seq.next_element()?
        .ok_or_else(|| de::Error::invalid_length(at, &"a kind and its payload"))
}

/// Implements `Deserialize` for a kinded type: `$body` reads the kind (bound to `$kind`) and
/// decodes the payload with `element(&mut $seq, 1)`, refusing an unknown kind by name.
///
/// Paths inside are absolute, so a module using the macro needs no imports for it beyond
/// `element`, which `$body` names.
macro_rules! kinded_deserialize {
    ($ty:ty, $what:literal, |$kind:ident, $seq:ident| $body:expr) => {
        impl<'de> ::serde::Deserialize<'de> for $ty {
            fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct KindVisitor;

                impl<'de> ::serde::de::Visitor<'de> for KindVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut ::std::fmt::Formatter) -> ::std::fmt::Result {
                        f.write_str(concat!("a ", $what, " kind and its payload"))
                    }

                    fn visit_seq<A: ::serde::de::SeqAccess<'de>>(
                        self,
                        mut $seq: A,
                    ) -> Result<$ty, A::Error> {
                        let $kind: u8 = $crate::consensus::kinded::element(&mut $seq, 0)?;
                        $body
                    }
                }

                d.deserialize_tuple(2, KindVisitor)
            }
        }
    };
}

pub(crate) use kinded_deserialize;
