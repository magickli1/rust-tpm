//! Handle newtype macros and shared helpers.

pub(crate) fn handle_type(raw: u32) -> u8 {
    (raw >> 24) as u8
}

macro_rules! handle_newtype {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u32);

        impl $name {
            /// TPM handle value.
            pub const fn value(self) -> u32 {
                self.0
            }

            /// Construct from a TPM response handle value (no validation).
            #[allow(dead_code, reason = "not every handle kind is created from a response")]
            pub const fn from_tpm(raw: u32) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for u32 {
            fn from(h: $name) -> u32 {
                h.0
            }
        }

        impl ::std::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                write!(f, concat!(stringify!($name), "(0x{:08X})"), self.0)
            }
        }

        impl $crate::types::marshal::Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                self.0.encode(out);
            }
        }

        impl $crate::types::marshal::Decode for $name {
            fn decode(r: &mut $crate::types::marshal::Reader<'_>) -> $crate::types::error::Result<Self> {
                Ok(Self(r.u32()?))
            }
        }
    };
}

macro_rules! ranged {
    ($name:ident, $reason:literal, |$raw:ident| $ok:expr) => {
        impl $name {
            /// Range-checked constructor.
            pub fn new($raw: u32) -> $crate::types::error::Result<Self> {
                if $ok {
                    Ok(Self($raw))
                } else {
                    Err($crate::types::error::Error::invalid($reason))
                }
            }
        }

        impl TryFrom<u32> for $name {
            type Error = $crate::types::error::Error;
            fn try_from(raw: u32) -> $crate::types::error::Result<Self> {
                Self::new(raw)
            }
        }

        impl From<$name> for super::ObjectHandle {
            fn from(h: $name) -> Self {
                super::ObjectHandle::from_tpm(h.value())
            }
        }
    };
}
