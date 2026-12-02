//! Part 2 §5 Base Types — named scalars with co-located MU.
//!
//! Primitive `Encode`/`Decode` for Rust integers live in [`crate::types::marshal`]
//! (`integers`). This module wraps those codecs in Part 2 names
//! (`BYTE`, `UINT16`, …) so §5 types have the same type+MU co-location rule
//! as later chapters. `TPM_ALG_ID` and other §6/§9 selectors stay in
//! [`crate::types::constants`] / [`crate::types::interface_types`].

macro_rules! base_newtype {
    (
        $(#[$m:meta])*
        $name:ident($inner:ty)
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        pub struct $name($inner);

        impl $name {
            /// Wrap a raw value.
            pub const fn new(raw: $inner) -> Self {
                Self(raw)
            }

            /// Raw value.
            pub const fn value(self) -> $inner {
                self.0
            }
        }

        impl From<$inner> for $name {
            fn from(raw: $inner) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for $inner {
            fn from(v: $name) -> $inner {
                v.0
            }
        }

        impl $crate::types::marshal::Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                self.0.encode(out);
            }
        }

        impl $crate::types::marshal::Decode for $name {
            fn decode(r: &mut $crate::types::marshal::Reader<'_>) -> $crate::types::error::Result<Self> {
                Ok(Self(<$inner as $crate::types::marshal::Decode>::decode(r)?))
            }
        }

        $crate::types::marshal::impl_marshal!($name);
    };
}

// Part 2 §5 `BOOL`.
// Wire form is one octet `0`/`1` (same as `TPMI_YES_NO` / Rust `bool` codecs).

base_newtype!(
    /// Boolean scalar (`BOOL`).
    #[doc(alias = "BOOL")]
    Bool(bool)
);

// Part 2 §5 `BYTE` (typedef of `UINT8`).

base_newtype!(
    /// Single octet (`BYTE`).
    #[doc(alias = "BYTE")]
    Byte(u8)
);

// Part 2 §5 `UINT8`.

base_newtype!(
    /// Unsigned 8-bit integer (`UINT8`).
    #[doc(alias = "UINT8")]
    Uint8(u8)
);

// Part 2 §5 `UINT16`.

base_newtype!(
    /// Unsigned 16-bit integer (`UINT16`).
    #[doc(alias = "UINT16")]
    Uint16(u16)
);

// Part 2 §5 `UINT32`.

base_newtype!(
    /// Unsigned 32-bit integer (`UINT32`).
    #[doc(alias = "UINT32")]
    Uint32(u32)
);

// Part 2 §5 `UINT64`.

base_newtype!(
    /// Unsigned 64-bit integer (`UINT64`).
    #[doc(alias = "UINT64")]
    Uint64(u64)
);

// Part 2 §5 `INT8`.

base_newtype!(
    /// Signed 8-bit integer (`INT8`).
    #[doc(alias = "INT8")]
    Int8(i8)
);

// Part 2 §5 `INT16`.

base_newtype!(
    /// Signed 16-bit integer (`INT16`).
    #[doc(alias = "INT16")]
    Int16(i16)
);

// Part 2 §5 `INT32`.

base_newtype!(
    /// Signed 32-bit integer (`INT32`).
    #[doc(alias = "INT32")]
    Int32(i32)
);

// Part 2 §5 `INT64`.

base_newtype!(
    /// Signed 64-bit integer (`INT64`).
    #[doc(alias = "INT64")]
    Int64(i64)
);

#[cfg(test)]
mod tests {
    // Round-trip tests for §5 base newtypes (wire == primitive integer codecs).

    use super::*;
    use crate::types::marshal::{Decode, Encode, Reader};
    use crate::types::{from_tpm_bytes, to_tpm_bytes};

    #[test]
    fn uint16_matches_raw_u16_wire() {
        let named = Uint16::new(0x0102);
        let mut named_bytes = Vec::new();
        named.encode(&mut named_bytes);

        let mut raw_bytes = Vec::new();
        0x0102u16.encode(&mut raw_bytes);

        assert_eq!(named_bytes, raw_bytes);
        assert_eq!(named_bytes, [0x01, 0x02]);

        let mut r = Reader::new(&named_bytes);
        assert_eq!(Uint16::decode(&mut r).unwrap().value(), 0x0102);
        r.finish().unwrap();
    }

    #[test]
    fn all_base_types_round_trip_via_marshal() {
        assert_eq!(
            from_tpm_bytes::<Byte>(&to_tpm_bytes(&Byte::new(0xAB))).unwrap(),
            Byte::new(0xAB)
        );
        assert_eq!(
            from_tpm_bytes::<Uint8>(&to_tpm_bytes(&Uint8::new(7))).unwrap(),
            Uint8::new(7)
        );
        assert_eq!(
            from_tpm_bytes::<Uint16>(&to_tpm_bytes(&Uint16::new(0xABCD))).unwrap(),
            Uint16::new(0xABCD)
        );
        assert_eq!(
            from_tpm_bytes::<Uint32>(&to_tpm_bytes(&Uint32::new(0x0102_0304))).unwrap(),
            Uint32::new(0x0102_0304)
        );
        assert_eq!(
            from_tpm_bytes::<Uint64>(&to_tpm_bytes(&Uint64::new(0x0102_0304_0506_0708))).unwrap(),
            Uint64::new(0x0102_0304_0506_0708)
        );
        assert_eq!(
            from_tpm_bytes::<Int8>(&to_tpm_bytes(&Int8::new(-1))).unwrap(),
            Int8::new(-1)
        );
        assert_eq!(
            from_tpm_bytes::<Int16>(&to_tpm_bytes(&Int16::new(-2))).unwrap(),
            Int16::new(-2)
        );
        assert_eq!(
            from_tpm_bytes::<Int32>(&to_tpm_bytes(&Int32::new(-3))).unwrap(),
            Int32::new(-3)
        );
        assert_eq!(
            from_tpm_bytes::<Int64>(&to_tpm_bytes(&Int64::new(-4))).unwrap(),
            Int64::new(-4)
        );
        assert_eq!(
            from_tpm_bytes::<Bool>(&to_tpm_bytes(&Bool::new(true))).unwrap(),
            Bool::new(true)
        );
        assert_eq!(
            from_tpm_bytes::<Bool>(&to_tpm_bytes(&Bool::new(false))).unwrap(),
            Bool::new(false)
        );
    }

    #[test]
    fn bool_rejects_out_of_range() {
        assert!(from_tpm_bytes::<Bool>(&[2]).is_err());
    }

    #[test]
    fn byte_and_uint8_same_wire() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        Byte::new(0x5A).encode(&mut a);
        Uint8::new(0x5A).encode(&mut b);
        assert_eq!(a, b);
    }
}
