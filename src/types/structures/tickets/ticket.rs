//! TPM tickets (`TPMT_TK_*`).

use crate::types::constants::{
    TPM_RH_NULL, TPM_ST_AUTH_SECRET, TPM_ST_AUTH_SIGNED, TPM_ST_CREATION, TPM_ST_HASHCHECK,
    TPM_ST_VERIFIED,
};
use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::Digest;

macro_rules! ticket {
    ($(#[$m:meta])* $name:ident, $spec:literal, [$($tag:ident),+]) => {
        $(#[$m])*
        #[doc(alias = $spec)]
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name {
            tag: u16,
            hierarchy: u32,
            digest: Digest,
        }

        impl $name {
            /// Structure tag.
            pub fn tag(&self) -> u16 {
                self.tag
            }
            /// Hierarchy handle the ticket was produced in.
            pub fn hierarchy(&self) -> u32 {
                self.hierarchy
            }
            /// Ticket HMAC.
            pub fn digest(&self) -> &Digest {
                &self.digest
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                self.tag.encode(out);
                self.hierarchy.encode(out);
                self.digest.encode(out);
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self> {
                let tag = r.u16()?;
                if ![$($tag),+].contains(&tag) {
                    return Err(Error::invalid(concat!($spec, " has wrong tag")));
                }
                Ok(Self {
                    tag,
                    hierarchy: r.u32()?,
                    digest: Digest::decode(r)?,
                })
            }
        }

        impl_marshal!($name);
    };
}

ticket!(
    /// Proof that the TPM created an object (`TPMT_TK_CREATION`).
    CreationTicket, "TPMT_TK_CREATION", [TPM_ST_CREATION]
);
ticket!(
    /// Proof of a TPM signature verification (`TPMT_TK_VERIFIED`).
    VerifiedTicket, "TPMT_TK_VERIFIED", [TPM_ST_VERIFIED]
);
ticket!(
    /// Proof that the TPM hashed the signed data (`TPMT_TK_HASHCHECK`).
    HashcheckTicket, "TPMT_TK_HASHCHECK", [TPM_ST_HASHCHECK]
);
ticket!(
    /// PolicySigned / PolicySecret authorization ticket (`TPMT_TK_AUTH`).
    AuthTicket, "TPMT_TK_AUTH", [TPM_ST_AUTH_SECRET, TPM_ST_AUTH_SIGNED]
);

impl HashcheckTicket {
    /// The NULL ticket (`TPM_RH_NULL`, empty digest) for unrestricted keys.
    pub fn null() -> Self {
        Self {
            tag: TPM_ST_HASHCHECK,
            hierarchy: TPM_RH_NULL,
            digest: Digest::default(),
        }
    }
}

impl VerifiedTicket {
    /// The NULL ticket (`TPM_RH_NULL`, empty digest), e.g. for PolicyAuthorize trials.
    pub fn null() -> Self {
        Self {
            tag: TPM_ST_VERIFIED,
            hierarchy: TPM_RH_NULL,
            digest: Digest::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};

    #[test]
    fn tickets_round_trip_and_check_tag() {
        let t = HashcheckTicket::null();
        let b = t.to_tpm_bytes();
        assert_eq!(b, [0x80, 0x24, 0x40, 0, 0, 7, 0, 0]);
        assert_eq!(HashcheckTicket::from_tpm_bytes(&b).unwrap(), t);
        assert!(VerifiedTicket::from_tpm_bytes(&b).is_err());
        let v = VerifiedTicket::null();
        assert_eq!(v.tag(), TPM_ST_VERIFIED);
        assert_eq!(v.hierarchy(), TPM_RH_NULL);
        assert!(v.digest().is_empty());
        let auth = [0x80, 0x25, 0x40, 0, 0, 1, 0, 1, 9];
        assert_eq!(
            AuthTicket::from_tpm_bytes(&auth)
                .unwrap()
                .digest()
                .as_bytes(),
            &[9]
        );
        let creation = [0x80, 0x21, 0x40, 0, 0, 1, 0, 0];
        assert!(CreationTicket::from_tpm_bytes(&creation).is_ok());
    }
}
