//! Creation inputs: `TPMS_SENSITIVE_CREATE` and `TPM2B_TEMPLATE`.

use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::object::Public;
use crate::types::{Auth, SensitiveData, TemplateBytes};

/// New object's authValue and optional sealed data (`TPMS_SENSITIVE_CREATE`).
#[doc(alias = "TPMS_SENSITIVE_CREATE")]
#[doc(alias = "TPM2B_SENSITIVE_CREATE")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SensitiveCreate {
    user_auth: Auth,
    data: SensitiveData,
}

impl SensitiveCreate {
    /// Both fields.
    pub fn new(user_auth: Auth, data: SensitiveData) -> Self {
        Self { user_auth, data }
    }
    /// Only an authValue.
    pub fn with_auth(user_auth: Auth) -> Self {
        Self::new(user_auth, SensitiveData::default())
    }
    /// authValue of the new object.
    pub fn user_auth(&self) -> &Auth {
        &self.user_auth
    }
    /// Sealed data or key material.
    pub fn data(&self) -> &SensitiveData {
        &self.data
    }
}

impl Encode for SensitiveCreate {
    fn encode(&self, out: &mut Vec<u8>) {
        self.user_auth.encode(out);
        self.data.encode(out);
    }
}

impl Decode for SensitiveCreate {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            user_auth: Auth::decode(r)?,
            data: SensitiveData::decode(r)?,
        })
    }
}

/// CreateLoaded template: an ordinary public area or derivation bytes (`TPM2B_TEMPLATE`).
#[doc(alias = "TPM2B_TEMPLATE")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Template {
    /// Ordinary `TPMT_PUBLIC`.
    Public(Public),
    /// Marshaled derivation template (`TPMT_TEMPLATE` with `TPMS_DERIVE` unique).
    Derivation(TemplateBytes),
}

impl Encode for Template {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Public(p) => p.encode(out),
            Self::Derivation(b) => out.extend_from_slice(b.as_bytes()),
        }
    }
}

impl_marshal!(SensitiveCreate);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};
    use crate::types::object::PublicBuilder;
    use crate::types::Digest;

    #[test]
    fn sensitive_create_round_trip() {
        let s = SensitiveCreate::new(
            Auth::try_from(b"pw".to_vec()).unwrap(),
            SensitiveData::try_from(b"data".to_vec()).unwrap(),
        );
        let b = s.to_tpm_bytes();
        assert_eq!(b, [0, 2, b'p', b'w', 0, 4, b'd', b'a', b't', b'a']);
        assert_eq!(SensitiveCreate::from_tpm_bytes(&b).unwrap(), s);
        assert_eq!(s.user_auth().as_bytes(), b"pw");
        assert_eq!(s.data().as_bytes(), b"data");
        assert!(SensitiveCreate::with_auth(Auth::default())
            .data()
            .is_empty());
    }

    #[test]
    fn template_encodes_inner_form() {
        let p = PublicBuilder::sealed_data(Digest::default()).unwrap();
        let mut out = Vec::new();
        Template::Public(p.clone()).encode(&mut out);
        assert_eq!(out, p.to_tpm_bytes());
        let mut out = Vec::new();
        Template::Derivation(TemplateBytes::try_from(vec![1u8, 2]).unwrap()).encode(&mut out);
        assert_eq!(out, [1, 2]);
    }
}
