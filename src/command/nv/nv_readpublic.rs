//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::NvIndexHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_NV_ReadPublic` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NvReadPublicResponse {
    /// Index public area.
    pub nv_public: NvPublic,
    /// Index Name.
    pub nv_name: Name,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_ReadPublic`. Returns [`NvReadPublicResponse`] and refreshes the cached Name of a tracked index.
    pub fn nv_read_public(&mut self, nv_index: NvIndexHandle) -> Result<NvReadPublicResponse> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_NV_READ_PUBLIC).handle(nv_index))?;
        let nv_public: NvPublic = rsp.read_sized()?;
        let nv_name: Name = rsp.read()?;
        rsp.finish()?;
        // A Name-hash failure must not be treated as a match.
        let computed = nv_public.name()?;
        rsp.ensure(
            nv_public.nv_index() == nv_index && computed == nv_name,
            "returned NV Name does not match the returned public area",
        )?;
        if let Some(e) = self.handles.get_mut(nv_index.value()) {
            e.name = Some(nv_name.clone());
            e.nv_public = Some(nv_public.clone());
        }
        Ok(NvReadPublicResponse { nv_public, nv_name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::tpmi::HashingAlgorithm;
    use crate::command::types::TPM_ST_NO_SESSIONS;
    use crate::types::marshal::{encode_sized, Encode};

    struct One {
        response: Vec<u8>,
    }

    impl Tcti for One {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            Ok(self.response.clone())
        }
    }

    fn response(public: &NvPublic, name: &Name) -> Vec<u8> {
        let mut body = Vec::new();
        encode_sized(public, &mut body);
        name.encode(&mut body);
        let size = (10 + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend(body);
        out
    }

    fn index_public(alg: HashingAlgorithm) -> (NvIndexHandle, NvPublic) {
        let index = NvIndexHandle::new(0x0150_0010).unwrap();
        let public = NvPublic::builder()
            .with_nv_index(index)
            .with_name_alg(alg)
            .with_data_size(8)
            .build()
            .unwrap();
        (index, public)
    }

    #[test]
    fn sha256_name_matches() {
        let (index, public) = index_public(HashingAlgorithm::Sha256);
        let name = public.name().unwrap();
        let mut ctx = Context::with_tcti(One {
            response: response(&public, &name),
        });
        let got = ctx.nv_read_public(index).unwrap();
        assert_eq!(got.nv_name, name);
    }

    #[test]
    fn uncomputable_name_is_rejected() {
        let (index, public) = index_public(HashingAlgorithm::Sha1);
        let mut ctx = Context::with_tcti(One {
            response: response(&public, &Name::from_handle(index.value())),
        });
        let err = ctx.nv_read_public(index).unwrap_err();
        assert!(err.to_string().contains("SHA-256/384/512"), "{err}");
    }

    #[test]
    fn mismatched_name_is_rejected() {
        let (index, public) = index_public(HashingAlgorithm::Sha256);
        let mut raw = public.name().unwrap().into_vec();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        let bad = Name::try_from(raw).unwrap();
        let mut ctx = Context::with_tcti(One {
            response: response(&public, &bad),
        });
        let err = ctx.nv_read_public(index).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }
}
