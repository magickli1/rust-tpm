//! Capability helpers built on [`Context::get_capability`].
use crate::command::context::Context;
use crate::command::error::{Error, Result};
use crate::tcti::Tcti;
use crate::types::constants::{
    TPM_CAP_HANDLES, TPM_PT_FAMILY_INDICATOR, TPM_PT_FAMILY_INDICATOR_VALUE, TPM_PT_MAX_DIGEST,
};
use crate::types::interface_types::CapabilityType;
use crate::types::CapabilityData;

const MAX_PAGES: usize = 64;
const PAGE_PROPERTY_COUNT: u32 = u16::MAX as u32;

/// Page through `TPM2_GetCapability` from `property` until `moreData` is clear.
///
/// Returns an error if a continuation is missing or the 64-page limit is reached
/// while the TPM still reports more data.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM.
/// use rust_tpm::abstraction::capability::get_capability_all;
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{CapabilityData, CapabilityType, StartupType};
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// // Enumerate the algorithms the TPM implements; paging is handled for you.
/// if let CapabilityData::Algorithms(algorithms) =
///     get_capability_all(&mut ctx, CapabilityType::Algorithms, 0)?
/// {
///     assert!(!algorithms.is_empty());
/// }
/// # Ok(())
/// # }
/// ```
pub fn get_capability_all<T: Tcti>(
    ctx: &mut Context<T>,
    capability: CapabilityType,
    property: u32,
) -> Result<CapabilityData> {
    let first = ctx.get_capability(capability, property, PAGE_PROPERTY_COUNT)?;
    expect_class(capability, &first.capability_data)?;
    let mut all = first.capability_data;
    let mut more_data = first.more_data;
    let mut pages = 1;
    while more_data {
        if pages >= MAX_PAGES {
            return Err(Error::invalid(
                "GetCapability paging stopped before moreData cleared",
            ));
        }
        let next = all.next_property().ok_or_else(|| {
            Error::invalid("GetCapability reported more data without a continuation")
        })?;
        let page = ctx.get_capability(capability, next, PAGE_PROPERTY_COUNT)?;
        expect_class(capability, &page.capability_data)?;
        if page.capability_data.is_empty() {
            return Err(Error::invalid(
                "GetCapability moreData set on an empty page",
            ));
        }
        all.extend(page.capability_data);
        more_data = page.more_data;
        pages += 1;
    }
    Ok(all)
}

fn expect_class(requested: CapabilityType, data: &CapabilityData) -> Result<()> {
    if data.matches_capability(requested as u32) {
        Ok(())
    } else {
        Err(Error::invalid(
            "GetCapability response class does not match the request",
        ))
    }
}

/// Page `GetCapability(TPM_CAP_HANDLES, …)` until `moreData=0`.
///
/// Stopping at `max_pages` while `moreData` is still set is an error.
pub fn get_handles_paged<T: Tcti>(
    context: &mut Context<T>,
    property: u32,
    property_count: u32,
    max_pages: usize,
) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    let mut next = property;
    for _ in 0..max_pages.max(1) {
        let page = context.get_capability(CapabilityType::Handles, next, property_count.max(1))?;
        let CapabilityData::Handles(handles) = page.capability_data else {
            return Err(Error::OutcomeUnknown {
                command: None,
                source: None,
                reason: "expected TPM handle capabilities",
            });
        };
        if let Some(last) = handles.last().copied() {
            next = last.wrapping_add(1);
        }
        out.extend(handles);
        if !page.more_data {
            return Ok(out);
        }
    }
    Err(Error::invalid(
        "GetCapability handle paging stopped before moreData cleared",
    ))
}

fn tpm_property<T: Tcti>(context: &mut Context<T>, property: u32) -> Result<u32> {
    let page = context.get_capability(CapabilityType::TpmProperties, property, 1)?;
    match page.capability_data {
        CapabilityData::TpmProperties(properties)
            if properties.len() == 1 && properties[0].property == property =>
        {
            Ok(properties[0].value)
        }
        _ => Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "expected exactly one matching TPM property",
        }),
    }
}

/// Device-reported upper bound for one `GetRandom`.
pub fn max_get_random_bytes<T: Tcti>(context: &mut Context<T>) -> Result<u16> {
    let digest = tpm_property(context, TPM_PT_MAX_DIGEST)?;
    if (16..=64).contains(&digest) {
        return Ok(digest as u16);
    }
    Ok(64)
}

/// `GetCapability` family indicator with value check.
pub fn get_family_indicator<T: Tcti>(context: &mut Context<T>) -> Result<u32> {
    let value = tpm_property(context, TPM_PT_FAMILY_INDICATOR)?;
    if value != TPM_PT_FAMILY_INDICATOR_VALUE {
        return Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "unexpected TPM_PT_FAMILY_INDICATOR value",
        });
    }
    Ok(value)
}

#[allow(
    dead_code,
    reason = "keeps TPM_CAP_HANDLES wired for future paging helpers"
)]
const _TPM_CAP_HANDLES: u32 = TPM_CAP_HANDLES;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcti::Tcti;
    use crate::types::CapabilityData;
    use crate::types::TaggedProperty;

    struct MockTcti {
        responses: Vec<Vec<u8>>,
        i: usize,
    }

    impl Tcti for MockTcti {
        fn transmit(
            &mut self,
            _command: &[u8],
        ) -> std::result::Result<Vec<u8>, crate::tcti::Error> {
            let r = self.responses.get(self.i).cloned().expect("mock empty");
            self.i += 1;
            Ok(r)
        }
    }

    fn props(property: u32, value: u32) -> CapabilityData {
        CapabilityData::TpmProperties(vec![TaggedProperty { property, value }])
    }

    #[test]
    fn family_indicator_and_max_random() {
        let family = crate::tcti::mock::responses::get_capability(
            false,
            &props(TPM_PT_FAMILY_INDICATOR, TPM_PT_FAMILY_INDICATOR_VALUE),
        );
        let digest =
            crate::tcti::mock::responses::get_capability(false, &props(TPM_PT_MAX_DIGEST, 32));
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![family.clone(), digest, family],
            i: 0,
        });
        assert_eq!(
            get_family_indicator(&mut ctx).unwrap(),
            TPM_PT_FAMILY_INDICATOR_VALUE
        );
        assert_eq!(max_get_random_bytes(&mut ctx).unwrap(), 32);
        // Wrong family value → OutcomeUnknown.
        let bad =
            crate::tcti::mock::responses::get_capability(false, &props(TPM_PT_FAMILY_INDICATOR, 1));
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![bad],
            i: 0,
        });
        assert!(get_family_indicator(&mut ctx).is_err());
    }

    #[test]
    fn handles_paged_and_wrong_cap() {
        let page1 = crate::tcti::mock::responses::get_capability(
            true,
            &CapabilityData::Handles(vec![0x0200_0000, 0x0200_0001]),
        );
        let page2 = crate::tcti::mock::responses::get_capability(
            false,
            &CapabilityData::Handles(vec![0x0200_0002]),
        );
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![page1, page2],
            i: 0,
        });
        let handles = get_handles_paged(&mut ctx, 0x0200_0000, 2, 8).unwrap();
        assert_eq!(handles, vec![0x0200_0000, 0x0200_0001, 0x0200_0002]);

        let wrong = crate::tcti::mock::responses::get_capability(
            false,
            &props(TPM_PT_FAMILY_INDICATOR, TPM_PT_FAMILY_INDICATOR_VALUE),
        );
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![wrong],
            i: 0,
        });
        assert!(get_handles_paged(&mut ctx, 0, 1, 1).is_err());
        assert_eq!(_TPM_CAP_HANDLES, TPM_CAP_HANDLES);
    }

    #[test]
    fn capability_all_rejects_partial_and_wrong_class() {
        let partial =
            crate::tcti::mock::responses::get_capability(true, &CapabilityData::Handles(vec![]));
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![partial],
            i: 0,
        });
        assert!(get_capability_all(&mut ctx, CapabilityType::Handles, 0).is_err());

        let wrong = crate::tcti::mock::responses::get_capability(
            false,
            &props(TPM_PT_FAMILY_INDICATOR, TPM_PT_FAMILY_INDICATOR_VALUE),
        );
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![wrong],
            i: 0,
        });
        assert!(get_capability_all(&mut ctx, CapabilityType::Handles, 0).is_err());
    }

    #[test]
    fn max_digest_out_of_range_defaults_64() {
        let digest =
            crate::tcti::mock::responses::get_capability(false, &props(TPM_PT_MAX_DIGEST, 8));
        let mut ctx = Context::with_tcti(MockTcti {
            responses: vec![digest],
            i: 0,
        });
        assert_eq!(max_get_random_bytes(&mut ctx).unwrap(), 64);
    }
}
