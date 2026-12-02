//! NV index attribute cache helpers.

use crate::command::context::Context;
use crate::command::structures::NvIndexAttributes;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// Set `bits` on the cached public area of `index` and recompute its Name.
    pub(crate) fn nv_attributes_set(&mut self, index: u32, bits: NvIndexAttributes) {
        if let Some(e) = self.handles.get_mut(index) {
            if let Some(p) = e
                .nv_public
                .as_ref()
                .filter(|p| !p.attributes().contains(bits))
            {
                let p = p.with_attributes_set(bits);
                e.name = p.name().ok();
                e.nv_public = Some(p);
            }
        }
    }
}
