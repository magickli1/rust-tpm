//! Part 2 §8 Attribute Structures (`TPMA_*`).

mod nv;
mod object;
mod object_presets;

pub use nv::NvIndexAttributes;
pub use object::ObjectAttributes;
pub use object_presets::{
    TPMA_OBJECT_IAK_SIGN, TPMA_OBJECT_SIGN_DEFAULT, TPMA_OBJECT_STORAGE_DEFAULT,
};
