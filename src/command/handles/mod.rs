//! Per-Context handle registry (command crate); wire handle newtypes live in `tpm-marshal`.

mod handle_registry;

pub(crate) use handle_registry::HandleRegistry;

pub(crate) use crate::types::handles::*;
