//! NV index commands.
//!
//! The Context caches each tracked index's public area so the index Name
//! (which covers its attributes) stays correct after the TPM sets WRITTEN,
//! WRITELOCKED, or READLOCKED.

mod internal;

mod nv_certify;
mod nv_changeauth;
mod nv_definespace;
mod nv_extend;
mod nv_globalwritelock;
mod nv_increment;
mod nv_read;
mod nv_readfull;
mod nv_readlock;
mod nv_readpublic;
mod nv_setbits;
mod nv_undefinespace;
mod nv_undefinespacespecial;
mod nv_write;
mod nv_writelock;

pub use nv_readpublic::NvReadPublicResponse;
