// Shared by `examples/*.rs` via `include!("support/connect.rs")`. Not a Cargo example.
fn connect() -> rust_tpm::Result<rust_tpm::command::Context<Box<dyn rust_tpm::Tcti>>> {
    use rust_tpm::command::Context;
    use rust_tpm::tcti::TctiNameConf;
    use rust_tpm::{ResponseCode, StartupType};

    let conf = if std::env::var_os("TCTI").is_some() || std::env::var_os("TPM2TOOLS_TCTI").is_some()
    {
        TctiNameConf::from_environment_variable()?
    } else {
        "swtpm:host=127.0.0.1,port=2321".parse()?
    };
    let mut ctx = Context::new(conf)?;
    // Shared swtpm: Startup after the first client returns TPM_RC_INITIALIZE.
    match ctx.startup(StartupType::Clear) {
        Ok(()) => {}
        Err(e) if e.response_code().is_some_and(|rc| rc.base() == ResponseCode::INITIALIZE) => {}
        Err(e) => return Err(e),
    }
    Ok(ctx)
}
