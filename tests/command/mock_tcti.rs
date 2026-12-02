//! Shared sequential mock TCTI for offline `Context` public tests.

use rust_tpm::Tcti;

/// Exhaustion panics so missing replies fail loudly.
pub struct MockTcti {
    responses: Vec<Vec<u8>>,
    i: usize,
}

impl MockTcti {
    pub fn new(responses: Vec<Vec<u8>>) -> Self {
        Self { responses, i: 0 }
    }
}

impl Tcti for MockTcti {
    fn transmit(&mut self, _command: &[u8]) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
        let r = self
            .responses
            .get(self.i)
            .cloned()
            .expect("mock response exhausted");
        self.i += 1;
        Ok(r)
    }
}
