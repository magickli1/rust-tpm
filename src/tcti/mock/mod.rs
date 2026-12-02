//! Mock TCTI test double and TPM response byte builders for offline tests.
//!
//! [`MockTcti`] returns queued response bytes in order. [`responses`](crate::tcti::mock::responses) builds those
//! reply frames from typed Part 2 values. Neither is a production transport.

pub mod responses;

use crate::tcti::{Error, Tcti};

/// Queued TPM response bytes for a mock [`Tcti`].
pub struct MockTcti {
    responses: Vec<Vec<u8>>,
    next: usize,
}

impl MockTcti {
    /// Build a mock transport that returns `responses` in order.
    pub fn from_responses(responses: Vec<Vec<u8>>) -> Self {
        Self { responses, next: 0 }
    }

    /// Number of responses still unused.
    pub fn remaining(&self) -> usize {
        self.responses.len().saturating_sub(self.next)
    }
}

impl Tcti for MockTcti {
    fn transmit(&mut self, _command: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(response) = self.responses.get(self.next).cloned() else {
            return Err(Error::invalid("mock responses exhausted"));
        };
        self.next += 1;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausts_then_errors() {
        let mut t = MockTcti::from_responses(vec![vec![0u8; 10]]);
        assert_eq!(t.remaining(), 1);
        assert!(t.transmit(&[]).is_ok());
        assert_eq!(t.remaining(), 0);
        assert!(t.transmit(&[]).is_err());
    }
}
