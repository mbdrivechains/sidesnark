//! Thunder's signature check on one thread. The locked box can't start threads, and Thunder's `verify_authorizations`
//! (types/authorization.rs) checks its batches on rayon's threads. This makes the same count check, then checks each transaction's
//! signatures as one batch with Thunder's own `verify_authorized_transaction`, which uses no threads. A batch fails if any signature in
//! it is bad, so both accept exactly the blocks whose signatures are all good (batch checks are probabilistic, as Thunder's are: the
//! batch key comes from the system's randomness, as in Thunder's node).
use crate::types::{AuthorizedTransaction, Body, authorization::{self, BatchVerificationContext, Error}};

pub fn verify_authorizations(ctxt: &BatchVerificationContext, body: &Body) -> Result<(), Error> {
    let required: usize = body.transactions.iter().map(|tx| tx.inputs.len()).sum();
    match body.authorizations.len().cmp(&required) {
        std::cmp::Ordering::Less => return Err(Error::NotEnoughAuthorizations),
        std::cmp::Ordering::Equal => (),
        std::cmp::Ordering::Greater => return Err(Error::TooManyAuthorizations),
    }
    let mut at = 0;
    for tx in &body.transactions {
        let n = tx.inputs.len();
        if n > 0 {
            let authorized = AuthorizedTransaction { transaction: tx.clone(), authorizations: body.authorizations[at..at + n].to_vec() };
            authorization::verify_authorized_transaction(ctxt, &authorized)?;
        }
        at += n;
    }
    Ok(())
}
