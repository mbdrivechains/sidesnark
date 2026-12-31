//! The parts of sneed 0.0.22 that Thunder's state code (lib/state) calls, on an in-memory store in place of LMDB, so that code can run in
//! the checker's locked box, which opens no files. Kept the same as sneed where it matters to the state code:
//! - the encodings: heed's own bincode codec (heed-types 0.21.0, as Thunder's lock file), sneed's unit key (one byte, 0x69), and
//!   OutPointKey's 41 bytes (an outpoint's borsh form, zero-padded);
//! - the order: each table is a map ordered by its encoded keys, as LMDB orders them;
//! - `get` on a missing key is an error, `try_get` is not, `delete` says whether the key was there.
//! Not kept: transactions. Writes go straight into the store, and nothing is rolled back. The rules program judges one block per run and
//! throws the store away on any error, so it never needs a rollback.
use fallible_iterator::FallibleIterator;
use std::{cell::RefCell, collections::BTreeMap, marker::PhantomData, ops::Deref, path::Path, rc::Rc};

pub use heed_types::SerdeBincode;

/// table name -> (encoded key -> encoded value)
pub type Tables = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

macro_rules! errors {
    ($($name:ident),*) => {$(
        #[derive(Debug)]
        pub struct $name(pub String);
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}: {}", stringify!($name), self.0) }
        }
        impl std::error::Error for $name {}
    )*};
}
macro_rules! into {
    ($to:ty: $($from:ty),*) => {$( impl From<$from> for $to { fn from(e: $from) -> Self { Self(e.to_string()) } } )*};
}

pub mod db {
    pub mod error {
        errors!(Error, Clear, Delete, First, Get, IterInit, IterItem, Last, Len, Put, TryGet);
        into!(Error: Clear, Delete, First, Get, IterInit, IterItem, Last, Len, Put, TryGet, Iter);
        /// as sneed's: starting an iteration, or one of its items
        #[derive(Debug)]
        pub enum Iter {
            Init(IterInit),
            Item(IterItem),
        }
        impl std::fmt::Display for Iter {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    Iter::Init(e) => e.fmt(f),
                    Iter::Item(e) => e.fmt(f),
                }
            }
        }
        impl std::error::Error for Iter {}
        impl From<IterInit> for Iter {
            fn from(e: IterInit) -> Self { Iter::Init(e) }
        }
        impl From<IterItem> for Iter {
            fn from(e: IterItem) -> Self { Iter::Item(e) }
        }
    }
    pub use error::Error;
}
pub mod env {
    pub mod error {
        errors!(Error, CreateDb, ReadTxn, WriteTxn, OpenEnv);
        into!(Error: CreateDb, ReadTxn, WriteTxn, OpenEnv);
    }
    pub use error::Error;
}
pub mod rwtxn {
    pub mod error {
        errors!(Error, Commit);
        into!(Error: Commit);
    }
    pub use error::Error;
}
pub mod rotxn {
    pub mod error {
        errors!(Error, Commit);
        into!(Error: Commit);
    }
    pub use error::Error;
}
pub use db::Error as DbError;
pub use env::Error as EnvError;
pub use rotxn::Error as RoTxnError;
pub use rwtxn::Error as RwTxnError;

#[derive(Debug)]
pub enum Error {
    Db(DbError),
    Env(EnvError),
    Read(RoTxnError),
    Write(RwTxnError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Db(e) => e.fmt(f),
            Error::Env(e) => e.fmt(f),
            Error::Read(e) => e.fmt(f),
            Error::Write(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<DbError> for Error {
    fn from(e: DbError) -> Self { Error::Db(e) }
}
impl From<EnvError> for Error {
    fn from(e: EnvError) -> Self { Error::Env(e) }
}
impl From<RoTxnError> for Error {
    fn from(e: RoTxnError) -> Self { Error::Read(e) }
}
impl From<RwTxnError> for Error {
    fn from(e: RwTxnError) -> Self { Error::Write(e) }
}

/// One store. Clones share it.
#[derive(Clone, Default)]
pub struct Env<T = ()> {
    pub store: Rc<RefCell<Tables>>,
    _t: PhantomData<T>,
}
impl<T> Env<T> {
    pub fn new(tables: Tables) -> Self { Env { store: Rc::new(RefCell::new(tables)), _t: PhantomData } }
    pub fn tables(&self) -> Tables { self.store.borrow().clone() }
    pub fn read_txn(&self) -> Result<RoTxn<'_>, env::error::ReadTxn> { Ok(RoTxn { store: self.store.clone(), _l: PhantomData }) }
    pub fn write_txn(&self) -> Result<RwTxn<'_>, env::error::WriteTxn> {
        Ok(RwTxn { ro: RoTxn { store: self.store.clone(), _l: PhantomData } })
    }
    pub fn path(&self) -> &Path { Path::new("(memory)") }
}

pub struct RoTxn<'a> {
    store: Rc<RefCell<Tables>>,
    _l: PhantomData<&'a ()>,
}
impl RoTxn<'_> {
    pub fn commit(self) -> Result<(), rotxn::error::Commit> { Ok(()) }
}
pub struct RwTxn<'a> {
    ro: RoTxn<'a>,
}
impl<'a> Deref for RwTxn<'a> {
    type Target = RoTxn<'a>;
    fn deref(&self) -> &RoTxn<'a> { &self.ro }
}
impl RwTxn<'_> {
    pub fn commit(self) -> Result<(), rwtxn::error::Commit> { Ok(()) }
}

/// how a key or value is written: the same bytes as the codec sneed is given in Thunder's code
pub trait Enc {
    type EItem: ?Sized;
    fn enc(item: &Self::EItem) -> Result<Vec<u8>, String>;
}
/// and read back, as an owned value (all Thunder's state tables decode to owned values)
pub trait Dec {
    type DItem;
    fn dec(bytes: &[u8]) -> Result<Self::DItem, String>;
}
impl<T: serde::Serialize> Enc for SerdeBincode<T> {
    type EItem = T;
    fn enc(item: &T) -> Result<Vec<u8>, String> {
        <SerdeBincode<T> as heed_traits::BytesEncode>::bytes_encode(item).map(|c| c.into_owned()).map_err(|e| e.to_string())
    }
}
impl<T: serde::de::DeserializeOwned> Dec for SerdeBincode<T> {
    type DItem = T;
    fn dec(bytes: &[u8]) -> Result<T, String> {
        <SerdeBincode<T> as heed_traits::BytesDecode>::bytes_decode(bytes).map_err(|e| e.to_string())
    }
}
const UNIT_KEY_ENCODED: u8 = 0x69; // sneed 0.0.22's
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct UnitKey;
impl Enc for UnitKey {
    type EItem = ();
    fn enc(_: &()) -> Result<Vec<u8>, String> { Ok(vec![UNIT_KEY_ENCODED]) }
}
impl Dec for UnitKey {
    type DItem = ();
    fn dec(bytes: &[u8]) -> Result<(), String> {
        if bytes == [UNIT_KEY_ENCODED] { Ok(()) } else { Err("not the unit key".into()) }
    }
}
impl Enc for thunder_types::OutPointKey {
    type EItem = thunder_types::OutPointKey;
    fn enc(item: &thunder_types::OutPointKey) -> Result<Vec<u8>, String> { Ok(item.as_bytes().to_vec()) }
}
impl Dec for thunder_types::OutPointKey {
    type DItem = thunder_types::OutPointKey;
    fn dec(bytes: &[u8]) -> Result<thunder_types::OutPointKey, String> {
        // Thunder's own decoder (types/transaction/outpoint.rs): the outpoint's borsh form, zero-padded to the key's fixed width
        let mut at = bytes;
        let op = <thunder_types::OutPoint as borsh::BorshDeserialize>::deserialize_reader(&mut at).map_err(|e| e.to_string())?;
        let key = thunder_types::OutPointKey::from(op);
        if key.as_bytes()[..] != *bytes {
            return Err("not an outpoint key".into());
        }
        Ok(key)
    }
}

/// A table: its name, and the codecs of its keys and values.
pub struct DatabaseUnique<KC, DC> {
    name: String,
    _c: PhantomData<fn() -> (KC, DC)>,
}
impl<KC, DC> Clone for DatabaseUnique<KC, DC> {
    fn clone(&self) -> Self { DatabaseUnique { name: self.name.clone(), _c: PhantomData } }
}
impl<KC, DC> DatabaseUnique<KC, DC> {
    pub fn create<T>(_env: &Env<T>, rwtxn: &mut RwTxn, name: &str) -> Result<Self, env::error::CreateDb> {
        rwtxn.store.borrow_mut().entry(name.to_string()).or_default();
        Ok(DatabaseUnique { name: name.to_string(), _c: PhantomData })
    }
    pub fn name(&self) -> &str { &self.name }
    fn raw(&self, rotxn: &RoTxn, key: &[u8]) -> Option<Vec<u8>> { rotxn.store.borrow().get(&self.name).and_then(|t| t.get(key).cloned()) }
    fn all(&self, rotxn: &RoTxn) -> Vec<(Vec<u8>, Vec<u8>)> {
        rotxn.store.borrow().get(&self.name).map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default()
    }

    pub fn try_get(&self, rotxn: &RoTxn, key: &KC::EItem) -> Result<Option<DC::DItem>, db::error::TryGet>
    where
        KC: Enc,
        DC: Dec,
    {
        let k = KC::enc(key).map_err(db::error::TryGet)?;
        self.raw(rotxn, &k).map(|v| DC::dec(&v)).transpose().map_err(db::error::TryGet)
    }
    pub fn get(&self, rotxn: &RoTxn, key: &KC::EItem) -> Result<DC::DItem, db::error::Get>
    where
        KC: Enc,
        DC: Dec,
    {
        let k = KC::enc(key).map_err(db::error::Get)?;
        match self.raw(rotxn, &k) {
            Some(v) => DC::dec(&v).map_err(db::error::Get),
            None => Err(db::error::Get(format!("missing key in {}", self.name))),
        }
    }
    pub fn contains_key(&self, rotxn: &RoTxn, key: &KC::EItem) -> Result<bool, db::error::TryGet>
    where
        KC: Enc,
    {
        let k = KC::enc(key).map_err(db::error::TryGet)?;
        Ok(self.raw(rotxn, &k).is_some())
    }
    pub fn put(&self, rwtxn: &mut RwTxn, key: &KC::EItem, value: &DC::EItem) -> Result<(), db::error::Put>
    where
        KC: Enc,
        DC: Enc,
    {
        let (k, v) = (KC::enc(key).map_err(db::error::Put)?, DC::enc(value).map_err(db::error::Put)?);
        rwtxn.store.borrow_mut().entry(self.name.clone()).or_default().insert(k, v);
        Ok(())
    }
    pub fn delete(&self, rwtxn: &mut RwTxn, key: &KC::EItem) -> Result<bool, db::error::Delete>
    where
        KC: Enc,
    {
        let k = KC::enc(key).map_err(db::error::Delete)?;
        Ok(rwtxn.store.borrow_mut().get_mut(&self.name).and_then(|t| t.remove(&k)).is_some())
    }
    pub fn clear(&self, rwtxn: &mut RwTxn) -> Result<(), db::error::Clear> {
        if let Some(t) = rwtxn.store.borrow_mut().get_mut(&self.name) {
            t.clear();
        }
        Ok(())
    }
    pub fn len(&self, rotxn: &RoTxn) -> Result<u64, db::error::Len> {
        Ok(rotxn.store.borrow().get(&self.name).map_or(0, |t| t.len() as u64))
    }
    /// every entry, in key order, as read when the iteration starts
    #[allow(clippy::type_complexity)]
    pub fn iter(
        &self,
        rotxn: &RoTxn,
    ) -> Result<impl FallibleIterator<Item = (KC::DItem, DC::DItem), Error = db::error::IterItem> + use<KC, DC>, db::error::IterInit>
    where
        KC: Dec,
        DC: Dec,
    {
        let items: Vec<Result<(KC::DItem, DC::DItem), db::error::IterItem>> = self
            .all(rotxn)
            .into_iter()
            .map(|(k, v)| Ok((KC::dec(&k).map_err(db::error::IterItem)?, DC::dec(&v).map_err(db::error::IterItem)?)))
            .collect();
        Ok(fallible_iterator::convert(items.into_iter()))
    }
    pub fn first(&self, rotxn: &RoTxn) -> Result<Option<(KC::DItem, DC::DItem)>, db::error::First>
    where
        KC: Dec,
        DC: Dec,
    {
        let first = rotxn.store.borrow().get(&self.name).and_then(|t| t.iter().next().map(|(k, v)| (k.clone(), v.clone())));
        first.map(|(k, v)| Ok((KC::dec(&k).map_err(db::error::First)?, DC::dec(&v).map_err(db::error::First)?))).transpose()
    }
    pub fn last(&self, rotxn: &RoTxn) -> Result<Option<(KC::DItem, DC::DItem)>, db::error::Last>
    where
        KC: Dec,
        DC: Dec,
    {
        let last = rotxn.store.borrow().get(&self.name).and_then(|t| t.iter().next_back().map(|(k, v)| (k.clone(), v.clone())));
        last.map(|(k, v)| Ok((KC::dec(&k).map_err(db::error::Last)?, DC::dec(&v).map_err(db::error::Last)?))).transpose()
    }
}
