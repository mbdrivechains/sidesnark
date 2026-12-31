//! What Thunder's state code finds at `crate::types`: Thunder's types crate, plus the event types it takes from Thunder's
//! lib/types/proto.rs, copied from there without their conversions from the enforcer's messages (job.rs reads the enforcer's JSON).
pub use thunder_types::*;

/// Thunder's lib/types/mod.rs takes this from its crate version; here it is the Thunder the state code was copied from (v0.19.4). Thunder
/// writes it to the state_version table and refuses tables older than 0.19.0.
pub(crate) static VERSION: std::sync::LazyLock<Version> = std::sync::LazyLock::new(|| Version { major: 0, minor: 19, patch: 4 });

pub mod proto {
    pub mod mainchain {
        use crate::types::{Output, WithdrawalBundleEvent};
        use serde::{Deserialize, Serialize};

        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        pub struct Deposit {
            /// Position of this transaction within the block that included it
            pub tx_index: u64,
            pub outpoint: bitcoin::OutPoint,
            pub output: Output,
        }

        #[derive(Clone, Debug, Deserialize, Serialize)]
        pub enum BlockEvent {
            Deposit(Deposit),
            WithdrawalBundle(WithdrawalBundleEvent),
        }

        #[derive(Clone, Debug, Default, Deserialize, Serialize)]
        pub struct BlockInfo {
            pub bmm_commitment: Option<crate::types::BlockHash>,
            pub events: Vec<BlockEvent>,
        }

        impl BlockInfo {
            pub fn deposits(&self) -> impl DoubleEndedIterator<Item = &Deposit> {
                self.events.iter().filter_map(|event| match event {
                    BlockEvent::Deposit(deposit) => Some(deposit),
                    BlockEvent::WithdrawalBundle(_) => None,
                })
            }
            pub fn withdrawal_bundle_events(&self) -> impl DoubleEndedIterator<Item = &WithdrawalBundleEvent> {
                self.events.iter().filter_map(|event| match event {
                    BlockEvent::WithdrawalBundle(bundle_event) => Some(bundle_event),
                    BlockEvent::Deposit(_) => None,
                })
            }
        }

        pub mod two_way_peg_data {
            use bitcoin::BlockHash;
            use hashlink::LinkedHashMap;
            use serde::{Deserialize, Serialize};

            #[derive(Clone, Debug, Deserialize, Serialize)]
            pub struct BlockInfo {
                pub height: u32,
                pub inner: super::BlockInfo,
            }

            #[derive(Clone, Debug, Default, Deserialize, Serialize)]
            pub struct TwoWayPegData {
                pub block_info: LinkedHashMap<BlockHash, BlockInfo>,
            }
        }
        pub use two_way_peg_data::TwoWayPegData;
    }
}
