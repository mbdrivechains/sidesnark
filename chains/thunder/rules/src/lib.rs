//! Thunder's rules program for SideSnark (test code). Thunder's own state code judges each block: prepare.sh copies it from the
//! pinned Thunder into src/state, and thunder-state.patch holds every change made to it. job.rs speaks SideSnark's job protocol.
pub mod job;
mod seq;
pub mod state;
pub mod types;
