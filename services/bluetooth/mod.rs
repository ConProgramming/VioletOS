//! The Bluetooth LE host (README.md). runtime/open/bluetooth.rs builds it
//! into the Open Runtime; tests/integration builds it for the Mac.
pub mod crypto;
#[cfg(any(test, violet_classic_trial))]
pub mod classic;
pub mod gatt;
pub mod hid;
pub mod host;
pub mod smp;
pub mod text;
