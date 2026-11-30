//! Zero-dependency Sans-I/O protocol core SDK for `detwasm-rs`.
//!
//! Lets native Rust services keep their Tokio/C-FFI I/O shell on the host while compiling
//! only their pure state machine to `wasm32-unknown-unknown` for sealed determinism,
//! `mprotect` CoW snapshots, parallel swarm fuzzing, and 3-phase `ddmin` shrinking.

#![no_std]

/// Wire message delivered between actors in `SimCluster`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Msg {
    pub src: i32,
    pub msg_type: i32,
    pub term: i32,
    pub key: i32,
    pub val: i32,
}

/// Deterministic host capabilities injected into a `DetStateMachine`.
/// Implement natively for unit tests or use `WasmHost` when compiled to `wasm32`.
pub trait DetHost {
    fn now_ms(&mut self) -> i64;
    fn rand_u64(&mut self) -> u64;
    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32);
    fn commit(&mut self, term: i32, key: i32, val: i32);
}

/// Pure, single-threaded Sans-I/O protocol state machine.
pub trait DetStateMachine: Default {
    fn init(&mut self, node_id: i32, num_nodes: i32, bug_mode: i32);
    fn on_tick<H: DetHost>(&mut self, host: &mut H);
    fn on_message<H: DetHost>(&mut self, host: &mut H, msg: Msg);
    fn on_client_write<H: DetHost>(&mut self, host: &mut H, key: i32, val: i32) -> i32;
}

/// Wasm host adapter backed by `detwasm-runtime`'s `"env"` Core Actor imports.
#[derive(Default)]
pub struct WasmHost;

#[cfg(target_arch = "wasm32")]
mod ffi {
    #[link(wasm_import_module = "env")]
    extern "C" {
        pub fn clock_now() -> i64;
        pub fn rand_u64() -> i64;
        pub fn send_msg(dst: i32, msg_type: i32, term: i32, key: i32, val: i32) -> i32;
        pub fn log_commit(term: i32, key: i32, val: i32);
    }
}

impl DetHost for WasmHost {
    #[inline]
    fn now_ms(&mut self) -> i64 {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::clock_now()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            0
        }
    }

    #[inline]
    fn rand_u64(&mut self) -> u64 {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::rand_u64() as u64
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            0
        }
    }

    #[inline]
    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            let _ = ffi::send_msg(dst, msg_type, term, key, val);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (dst, msg_type, term, key, val);
        }
    }

    #[inline]
    fn commit(&mut self, term: i32, key: i32, val: i32) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::log_commit(term, key, val);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (term, key, val);
        }
    }
}

/// Single-threaded static cell wrapper used by `export_det_state_machine!`.
#[doc(hidden)]
pub struct StateCell<T>(core::cell::UnsafeCell<Option<T>>);

// SAFETY: Wasm actors are single-threaded inside `detwasm-runtime` (no wasm-threads).
unsafe impl<T> Sync for StateCell<T> {}

impl<T: Default> StateCell<T> {
    pub const fn new() -> Self {
        Self(core::cell::UnsafeCell::new(None))
    }

    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: Single-threaded Wasm execution guarantees exclusive access.
        let slot = unsafe { &mut *self.0.get() };
        let state = slot.get_or_insert_with(T::default);
        f(state)
    }
}

impl<T: Default> Default for StateCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Export the four `detwasm-runtime` Core Actor C ABI entrypoints for a `DetStateMachine`.
#[macro_export]
macro_rules! export_det_state_machine {
    ($ty:ty) => {
        static __DETWASM_STATE: $crate::StateCell<$ty> = $crate::StateCell::new();

        #[no_mangle]
        pub extern "C" fn init(node_id: i32, num_nodes: i32, bug_mode: i32) {
            __DETWASM_STATE
                .with(|s| <$ty as $crate::DetStateMachine>::init(s, node_id, num_nodes, bug_mode));
        }

        #[no_mangle]
        pub extern "C" fn on_tick() {
            let mut host = $crate::WasmHost;
            __DETWASM_STATE.with(|s| <$ty as $crate::DetStateMachine>::on_tick(s, &mut host));
        }

        #[no_mangle]
        pub extern "C" fn on_message(src: i32, msg_type: i32, term: i32, key: i32, val: i32) {
            let mut host = $crate::WasmHost;
            let msg = $crate::Msg {
                src,
                msg_type,
                term,
                key,
                val,
            };
            __DETWASM_STATE
                .with(|s| <$ty as $crate::DetStateMachine>::on_message(s, &mut host, msg));
        }

        #[no_mangle]
        pub extern "C" fn on_client_write(key: i32, val: i32) -> i32 {
            let mut host = $crate::WasmHost;
            __DETWASM_STATE
                .with(|s| <$ty as $crate::DetStateMachine>::on_client_write(s, &mut host, key, val))
        }
    };
}
