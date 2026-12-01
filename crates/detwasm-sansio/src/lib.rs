#![deny(clippy::disallowed_types)]
//! Zero-dependency Sans-I/O protocol core SDK for `detwasm-rs`.
//!
//! Lets native Rust services keep their Tokio/C-FFI I/O shell on the host while compiling
//! only their pure state machine to `wasm32-unknown-unknown` for sealed determinism,
//! `mprotect` CoW snapshots, parallel swarm fuzzing, and 3-phase `ddmin` shrinking.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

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

/// In-memory deterministic `DetHost` for native `cargo test` unit testing of a `DetStateMachine`
/// without compiling to WebAssembly.
#[cfg(any(test, feature = "std"))]
#[derive(Debug, Default, Clone)]
pub struct MockHost {
    pub now_ms: i64,
    pub rng_state: u64,
    pub sent: std::vec::Vec<(i32, i32, i32, i32, i32)>,
    pub commits: std::vec::Vec<(i32, i32, i32)>,
}

#[cfg(any(test, feature = "std"))]
impl MockHost {
    pub fn new(seed: u64) -> Self {
        Self {
            now_ms: 0,
            rng_state: seed.max(1),
            sent: std::vec::Vec::new(),
            commits: std::vec::Vec::new(),
        }
    }
}

#[cfg(any(test, feature = "std"))]
impl DetHost for MockHost {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn rand_u64(&mut self) -> u64 {
        // Simple deterministic xorshift64* for lightweight native unit tests.
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32) {
        self.sent.push((dst, msg_type, term, key, val));
    }

    fn commit(&mut self, term: i32, key: i32, val: i32) {
        self.commits.push((term, key, val));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct EchoActor {
        id: i32,
        ticks: i32,
    }

    impl DetStateMachine for EchoActor {
        fn init(&mut self, node_id: i32, _num_nodes: i32, _bug_mode: i32) {
            self.id = node_id;
        }

        fn on_tick<H: DetHost>(&mut self, host: &mut H) {
            self.ticks += 1;
            let now = host.now_ms() as i32;
            host.send(self.id + 1, 1, self.ticks, now, 0);
        }

        fn on_message<H: DetHost>(&mut self, host: &mut H, msg: Msg) {
            host.commit(msg.term, msg.key, msg.val);
        }

        fn on_client_write<H: DetHost>(&mut self, host: &mut H, key: i32, val: i32) -> i32 {
            host.commit(self.ticks, key, val);
            1
        }
    }

    #[test]
    fn mock_host_drives_state_machine_deterministically() {
        let mut actor = EchoActor::default();
        actor.init(0, 3, 0);
        let mut host = MockHost::new(42);
        host.now_ms = 100;
        actor.on_tick(&mut host);
        assert_eq!(host.sent, std::vec![(1, 1, 1, 100, 0)]);
        assert_eq!(actor.on_client_write(&mut host, 7, 99), 1);
        assert_eq!(host.commits, std::vec![(1, 7, 99)]);
        let r1 = host.rand_u64();
        let mut host2 = MockHost::new(42);
        assert_eq!(r1, host2.rand_u64());
    }
}
