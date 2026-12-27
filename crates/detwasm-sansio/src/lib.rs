#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Zero-dependency Sans-I/O protocol core SDK for `detwasm-rs`.
//!
//! Lets native Rust services keep their Tokio or C-FFI I/O shell on the host while compiling
//! only their pure state machine to `wasm32-unknown-unknown` for sealed determinism,
//! `mprotect` CoW snapshots, parallel swarm fuzzing, and 3-phase `ddmin` shrinking.
//!
//! Implement [`DetStateMachine`] for your protocol core, test it natively with `MockHost`,
//! and export the four C ABI entrypoints with [`export_det_state_machine!`] when targeting
//! `wasm32-unknown-unknown`.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

/// Embedded `detwasm:sim@0.4.0` WebAssembly Interface Types (WIT) contract for component-model actors.
pub const WIT_CONTRACT: &str = include_str!("../wit/detwasm-sim.wit");

/// Fixed-layout wire message delivered between actors in `SimCluster`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Msg {
    /// Sender node ID.
    pub src: i32,
    /// Protocol-defined message discriminant.
    pub msg_type: i32,
    /// Protocol term, epoch, or view number.
    pub term: i32,
    /// Protocol-defined key or slot index.
    pub key: i32,
    /// Protocol-defined payload value.
    pub val: i32,
}

/// Deterministic host capabilities injected into a [`DetStateMachine`].
///
/// Implement natively for unit tests (see `MockHost`) or use [`WasmHost`] when compiled
/// to `wasm32-unknown-unknown`.
pub trait DetHost {
    /// Returns the current deterministic logical clock in milliseconds.
    fn now_ms(&mut self) -> i64;
    /// Returns the node's deterministic wall-clock timestamp in nanoseconds (defaults to `now_ms() * 1_000_000`).
    fn realtime_ns(&mut self) -> i64 {
        self.now_ms().saturating_mul(1_000_000)
    }
    /// Draws a deterministic 64-bit pseudorandom integer from the node's isolated stream.
    fn rand_u64(&mut self) -> u64;
    /// Enqueues a wire message for delivery to `dst` through the simulated network.
    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32);
    /// Records a protocol commit event visible to `detwasm-verify` safety oracles.
    fn commit(&mut self, term: i32, key: i32, val: i32);

    /// Asserts a safety invariant that must hold on every evaluation (`cond == true`).
    ///
    /// Note: the default implementation is a no-op for minimal harness stubs; production and test
    /// hosts ([`WasmHost`], `MockHost`) override this to record or fail on violations.
    fn always(&mut self, _id: &str, _cond: bool) {}

    /// Records a reachability property that should evaluate to `true` at least once across a swarm.
    ///
    /// Note: the default implementation is a no-op for minimal harness stubs; override in custom
    /// hosts to track reachability coverage.
    fn sometimes(&mut self, _id: &str, _cond: bool) {}

    /// Marks a code path as unreachable; hitting it immediately records a safety violation.
    ///
    /// Note: the default implementation is a no-op for minimal harness stubs; override in custom
    /// hosts to fail immediately when reached.
    fn unreachable(&mut self, _id: &str) {}

    /// Deterministically biases a fault/branch with probability `ppm / 1_000_000`.
    fn buggify(&mut self, _id: &str, _ppm: u32) -> bool {
        false
    }

    /// Emits a scalar numeric guidance signal (`left` vs `right`) for guided exploration.
    ///
    /// When `maximize` is `true`, the explorer favors states with larger `left - right`;
    /// when `false`, it favors states with smaller `left - right`.
    fn guide_numeric(&mut self, _id: &str, _maximize: bool, _left: i64, _right: i64) {}

    /// Emits a legacy boolean conjunction guidance signal (`true_count` satisfied out of `total_count`,
    /// implicitly maximizing `true_count`).
    #[deprecated(note = "use `guide_bool_directed` or `guide_assertion_delta` instead")]
    fn guide_bool(&mut self, _id: &str, _true_count: u32, _total_count: u32) {}

    /// Emits a directed boolean guidance signal (`true_count` out of `total_count`, never inverted).
    ///
    /// When `maximize_true` is `true`, the explorer rewards more `true` clauses (`sometimes_all!`).
    /// When `maximize_true` is `false`, the explorer rewards more `false` clauses toward an
    /// all-false violation (`always_some!`).
    fn guide_bool_directed(
        &mut self,
        id: &str,
        maximize_true: bool,
        true_count: u32,
        total_count: u32,
    ) {
        let clamped_true = true_count.min(total_count);
        let progress = if maximize_true {
            clamped_true
        } else {
            total_count - clamped_true
        };
        #[allow(deprecated)]
        self.guide_bool(id, progress, total_count);
    }

    /// Emits a named [`AssertionDelta`] describing satisfied (`true_inc`), unsatisfied
    /// (`false_inc`), and guidance direction (`maximize_true`) without positional ambiguity.
    fn guide_assertion_delta(&mut self, id: &str, delta: AssertionDelta) {
        self.guide_bool_directed(
            id,
            delta.maximize_true,
            delta.true_inc,
            delta.true_inc.saturating_add(delta.false_inc),
        );
    }
}

/// Named boolean assertion outcome delta with explicit guidance directionality.
///
/// `true_inc` and `false_inc` always report the truthful counts of satisfied and unsatisfied
/// clauses; `maximize_true` controls whether the explorer rewards more `true` clauses
/// (`sometimes_all!`) or more `false` clauses toward violation (`always_some!`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssertionDelta {
    /// Count of sub-conditions that evaluated to `true`.
    pub true_inc: u32,
    /// Count of sub-conditions that evaluated to `false`.
    pub false_inc: u32,
    /// `true` rewards more satisfied clauses; `false` rewards more unsatisfied clauses.
    pub maximize_true: bool,
}

impl Default for AssertionDelta {
    fn default() -> Self {
        Self {
            true_inc: 0,
            false_inc: 0,
            maximize_true: true,
        }
    }
}

/// Error returned by [`StateCell::try_with`] and [`StateCell::try_reset_and_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateError {
    /// Re-entrant mutable borrow detected on the same [`StateCell`].
    Reentrant,
    /// A previous borrow panicked while holding exclusive access, leaving state poisoned.
    Poisoned,
}

impl core::fmt::Display for StateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Reentrant => f.write_str("re-entrant mutable borrow on StateCell"),
            Self::Poisoned => f.write_str("StateCell poisoned by prior panic"),
        }
    }
}

impl core::error::Error for StateError {}

impl<H: DetHost + ?Sized> DetHost for &mut H {
    fn now_ms(&mut self) -> i64 {
        (**self).now_ms()
    }
    fn realtime_ns(&mut self) -> i64 {
        (**self).realtime_ns()
    }
    fn rand_u64(&mut self) -> u64 {
        (**self).rand_u64()
    }
    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32) {
        (**self).send(dst, msg_type, term, key, val);
    }
    fn commit(&mut self, term: i32, key: i32, val: i32) {
        (**self).commit(term, key, val);
    }
    fn always(&mut self, id: &str, cond: bool) {
        (**self).always(id, cond);
    }
    fn sometimes(&mut self, id: &str, cond: bool) {
        (**self).sometimes(id, cond);
    }
    fn unreachable(&mut self, id: &str) {
        (**self).unreachable(id);
    }
    fn buggify(&mut self, id: &str, ppm: u32) -> bool {
        (**self).buggify(id, ppm)
    }
    fn guide_numeric(&mut self, id: &str, maximize: bool, left: i64, right: i64) {
        (**self).guide_numeric(id, maximize, left, right);
    }
    fn guide_bool(&mut self, id: &str, true_count: u32, total_count: u32) {
        #[allow(deprecated)]
        (**self).guide_bool(id, true_count, total_count);
    }
    fn guide_bool_directed(
        &mut self,
        id: &str,
        maximize_true: bool,
        true_count: u32,
        total_count: u32,
    ) {
        (**self).guide_bool_directed(id, maximize_true, true_count, total_count);
    }
    fn guide_assertion_delta(&mut self, id: &str, delta: AssertionDelta) {
        (**self).guide_assertion_delta(id, delta);
    }
}

/// Pure, single-threaded Sans-I/O protocol state machine.
pub trait DetStateMachine: Default {
    /// Initializes node identity, cluster size, and optional fault/bug injection mode.
    fn init(&mut self, node_id: i32, num_nodes: i32, bug_mode: i32);
    /// Advances timers, elections, heartbeats, or retry loops on a scheduled tick.
    fn on_tick<H: DetHost>(&mut self, host: &mut H);
    /// Handles a single incoming [`Msg`] delivered by the simulated network.
    fn on_message<H: DetHost>(&mut self, host: &mut H, msg: Msg);
    /// Handles an external client write request; returns a protocol-defined status code.
    fn on_client_write<H: DetHost>(&mut self, host: &mut H, key: i32, val: i32) -> i32;
}

/// Wasm host adapter backed by `detwasm-runtime`'s `"env"` Core Actor imports.
///
/// On non-`wasm32` targets all methods compile to harmless no-ops so crates that invoke
/// [`export_det_state_machine!`] still build under native `cargo test`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WasmHost;

#[cfg(target_arch = "wasm32")]
mod ffi {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        pub fn clock_now() -> i64;
        pub fn clock_realtime_ns() -> i64;
        pub fn rand_u64() -> i64;
        pub fn send_msg(dst: i32, msg_type: i32, term: i32, key: i32, val: i32) -> i32;
        pub fn log_commit(term: i32, key: i32, val: i32);
        pub fn det_always(ptr: i32, len: i32, cond: i32);
        pub fn det_sometimes(ptr: i32, len: i32, cond: i32);
        pub fn det_unreachable(ptr: i32, len: i32);
        pub fn det_buggify(ptr: i32, len: i32, ppm: i32) -> i32;
        pub fn det_guide_numeric(ptr: i32, len: i32, maximize: i32, left: i64, right: i64);
        pub fn det_guide_bool(ptr: i32, len: i32, true_count: i32, total_count: i32);
        pub fn det_guide_bool_v2(
            ptr: i32,
            len: i32,
            maximize_true: i32,
            true_count: i32,
            total_count: i32,
        );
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
    fn realtime_ns(&mut self) -> i64 {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::clock_realtime_ns()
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

    #[inline]
    fn always(&mut self, id: &str, cond: bool) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_always(id.as_ptr() as i32, id.len() as i32, i32::from(cond));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, cond);
        }
    }

    #[inline]
    fn sometimes(&mut self, id: &str, cond: bool) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_sometimes(id.as_ptr() as i32, id.len() as i32, i32::from(cond));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, cond);
        }
    }

    #[inline]
    fn unreachable(&mut self, id: &str) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_unreachable(id.as_ptr() as i32, id.len() as i32);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = id;
        }
    }

    #[inline]
    fn buggify(&mut self, id: &str, ppm: u32) -> bool {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_buggify(
                id.as_ptr() as i32,
                id.len() as i32,
                ppm.min(1_000_000) as i32,
            ) != 0
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, ppm);
            false
        }
    }

    #[inline]
    fn guide_numeric(&mut self, id: &str, maximize: bool, left: i64, right: i64) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_guide_numeric(
                id.as_ptr() as i32,
                id.len() as i32,
                i32::from(maximize),
                left,
                right,
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, maximize, left, right);
        }
    }

    #[inline]
    fn guide_bool(&mut self, id: &str, true_count: u32, total_count: u32) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_guide_bool(
                id.as_ptr() as i32,
                id.len() as i32,
                true_count as i32,
                total_count as i32,
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, true_count, total_count);
        }
    }

    #[inline]
    fn guide_bool_directed(
        &mut self,
        id: &str,
        maximize_true: bool,
        true_count: u32,
        total_count: u32,
    ) {
        #[cfg(target_arch = "wasm32")]
        unsafe {
            ffi::det_guide_bool_v2(
                id.as_ptr() as i32,
                id.len() as i32,
                i32::from(maximize_true),
                true_count as i32,
                total_count as i32,
            );
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (id, maximize_true, true_count, total_count);
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
#[inline]
fn current_thread_tag() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_THREAD_TAG: AtomicU64 = AtomicU64::new(1);
    std::thread_local! {
        static THREAD_TAG: u64 = NEXT_THREAD_TAG.fetch_add(1, Ordering::Relaxed);
    }
    THREAD_TAG.with(|t| *t)
}

/// Atomic state container used by [`export_det_state_machine!`].
///
/// Transitions atomically between `IDLE`, `BORROWED`, and `POISONED` via a single CAS loop so
/// re-entrant borrows on the same thread fail cleanly with [`StateError::Reentrant`] instead of
/// deadlocking.
///
/// - Under native `std` / `test`, cross-thread contention yields cleanly until the owning thread
///   releases the cell (zero spurious panics), and panics that unwind through `extern "C-unwind"`
///   entrypoints mark the cell `POISONED` until recovered by `init` (`reset_and_with`).
/// - On `wasm32` (`panic=abort`) or `no_std`, unwinding destructors do not run: a trapped Wasm
///   call leaves the cell `BORROWED`, and neither normal nor reset access may steal `BORROWED`
///   because a live re-entrant borrow would alias `&mut T`; trapped instances must be re-instantiated.
#[doc(hidden)]
pub struct StateCell<T> {
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
    state: core::sync::atomic::AtomicU64,
    #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
    state: core::sync::atomic::AtomicU8,
    value: core::cell::UnsafeCell<Option<T>>,
}

// SAFETY: Exclusive mutable access to `value` is strictly enforced by the Acquire/Release
// CAS transition into the borrowed state in `StateCell::try_access`.
unsafe impl<T: Send> Sync for StateCell<T> {}

impl<T> StateCell<T> {
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
    const IDLE: u64 = 0;
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
    const STALE_BORROWED: u64 = u64::MAX - 1;
    #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
    const POISONED: u64 = u64::MAX;

    #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
    const IDLE: u8 = 0;
    #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
    const BORROWED: u8 = 1;
    #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
    const POISONED: u8 = 2;

    /// Creates an uninitialized cell that lazily instantiates `T::default()` on first access.
    pub const fn new() -> Self {
        Self {
            #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
            state: core::sync::atomic::AtomicU64::new(Self::IDLE),
            #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
            state: core::sync::atomic::AtomicU8::new(Self::IDLE),
            value: core::cell::UnsafeCell::new(None),
        }
    }
}

impl<T: Default> StateCell<T> {
    #[inline]
    fn try_access<R>(&self, reset: bool, f: impl FnOnce(&mut T) -> R) -> Result<R, StateError> {
        use core::sync::atomic::Ordering;

        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
        struct StateGuard<'a> {
            state: &'a core::sync::atomic::AtomicU64,
            armed: bool,
        }

        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
        impl Drop for StateGuard<'_> {
            fn drop(&mut self) {
                let next = if self.armed {
                    StateCell::<()>::POISONED
                } else {
                    StateCell::<()>::IDLE
                };
                self.state.store(next, Ordering::Release);
            }
        }

        #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
        struct StateGuard<'a> {
            state: &'a core::sync::atomic::AtomicU8,
            armed: bool,
        }

        #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
        impl Drop for StateGuard<'_> {
            fn drop(&mut self) {
                let next = if self.armed {
                    StateCell::<()>::POISONED
                } else {
                    StateCell::<()>::IDLE
                };
                self.state.store(next, Ordering::Release);
            }
        }

        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
        let was_poisoned = {
            let me = current_thread_tag();
            loop {
                let cur = self.state.load(Ordering::Acquire);
                if cur == Self::IDLE
                    || (reset && (cur == Self::POISONED || cur == Self::STALE_BORROWED))
                {
                    if self
                        .state
                        .compare_exchange_weak(cur, me, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break cur == Self::POISONED || cur == Self::STALE_BORROWED;
                    }
                    continue;
                }
                if cur == Self::POISONED {
                    return Err(StateError::Poisoned);
                }
                if cur == me || cur == Self::STALE_BORROWED {
                    return Err(StateError::Reentrant);
                }
                std::thread::yield_now();
            }
        };

        #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
        let was_poisoned = {
            loop {
                let cur = self.state.load(Ordering::Acquire);
                // Never steal `BORROWED` even on `reset == true`: stealing a live borrow aliases `&mut T`.
                if cur == Self::IDLE || (reset && cur == Self::POISONED) {
                    if self
                        .state
                        .compare_exchange_weak(
                            cur,
                            Self::BORROWED,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        break cur == Self::POISONED;
                    }
                    continue;
                }
                if cur == Self::POISONED {
                    return Err(StateError::Poisoned);
                }
                return Err(StateError::Reentrant);
            }
        };

        let mut guard = StateGuard {
            state: &self.state,
            armed: was_poisoned,
        };
        // SAFETY: Atomic ownership transition guarantees exclusive mutable access until `guard` drops.
        let slot = unsafe { &mut *self.value.get() };
        // Construct `T::default()` before arming poison-on-panic so a panic in `T::default()`
        // leaves the cell cleanly `IDLE` without poisoning previously unmutated state.
        let val = if reset || slot.is_none() {
            let fresh = T::default();
            guard.armed = true;
            slot.insert(fresh)
        } else {
            guard.armed = true;
            slot.as_mut().unwrap()
        };
        let out = f(val);
        guard.armed = false;
        drop(guard);
        Ok(out)
    }

    /// Attempts to borrow the inner state mutably without deadlocking on re-entrancy.
    #[inline]
    pub fn try_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R, StateError> {
        self.try_access(false, f)
    }

    /// Attempts to reset the inner state to `T::default()` and borrow it mutably.
    #[inline]
    pub fn try_reset_and_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R, StateError> {
        self.try_access(true, f)
    }

    /// Borrows the inner state mutably for the duration of `f`, panicking on re-entrancy or poison.
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        match self.try_with(f) {
            Ok(v) => v,
            Err(StateError::Reentrant) => panic!("detwasm StateCell re-entrant mutable borrow"),
            Err(StateError::Poisoned) => panic!("detwasm StateCell is poisoned"),
        }
    }

    /// Resets the inner state to `T::default()` and borrows it mutably for `f`.
    #[inline]
    pub fn reset_and_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        match self.try_reset_and_with(f) {
            Ok(v) => v,
            Err(StateError::Reentrant) => panic!("detwasm StateCell re-entrant reset"),
            Err(StateError::Poisoned) => panic!("detwasm StateCell is poisoned"),
        }
    }

    /// Marks a stale `BORROWED` cell as `POISONED` after a Wasm trap unwound the guest stack
    /// without running `Drop`, allowing a subsequent host-driven `init` to recover safely.
    ///
    /// # Safety
    /// Caller must guarantee no live `&mut T` borrow of this cell exists on any active call stack
    /// (e.g., invoked directly by the Wasm host after catching a guest trap, never re-entrantly).
    #[inline]
    pub unsafe fn recover_after_trap(&self) {
        use core::sync::atomic::Ordering;
        #[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
        {
            let cur = self.state.load(Ordering::Acquire);
            if cur != Self::IDLE && cur != Self::POISONED {
                let _ = self.state.compare_exchange(
                    cur,
                    Self::POISONED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        #[cfg(any(target_arch = "wasm32", not(any(test, feature = "std"))))]
        {
            let _ = self.state.compare_exchange(
                Self::BORROWED,
                Self::POISONED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }
}

impl<T: Default> Default for StateCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Exports the four `detwasm-runtime` Core Actor C ABI entrypoints (`init`, `on_tick`,
/// `on_message`, `on_client_write`) for a [`DetStateMachine`] type.
///
/// Uses `extern "C-unwind"` so Wasm exports match the exact C ABI on `wasm32` while native
/// test harnesses can catch unwinding panics and exercise [`StateCell`] poison recovery via `init`.
#[macro_export]
macro_rules! export_det_state_machine {
    ($ty:ty) => {
        static __DETWASM_STATE: $crate::StateCell<$ty> = $crate::StateCell::new();

        #[unsafe(no_mangle)]
        pub extern "C-unwind" fn __detwasm_reset_after_trap() {
            // SAFETY: Only invoked directly by the Wasm host after a completed guest trap
            // when no guest callback frame remains on the Wasm stack.
            unsafe {
                __DETWASM_STATE.recover_after_trap();
            }
        }

        #[unsafe(no_mangle)]
        pub extern "C-unwind" fn init(node_id: i32, num_nodes: i32, bug_mode: i32) {
            __DETWASM_STATE.reset_and_with(|s| {
                <$ty as $crate::DetStateMachine>::init(s, node_id, num_nodes, bug_mode)
            });
        }

        #[unsafe(no_mangle)]
        pub extern "C-unwind" fn on_tick() {
            let mut host = $crate::WasmHost;
            __DETWASM_STATE.with(|s| <$ty as $crate::DetStateMachine>::on_tick(s, &mut host));
        }

        #[unsafe(no_mangle)]
        pub extern "C-unwind" fn on_message(
            src: i32,
            msg_type: i32,
            term: i32,
            key: i32,
            val: i32,
        ) {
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

        #[unsafe(no_mangle)]
        pub extern "C-unwind" fn on_client_write(key: i32, val: i32) -> i32 {
            let mut host = $crate::WasmHost;
            __DETWASM_STATE
                .with(|s| <$ty as $crate::DetStateMachine>::on_client_write(s, &mut host, key, val))
        }
    };
}

/// Asserts that `cond` always holds for property `id` on `host`.
#[macro_export]
macro_rules! always {
    ($host:expr, $id:expr, $cond:expr) => {
        $crate::DetHost::always($host, $id, $cond)
    };
}

/// Records that reachability property `id` was satisfied (`cond == true`) on `host`.
#[macro_export]
macro_rules! sometimes {
    ($host:expr, $id:expr, $cond:expr) => {
        $crate::DetHost::sometimes($host, $id, $cond)
    };
}

/// Marks a branch as unreachable for property `id`; hitting it records a violation on `host`.
#[macro_export]
macro_rules! det_unreachable {
    ($host:expr, $id:expr) => {
        $crate::DetHost::unreachable($host, $id)
    };
}

/// Deterministically triggers a rare fault/branch `id` with probability `ppm / 1_000_000`.
#[macro_export]
macro_rules! buggify {
    ($host:expr, $id:expr, $ppm:expr) => {
        $crate::DetHost::buggify($host, $id, $ppm)
    };
}

/// Maps any non-NaN IEEE-754 `f64` into a strictly order-preserving `i64` for guidance signals.
///
/// Unlike `x as i64` (which collapses `(-1.0, 1.0)` to `0`), this preserves exact ordering
/// across `-Inf`, subnormals, `-0.0 == +0.0`, fractional floats, and `+Inf`. Returns `None`
/// for any `NaN` so unordered floats never poison monotonic guidance extrema.
#[inline]
pub fn f64_to_ordered_i64(x: f64) -> Option<i64> {
    if x.is_nan() {
        return None;
    }
    let bits = if x == 0.0 { 0u64 } else { x.to_bits() };
    let mask = (((bits as i64) >> 63) as u64) >> 1;
    Some((bits ^ mask) as i64)
}

/// Maps any non-NaN IEEE-754 `f32` into an order-preserving `i64`.
///
/// Returns `None` for any `NaN`.
#[inline]
pub fn f32_to_ordered_i64(x: f32) -> Option<i64> {
    f64_to_ordered_i64(f64::from(x))
}

/// Maps any `u64` monotonically into `i64` across the full `[0, u64::MAX]` range.
#[inline]
pub const fn u64_to_ordered_i64(v: u64) -> i64 {
    (v ^ (1u64 << 63)) as i64
}

/// Order-preserving conversion into `Option<i64>` for numeric guidance signals without altering the
/// original typed comparison performed by [`always_lt!`], [`always_gt!`], etc.
#[doc(hidden)]
pub trait IntoGuidanceI64: Copy {
    /// Converts `self` into an order-preserving `i64` margin coordinate, or `None` for `NaN`.
    fn into_guidance_i64(self) -> Option<i64>;
}

macro_rules! impl_into_guidance_i64_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl IntoGuidanceI64 for $ty {
                #[inline]
                fn into_guidance_i64(self) -> Option<i64> {
                    Some(i64::from(self))
                }
            }
        )+
    };
}

impl_into_guidance_i64_int!(i8, i16, i32, i64, u8, u16, u32);

impl IntoGuidanceI64 for isize {
    #[inline]
    fn into_guidance_i64(self) -> Option<i64> {
        Some(self as i64)
    }
}

impl IntoGuidanceI64 for u64 {
    #[inline]
    fn into_guidance_i64(self) -> Option<i64> {
        Some(u64_to_ordered_i64(self))
    }
}

impl IntoGuidanceI64 for usize {
    #[inline]
    fn into_guidance_i64(self) -> Option<i64> {
        Some(u64_to_ordered_i64(self as u64))
    }
}

impl IntoGuidanceI64 for f32 {
    #[inline]
    fn into_guidance_i64(self) -> Option<i64> {
        f32_to_ordered_i64(self)
    }
}

impl IntoGuidanceI64 for f64 {
    #[inline]
    fn into_guidance_i64(self) -> Option<i64> {
        f64_to_ordered_i64(self)
    }
}

/// Asserts `left < right` and guides the explorer to maximize `left - right` (pushing toward violation).
#[macro_export]
macro_rules! always_lt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::always(__host, __id, __l < __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, true, __gl, __gr);
        }
    }};
}

/// Asserts `left <= right` and guides the explorer to maximize `left - right`.
#[macro_export]
macro_rules! always_le {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::always(__host, __id, __l <= __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, true, __gl, __gr);
        }
    }};
}

/// Asserts `left > right` and guides the explorer to minimize `left - right` (pushing toward violation).
#[macro_export]
macro_rules! always_gt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::always(__host, __id, __l > __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, false, __gl, __gr);
        }
    }};
}

/// Asserts `left >= right` and guides the explorer to minimize `left - right`.
#[macro_export]
macro_rules! always_ge {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::always(__host, __id, __l >= __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, false, __gl, __gr);
        }
    }};
}

/// Reachability assertion `left > right` that guides the explorer to maximize `left - right`.
#[macro_export]
macro_rules! sometimes_gt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::sometimes(__host, __id, __l > __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, true, __gl, __gr);
        }
    }};
}

/// Reachability assertion `left < right` that guides the explorer to minimize `left - right`.
#[macro_export]
macro_rules! sometimes_lt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        let __host = &mut *($host);
        $crate::DetHost::sometimes(__host, __id, __l < __r);
        if let (Some(__gl), Some(__gr)) = (
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        ) {
            $crate::DetHost::guide_numeric(__host, __id, false, __gl, __gr);
        }
    }};
}

/// Reachability assertion requiring all conditions to hold simultaneously, guiding on satisfied count.
#[macro_export]
macro_rules! sometimes_all {
    ($host:expr, $id:expr, $($cond:expr),+ $(,)?) => {{
        let __id: &str = $id;
        let mut __true_cnt: u32 = 0;
        let mut __false_cnt: u32 = 0;
        $(
            if $cond {
                __true_cnt += 1;
            } else {
                __false_cnt += 1;
            }
        )+
        let __host = &mut *($host);
        $crate::DetHost::sometimes(__host, __id, __false_cnt == 0);
        $crate::DetHost::guide_assertion_delta(
            __host,
            __id,
            $crate::AssertionDelta {
                true_inc: __true_cnt,
                false_inc: __false_cnt,
                maximize_true: true,
            },
        );
    }};
}

/// Safety assertion requiring at least one condition to hold, guiding toward all-false states.
#[macro_export]
macro_rules! always_some {
    ($host:expr, $id:expr, $($cond:expr),+ $(,)?) => {{
        let __id: &str = $id;
        let mut __true_cnt: u32 = 0;
        let mut __false_cnt: u32 = 0;
        $(
            if $cond {
                __true_cnt += 1;
            } else {
                __false_cnt += 1;
            }
        )+
        let __host = &mut *($host);
        $crate::DetHost::always(__host, __id, __true_cnt > 0);
        // Report truthful true_inc/false_inc counts and set maximize_true = false so the
        // explorer maximizes unsatisfied clauses toward the all-false violation state.
        $crate::DetHost::guide_assertion_delta(
            __host,
            __id,
            $crate::AssertionDelta {
                true_inc: __true_cnt,
                false_inc: __false_cnt,
                maximize_true: false,
            },
        );
    }};
}

/// Zero-dependency deterministic ChaCha8 PRNG used by [`MockHost`].
#[cfg(any(test, feature = "std"))]
#[derive(Debug, Clone)]
struct MiniChaCha8 {
    key: [u32; 8],
    nonce: [u32; 2],
    counter: u64,
    buf: [u32; 16],
    buf_idx: usize,
}

#[cfg(any(test, feature = "std"))]
impl MiniChaCha8 {
    fn from_seed(seed: u64, stream: u64) -> Self {
        let mut key = [0u32; 8];
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        for slot in &mut key {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            *slot = z as u32;
        }
        Self {
            key,
            nonce: [stream as u32, (stream >> 32) as u32],
            counter: 0,
            buf: [0u32; 16],
            buf_idx: 16,
        }
    }

    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn refill(&mut self) {
        let init = [
            0x6170_7865,
            0x3320_646E,
            0x7962_2D32,
            0x6B20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter as u32,
            (self.counter >> 32) as u32,
            self.nonce[0],
            self.nonce[1],
        ];
        let mut s = init;
        for _ in 0..4 {
            Self::quarter_round(&mut s, 0, 4, 8, 12);
            Self::quarter_round(&mut s, 1, 5, 9, 13);
            Self::quarter_round(&mut s, 2, 6, 10, 14);
            Self::quarter_round(&mut s, 3, 7, 11, 15);
            Self::quarter_round(&mut s, 0, 5, 10, 15);
            Self::quarter_round(&mut s, 1, 6, 11, 12);
            Self::quarter_round(&mut s, 2, 7, 8, 13);
            Self::quarter_round(&mut s, 3, 4, 9, 14);
        }
        for i in 0..16 {
            self.buf[i] = s[i].wrapping_add(init[i]);
        }
        self.counter = self.counter.wrapping_add(1);
        self.buf_idx = 0;
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.buf_idx >= 16 {
            self.refill();
        }
        let w = self.buf[self.buf_idx];
        self.buf_idx += 1;
        w
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let lo = u64::from(self.next_u32());
        let hi = u64::from(self.next_u32());
        lo | (hi << 32)
    }

    #[inline]
    fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        const SPAN: u64 = 1_000_000;
        let threshold = SPAN.wrapping_neg() % SPAN;
        let mut m = u128::from(self.next_u64()) * u128::from(SPAN);
        let mut lo = m as u64;
        while lo < threshold {
            m = u128::from(self.next_u64()) * u128::from(SPAN);
            lo = m as u64;
        }
        ((m >> 64) as u64) < u64::from(ppm)
    }
}

/// In-memory deterministic [`DetHost`] for native `cargo test` unit testing of a
/// [`DetStateMachine`] without compiling to WebAssembly.
#[cfg(any(test, feature = "std"))]
#[derive(Debug, Clone)]
pub struct MockHost {
    /// Simulated logical clock in milliseconds returned by [`DetHost::now_ms`].
    pub now_ms: i64,
    /// Optional explicit wall-clock override in nanoseconds returned by [`DetHost::realtime_ns`].
    /// When `None`, defaults to `now_ms * 1_000_000`.
    pub realtime_ns: Option<i64>,
    /// Guest ChaCha8 PRNG stream for `rand_u64()`.
    guest_rng: MiniChaCha8,
    /// Isolated ChaCha8 PRNG stream for [`DetHost::buggify`] so fault rolls never perturb `guest_rng`.
    fault_rng: MiniChaCha8,
    /// Outbound messages captured as `(dst, msg_type, term, key, val)`.
    pub sent: std::vec::Vec<(i32, i32, i32, i32, i32)>,
    /// Logged commits captured as `(term, key, val)`.
    pub commits: std::vec::Vec<(i32, i32, i32)>,
    /// Property IDs where [`DetHost::always`] observed `cond == false`.
    pub always_failures: std::vec::Vec<std::string::String>,
    /// Hit counters for [`DetHost::sometimes`] calls where `cond == true`.
    pub sometimes_hits: std::collections::BTreeMap<std::string::String, u64>,
    /// Property IDs where [`DetHost::unreachable`] was reached.
    pub unreachable_hits: std::vec::Vec<std::string::String>,
    /// Whether [`DetHost::buggify`] is active on this `MockHost` (defaults to `true` via [`MockHost::new`]).
    pub buggify_enabled: bool,
    /// Recorded numeric guidance signals `(id, maximize, left, right)`.
    pub guidance_numeric: std::vec::Vec<(std::string::String, bool, i64, i64)>,
    /// Recorded boolean guidance signals `(id, true_count, total_count)` (truthful counts).
    pub guidance_bool: std::vec::Vec<(std::string::String, u32, u32)>,
    /// Recorded directed boolean assertion deltas `(id, AssertionDelta)`.
    pub guidance_bool_deltas: std::vec::Vec<(std::string::String, AssertionDelta)>,
}

#[cfg(any(test, feature = "std"))]
impl MockHost {
    /// Creates a fresh `MockHost` starting at `t = 0 ms` with ChaCha8 PRNG streams derived from `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            now_ms: 0,
            realtime_ns: None,
            guest_rng: MiniChaCha8::from_seed(seed, 0),
            fault_rng: MiniChaCha8::from_seed(seed, 1),
            sent: std::vec::Vec::new(),
            commits: std::vec::Vec::new(),
            always_failures: std::vec::Vec::new(),
            sometimes_hits: std::collections::BTreeMap::new(),
            unreachable_hits: std::vec::Vec::new(),
            buggify_enabled: true,
            guidance_numeric: std::vec::Vec::new(),
            guidance_bool: std::vec::Vec::new(),
            guidance_bool_deltas: std::vec::Vec::new(),
        }
    }
}

#[cfg(any(test, feature = "std"))]
impl Default for MockHost {
    fn default() -> Self {
        Self::new(1)
    }
}

#[cfg(any(test, feature = "std"))]
impl DetHost for MockHost {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn realtime_ns(&mut self) -> i64 {
        self.realtime_ns
            .unwrap_or_else(|| self.now_ms.saturating_mul(1_000_000))
    }

    fn rand_u64(&mut self) -> u64 {
        self.guest_rng.next_u64()
    }

    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32) {
        self.sent.push((dst, msg_type, term, key, val));
    }

    fn commit(&mut self, term: i32, key: i32, val: i32) {
        self.commits.push((term, key, val));
    }

    fn always(&mut self, id: &str, cond: bool) {
        if !cond {
            self.always_failures.push(std::string::String::from(id));
        }
    }

    fn sometimes(&mut self, id: &str, cond: bool) {
        if cond {
            *self
                .sometimes_hits
                .entry(std::string::String::from(id))
                .or_insert(0) += 1;
        }
    }

    fn unreachable(&mut self, id: &str) {
        self.unreachable_hits.push(std::string::String::from(id));
    }

    fn buggify(&mut self, _id: &str, ppm: u32) -> bool {
        if !self.buggify_enabled {
            return false;
        }
        self.fault_rng.chance_ppm(ppm)
    }

    fn guide_numeric(&mut self, id: &str, maximize: bool, left: i64, right: i64) {
        self.guidance_numeric
            .push((std::string::String::from(id), maximize, left, right));
    }

    fn guide_bool(&mut self, id: &str, true_count: u32, total_count: u32) {
        self.guidance_bool
            .push((std::string::String::from(id), true_count, total_count));
        self.guidance_bool_deltas.push((
            std::string::String::from(id),
            AssertionDelta {
                true_inc: true_count,
                false_inc: total_count.saturating_sub(true_count),
                maximize_true: true,
            },
        ));
    }

    fn guide_bool_directed(
        &mut self,
        id: &str,
        maximize_true: bool,
        true_count: u32,
        total_count: u32,
    ) {
        self.guidance_bool
            .push((std::string::String::from(id), true_count, total_count));
        self.guidance_bool_deltas.push((
            std::string::String::from(id),
            AssertionDelta {
                true_inc: true_count,
                false_inc: total_count.saturating_sub(true_count),
                maximize_true,
            },
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct EchoActor {
        id: i32,
        num_nodes: i32,
        bug_mode: i32,
        ticks: i32,
    }

    impl DetStateMachine for EchoActor {
        fn init(&mut self, node_id: i32, num_nodes: i32, bug_mode: i32) {
            self.id = node_id;
            self.num_nodes = num_nodes;
            self.bug_mode = bug_mode;
        }

        fn on_tick<H: DetHost>(&mut self, host: &mut H) {
            self.ticks += 1;
            let now = host.now_ms() as i32;
            let next = if self.num_nodes > 0 {
                (self.id + 1) % self.num_nodes
            } else {
                self.id + 1
            };
            host.send(next, 1, self.ticks, now, self.bug_mode);
        }

        fn on_message<H: DetHost>(&mut self, host: &mut H, msg: Msg) {
            host.commit(msg.term, msg.key, msg.val);
        }

        fn on_client_write<H: DetHost>(&mut self, host: &mut H, key: i32, val: i32) -> i32 {
            if self.bug_mode == 99 {
                panic!("injected native unwind panic for poison recovery test");
            }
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

    #[test]
    fn mock_host_seed_zero_never_locks_up_prng() {
        let mut host = MockHost::new(0);
        let a = host.rand_u64();
        let b = host.rand_u64();
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn mock_host_distinct_seeds_diverge() {
        let mut h1 = MockHost::new(1);
        let mut h2 = MockHost::new(2);
        assert_ne!(h1.rand_u64(), h2.rand_u64());
    }

    #[test]
    fn state_cell_lazily_initializes_and_retains_mutations() {
        let cell: StateCell<EchoActor> = StateCell::default();
        cell.with(|a| a.init(2, 5, 1));
        let (id, num, bug) = cell.with(|a| (a.id, a.num_nodes, a.bug_mode));
        assert_eq!((id, num, bug), (2, 5, 1));
    }

    #[test]
    fn numeric_and_boolean_guidance_macros_emit_assertions_and_margins() {
        let mut h = MockHost::new(9);
        always_lt!(&mut h, "queue_bound", 7, 10);
        always_lt!(&mut h, "queue_bound", 12, 10);
        always_gt!(&mut h, "quorum_min", 3, 1);
        sometimes_gt!(&mut h, "term_high", 5, 4);
        sometimes_all!(&mut h, "all_ready", true, false, true);
        sometimes_all!(&mut h, "all_ready", true, true, true);
        always_some!(&mut h, "some_alive", false, false);

        assert_eq!(h.always_failures, vec!["queue_bound", "some_alive"]);
        assert_eq!(h.sometimes_hits.get("term_high"), Some(&1));
        assert_eq!(h.sometimes_hits.get("all_ready"), Some(&1));
        assert_eq!(h.guidance_numeric.len(), 4);
        assert_eq!(h.guidance_numeric[0], ("queue_bound".into(), true, 7, 10));
        assert_eq!(h.guidance_numeric[2], ("quorum_min".into(), false, 3, 1));
        assert_eq!(h.guidance_bool.len(), 3);
        assert_eq!(h.guidance_bool[0], ("all_ready".into(), 2, 3));
        assert_eq!(h.guidance_bool[2], ("some_alive".into(), 0, 2));
        assert_eq!(
            h.guidance_bool_deltas[0],
            (
                "all_ready".into(),
                AssertionDelta {
                    true_inc: 2,
                    false_inc: 1,
                    maximize_true: true,
                }
            )
        );
        assert_eq!(
            h.guidance_bool_deltas[2],
            (
                "some_alive".into(),
                AssertionDelta {
                    true_inc: 0,
                    false_inc: 2,
                    maximize_true: false,
                }
            )
        );
    }

    #[test]
    fn wasm_host_native_fallback_is_safe_noop() {
        let mut host = WasmHost;
        assert_eq!(host.now_ms(), 0);
        assert_eq!(host.rand_u64(), 0);
        host.send(1, 2, 3, 4, 5);
        host.commit(1, 2, 3);
    }

    #[test]
    fn multi_actor_ring_routes_messages_deterministically() {
        let mut actors = [
            EchoActor::default(),
            EchoActor::default(),
            EchoActor::default(),
        ];
        for (i, a) in actors.iter_mut().enumerate() {
            a.init(i as i32, 3, 0);
        }
        let mut host = MockHost::new(99);
        host.now_ms = 50;
        actors[0].on_tick(&mut host);
        let (dst, msg_type, term, key, val) = host.sent.pop().unwrap();
        assert_eq!(dst, 1);
        actors[dst as usize].on_message(
            &mut host,
            Msg {
                src: 0,
                msg_type,
                term,
                key,
                val,
            },
        );
        assert_eq!(host.commits, std::vec![(1, 50, 0)]);
    }

    mod exported_abi_check {
        use super::*;
        crate::export_det_state_machine!(EchoActor);

        static EXPORTED_ABI_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        #[test]
        fn macro_exported_entrypoints_execute_cleanly() {
            let _guard = EXPORTED_ABI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            init(0, 3, 0);
            on_tick();
            on_message(1, 2, 3, 4, 5);
            assert_eq!(on_client_write(10, 20), 1);
        }

        #[test]
        fn exported_init_resets_state_cell_on_reinit() {
            let _guard = EXPORTED_ABI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            init(1, 3, 0);
            on_tick();
            on_tick();
            assert_eq!(
                __DETWASM_STATE.with(|s| (s.id, s.num_nodes, s.bug_mode, s.ticks)),
                (1, 3, 0, 2)
            );
            init(2, 5, 1);
            assert_eq!(
                __DETWASM_STATE.with(|s| (s.id, s.num_nodes, s.bug_mode, s.ticks)),
                (2, 5, 1, 0)
            );
            assert_eq!(on_client_write(1, 2), 1);
        }

        #[test]
        fn exported_c_unwind_panic_poisons_and_init_recovers_cleanly() {
            let _guard = EXPORTED_ABI_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            init(7, 3, 99);
            let res = std::panic::catch_unwind(|| {
                let _ = on_client_write(1, 2);
            });
            assert!(
                res.is_err(),
                "bug_mode=99 must unwind across extern C-unwind"
            );
            assert_eq!(
                __DETWASM_STATE.try_with(|s| s.id),
                Err(StateError::Poisoned),
                "unwinding panic must poison StateCell"
            );
            init(8, 4, 0);
            assert_eq!(
                __DETWASM_STATE.try_with(|s| (s.id, s.num_nodes, s.ticks)),
                Ok((8, 4, 0))
            );
            assert_eq!(on_client_write(1, 2), 1);
        }
    }

    #[test]
    fn property_and_buggify_macros_work_deterministically_on_mock_host() {
        let mut h1 = MockHost::new(42);
        let mut h2 = MockHost::new(42);

        always!(&mut h1, "term_monotonic", true);
        always!(&mut h1, "no_split_brain", false);
        sometimes!(&mut h1, "leader_stepped_down", true);
        sometimes!(&mut h1, "leader_stepped_down", false);
        det_unreachable!(&mut h1, "corrupt_state");

        assert_eq!(h1.always_failures, vec!["no_split_brain"]);
        assert_eq!(h1.sometimes_hits.get("leader_stepped_down"), Some(&1));
        assert_eq!(h1.unreachable_hits, vec!["corrupt_state"]);

        let mut hits1 = 0u32;
        let mut hits2 = 0u32;
        for _ in 0..200 {
            if buggify!(&mut h1, "drop_vote", 250_000) {
                hits1 += 1;
            }
            if buggify!(&mut h2, "drop_vote", 250_000) {
                hits2 += 1;
            }
        }
        assert_eq!(hits1, hits2);
        assert!(hits1 > 10 && hits1 < 100);
    }

    #[test]
    fn mock_host_buggify_does_not_perturb_guest_rng() {
        let mut h_clean = MockHost::new(77);
        let mut h_buggify = MockHost::new(77);
        for _ in 0..50 {
            let _ = buggify!(&mut h_buggify, "isolated_fault", 500_000);
        }
        for _ in 0..10 {
            assert_eq!(h_clean.rand_u64(), h_buggify.rand_u64());
        }
    }

    #[test]
    fn guidance_macros_preserve_unsigned_float_comparisons_and_single_eval() {
        let mut h = MockHost::new(11);
        let big: u64 = (i64::MAX as u64) + 100;
        always_gt!(&mut h, "u64_gt", big, 1u64);
        always_lt!(&mut h, "f64_lt", 0.25_f64, 0.75_f64);
        assert!(h.always_failures.is_empty());

        let mut host_evals = 0u32;
        let mut id_evals = 0u32;
        always_le!(
            {
                host_evals += 1;
                &mut h
            },
            {
                id_evals += 1;
                "single_eval"
            },
            5u32,
            10u32
        );
        assert_eq!(host_evals, 1);
        assert_eq!(id_evals, 1);
    }

    #[test]
    fn fractional_f64_guidance_preserves_ordering_instead_of_collapsing_to_zero() {
        let mut h = MockHost::new(33);
        always_lt!(&mut h, "frac_margin", 0.25_f64, 0.75_f64);
        always_gt!(&mut h, "neg_frac_margin", 0.1_f64, -0.1_f64);
        assert!(h.always_failures.is_empty());
        assert_eq!(h.guidance_numeric.len(), 2);
        assert!(
            h.guidance_numeric[0].2 < h.guidance_numeric[0].3,
            "0.25 must map strictly below 0.75"
        );
        assert!(
            h.guidance_numeric[1].2 > h.guidance_numeric[1].3,
            "0.1 must map strictly above -0.1"
        );
    }

    #[test]
    fn state_cell_detects_reentrancy_and_recovers_poison_on_reset() {
        let cell: StateCell<EchoActor> = StateCell::new();
        let reentrant = cell.with(|_| cell.try_with(|_| ()));
        assert_eq!(reentrant, Err(StateError::Reentrant));

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cell.with(|_| panic!("boom"));
        }));
        assert!(res.is_err());
        assert_eq!(cell.try_with(|_| ()), Err(StateError::Poisoned));

        // Re-initializing via reset recovers cleanly from poisoned state.
        let recovered = cell.try_reset_and_with(|a| {
            a.init(4, 5, 0);
            a.id
        });
        assert_eq!(recovered, Ok(4));
        assert_eq!(cell.try_with(|a| a.id), Ok(4));
    }

    #[test]
    fn state_cell_handles_multithreaded_contention_without_panics() {
        let cell = std::sync::Arc::new(StateCell::<EchoActor>::new());
        let mut handles = std::vec::Vec::new();
        for _ in 0..4 {
            let c = std::sync::Arc::clone(&cell);
            handles.push(std::thread::spawn(move || {
                for _ in 0..500 {
                    c.with(|a| {
                        a.ticks += 1;
                    });
                }
            }));
        }
        for h in handles {
            h.join().expect("contending thread must never panic");
        }
        assert_eq!(cell.with(|a| a.ticks), 2000);
    }

    #[test]
    fn nan_float_guidance_never_poisons_numeric_extrema() {
        let mut h = MockHost::new(55);
        sometimes_gt!(&mut h, "ratio_high", 0.5_f64, 1.0_f64);
        sometimes_gt!(&mut h, "ratio_high", f64::NAN, 1.0_f64);
        sometimes_lt!(&mut h, "ratio_low", 1.0_f32, f32::NAN);
        always_lt!(&mut h, "bound_f64", f64::NAN, 10.0_f64);
        assert_eq!(h.always_failures, vec!["bound_f64"]);
        assert!(h.sometimes_hits.is_empty());
        assert_eq!(h.guidance_numeric.len(), 1);
        assert_eq!(h.guidance_numeric[0].0, "ratio_high");
        assert!(f64_to_ordered_i64(f64::NAN).is_none());
        assert!(f32_to_ordered_i64(f32::NAN).is_none());
        assert!(WIT_CONTRACT.contains("detwasm:sim@0.4.0"));
    }

    #[test]
    fn state_cell_reset_recovers_stale_borrowed_state_after_aborted_trap() {
        use core::sync::atomic::Ordering;
        let cell: StateCell<EchoActor> = StateCell::new();
        cell.with(|a| a.init(3, 5, 0));

        // Simulate a wasm32 panic=abort trap leaving `StateCell` in a stale borrowed state
        // without running Drop.
        cell.state
            .store(StateCell::<EchoActor>::STALE_BORROWED, Ordering::Release);

        // Non-reset access still fails fast to protect against half-mutated state.
        assert_eq!(cell.try_with(|a| a.id), Err(StateError::Reentrant));

        // Reset (`init()`) clears stale borrowed state and reinitializes cleanly.
        let recovered = cell.try_reset_and_with(|a| {
            a.init(9, 4, 0);
            (a.id, a.num_nodes, a.ticks)
        });
        assert_eq!(recovered, Ok((9, 4, 0)));
        assert_eq!(cell.try_with(|a| a.id), Ok(9));

        // Live same-thread re-entrancy on reset must still be rejected to prevent `&mut T` aliasing.
        let live_reentrant = cell.with(|_| cell.try_reset_and_with(|_| ()));
        assert_eq!(live_reentrant, Err(StateError::Reentrant));
    }

    #[test]
    fn guidance_macros_allow_operands_that_borrow_host() {
        let mut host = MockHost::new(123);
        host.now_ms = 50;

        always_lt!(&mut host, "lt_clock", host.now_ms(), 100);
        always_le!(&mut host, "le_clock", host.now_ms(), 50);
        always_gt!(&mut host, "gt_clock", host.now_ms(), 10);
        always_ge!(&mut host, "ge_clock", host.now_ms(), 50);
        sometimes_gt!(&mut host, "sgt_clock", host.now_ms(), 25);
        sometimes_lt!(&mut host, "slt_clock", host.now_ms(), 75);
        sometimes_all!(
            &mut host,
            "sall_host",
            host.now_ms() == 50,
            host.rand_u64() != 0
        );
        always_some!(
            &mut host,
            "asome_host",
            host.now_ms() < 0,
            host.now_ms() == 50
        );

        assert!(host.always_failures.is_empty());
        assert_eq!(host.guidance_numeric.len(), 6);
        assert_eq!(host.guidance_bool_deltas.len(), 2);
        assert_eq!(host.sometimes_hits.get("sall_host"), Some(&1));
    }

    #[test]
    fn det_host_mut_ref_forwards_guide_assertion_delta() {
        let mut host = MockHost::new(7);
        let mut host_ref: &mut MockHost = &mut host;
        sometimes_all!(&mut host_ref, "fwd_all", true, false);
        always_some!(&mut host_ref, "fwd_some", false, false);

        assert_eq!(
            host.guidance_bool_deltas,
            std::vec![
                (
                    std::string::String::from("fwd_all"),
                    AssertionDelta {
                        true_inc: 1,
                        false_inc: 1,
                        maximize_true: true,
                    },
                ),
                (
                    std::string::String::from("fwd_some"),
                    AssertionDelta {
                        true_inc: 0,
                        false_inc: 2,
                        maximize_true: false,
                    },
                ),
            ]
        );
    }

    #[test]
    fn b10_state_cell_default_panic_does_not_poison_and_mock_host_realtime_override() {
        struct PanicDefault;
        impl Default for PanicDefault {
            fn default() -> Self {
                panic!("default boom");
            }
        }
        let cell = StateCell::<PanicDefault>::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = cell.try_with(|_| ());
        }));
        assert!(res.is_err());
        // Cell must NOT be poisoned because `T::default()` panicked before state mutation.
        assert_ne!(
            cell.state.load(core::sync::atomic::Ordering::Acquire),
            StateCell::<()>::POISONED
        );

        let mut h = MockHost::new(9);
        h.now_ms = 50;
        assert_eq!(h.realtime_ns(), 50_000_000);
        h.realtime_ns = Some(12_345);
        assert_eq!(h.realtime_ns(), 12_345);
    }
}
