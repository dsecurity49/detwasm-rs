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

/// Fixed-layout wire message delivered between actors in `SimCluster`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// Draws a deterministic 64-bit pseudorandom integer from the node's isolated stream.
    fn rand_u64(&mut self) -> u64;
    /// Enqueues a wire message for delivery to `dst` through the simulated network.
    fn send(&mut self, dst: i32, msg_type: i32, term: i32, key: i32, val: i32);
    /// Records a protocol commit event visible to `detwasm-verify` safety oracles.
    fn commit(&mut self, term: i32, key: i32, val: i32);

    /// Asserts a safety invariant that must hold on every evaluation (`cond == true`).
    fn always(&mut self, _id: &str, _cond: bool) {}

    /// Records a reachability property that should evaluate to `true` at least once across a swarm.
    fn sometimes(&mut self, _id: &str, _cond: bool) {}

    /// Marks a code path as unreachable; hitting it immediately records a safety violation.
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

    /// Emits a boolean conjunction guidance signal (`true_count` satisfied out of `total_count`).
    fn guide_bool(&mut self, _id: &str, _true_count: u32, _total_count: u32) {}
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
#[derive(Default)]
pub struct WasmHost;

#[cfg(target_arch = "wasm32")]
mod ffi {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        pub fn clock_now() -> i64;
        pub fn rand_u64() -> i64;
        pub fn send_msg(dst: i32, msg_type: i32, term: i32, key: i32, val: i32) -> i32;
        pub fn log_commit(term: i32, key: i32, val: i32);
        pub fn det_always(ptr: i32, len: i32, cond: i32);
        pub fn det_sometimes(ptr: i32, len: i32, cond: i32);
        pub fn det_unreachable(ptr: i32, len: i32);
        pub fn det_buggify(ptr: i32, len: i32, ppm: i32) -> i32;
        pub fn det_guide_numeric(ptr: i32, len: i32, maximize: i32, left: i64, right: i64);
        pub fn det_guide_bool(ptr: i32, len: i32, true_count: i32, total_count: i32);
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
}

/// Static state container used by [`export_det_state_machine!`].
///
/// Uses `std::sync::Mutex` on native `std`/`test` builds, `core::cell::RefCell` on single-threaded
/// `wasm32` (without `atomics`), and an `AtomicBool` spinlock on non-`wasm32` `no_std` or
/// `wasm32+atomics` targets so `Sync` is sound across all build configurations.
#[doc(hidden)]
#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
pub struct StateCell<T>(std::sync::Mutex<Option<T>>);

/// Static state container used by [`export_det_state_machine!`] on single-threaded `wasm32`.
#[doc(hidden)]
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
pub struct StateCell<T>(core::cell::RefCell<Option<T>>);

// SAFETY: Single-threaded `wasm32` without `atomics` cannot execute concurrently across threads,
// and `RefCell` dynamically prevents re-entrant `&mut T` aliasing.
#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
unsafe impl<T> Sync for StateCell<T> {}

/// Static state container used by [`export_det_state_machine!`] on `no_std` multi-thread-capable targets.
#[doc(hidden)]
#[cfg(not(any(
    all(not(target_arch = "wasm32"), any(test, feature = "std")),
    all(target_arch = "wasm32", not(target_feature = "atomics"))
)))]
pub struct StateCell<T> {
    locked: core::sync::atomic::AtomicBool,
    value: core::cell::UnsafeCell<Option<T>>,
}

// SAFETY: Access to `value` is serialized by `locked` with Acquire/Release ordering.
#[cfg(not(any(
    all(not(target_arch = "wasm32"), any(test, feature = "std")),
    all(target_arch = "wasm32", not(target_feature = "atomics"))
)))]
unsafe impl<T: Send> Sync for StateCell<T> {}

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "std")))]
impl<T: Default> StateCell<T> {
    /// Creates an uninitialized cell that lazily instantiates `T::default()` on first access.
    pub const fn new() -> Self {
        Self(std::sync::Mutex::new(None))
    }

    /// Borrows the inner state mutably for the duration of `f`.
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.get_or_insert_with(T::default);
        f(state)
    }

    /// Resets the inner state to `T::default()` and borrows it mutably for `f`.
    #[inline]
    pub fn reset_and_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.insert(T::default());
        f(state)
    }
}

#[cfg(all(target_arch = "wasm32", not(target_feature = "atomics")))]
impl<T: Default> StateCell<T> {
    /// Creates an uninitialized cell that lazily instantiates `T::default()` on first access.
    pub const fn new() -> Self {
        Self(core::cell::RefCell::new(None))
    }

    /// Borrows the inner state mutably for the duration of `f`.
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = self.0.borrow_mut();
        let state = guard.get_or_insert_with(T::default);
        f(state)
    }

    /// Resets the inner state to `T::default()` and borrows it mutably for `f`.
    #[inline]
    pub fn reset_and_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut guard = self.0.borrow_mut();
        let state = guard.insert(T::default());
        f(state)
    }
}

#[cfg(not(any(
    all(not(target_arch = "wasm32"), any(test, feature = "std")),
    all(target_arch = "wasm32", not(target_feature = "atomics"))
)))]
impl<T: Default> StateCell<T> {
    /// Creates an uninitialized cell that lazily instantiates `T::default()` on first access.
    pub const fn new() -> Self {
        Self {
            locked: core::sync::atomic::AtomicBool::new(false),
            value: core::cell::UnsafeCell::new(None),
        }
    }

    #[inline]
    fn with_slot<R>(&self, reset: bool, f: impl FnOnce(&mut T) -> R) -> R {
        use core::sync::atomic::Ordering;
        struct UnlockGuard<'a>(&'a core::sync::atomic::AtomicBool);
        impl Drop for UnlockGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = UnlockGuard(&self.locked);
        // SAFETY: `self.locked` guarantees exclusive mutable access until `_guard` drops.
        let slot = unsafe { &mut *self.value.get() };
        let state = if reset {
            slot.insert(T::default())
        } else {
            slot.get_or_insert_with(T::default)
        };
        f(state)
    }

    /// Borrows the inner state mutably for the duration of `f`.
    #[inline]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.with_slot(false, f)
    }

    /// Resets the inner state to `T::default()` and borrows it mutably for `f`.
    #[inline]
    pub fn reset_and_with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.with_slot(true, f)
    }
}

impl<T: Default> Default for StateCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Exports the four `detwasm-runtime` Core Actor C ABI entrypoints (`init`, `on_tick`,
/// `on_message`, `on_client_write`) for a [`DetStateMachine`] type.
#[macro_export]
macro_rules! export_det_state_machine {
    ($ty:ty) => {
        static __DETWASM_STATE: $crate::StateCell<$ty> = $crate::StateCell::new();

        #[unsafe(no_mangle)]
        pub extern "C" fn init(node_id: i32, num_nodes: i32, bug_mode: i32) {
            __DETWASM_STATE.reset_and_with(|s| {
                <$ty as $crate::DetStateMachine>::init(s, node_id, num_nodes, bug_mode)
            });
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn on_tick() {
            let mut host = $crate::WasmHost;
            __DETWASM_STATE.with(|s| <$ty as $crate::DetStateMachine>::on_tick(s, &mut host));
        }

        #[unsafe(no_mangle)]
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

        #[unsafe(no_mangle)]
        pub extern "C" fn on_client_write(key: i32, val: i32) -> i32 {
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

/// Saturating conversion into `i64` for numeric guidance signals without altering the
/// original typed comparison performed by [`always_lt!`], [`always_gt!`], etc.
#[doc(hidden)]
pub trait IntoGuidanceI64: Copy {
    /// Converts `self` into an `i64` margin coordinate with saturation on overflow.
    fn into_guidance_i64(self) -> i64;
}

macro_rules! impl_into_guidance_i64_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl IntoGuidanceI64 for $ty {
                #[inline]
                fn into_guidance_i64(self) -> i64 {
                    i64::try_from(self).unwrap_or_else(|_| {
                        if self > 0 { i64::MAX } else { i64::MIN }
                    })
                }
            }
        )+
    };
}

impl_into_guidance_i64_int!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

impl IntoGuidanceI64 for f32 {
    #[inline]
    fn into_guidance_i64(self) -> i64 {
        if self.is_nan() {
            0
        } else if self >= i64::MAX as f32 {
            i64::MAX
        } else if self <= i64::MIN as f32 {
            i64::MIN
        } else {
            self as i64
        }
    }
}

impl IntoGuidanceI64 for f64 {
    #[inline]
    fn into_guidance_i64(self) -> i64 {
        if self.is_nan() {
            0
        } else if self >= i64::MAX as f64 {
            i64::MAX
        } else if self <= i64::MIN as f64 {
            i64::MIN
        } else {
            self as i64
        }
    }
}

/// Asserts `left < right` and guides the explorer to maximize `left - right` (pushing toward violation).
#[macro_export]
macro_rules! always_lt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::always(__host, __id, __l < __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            true,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Asserts `left <= right` and guides the explorer to maximize `left - right`.
#[macro_export]
macro_rules! always_le {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::always(__host, __id, __l <= __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            true,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Asserts `left > right` and guides the explorer to minimize `left - right` (pushing toward violation).
#[macro_export]
macro_rules! always_gt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::always(__host, __id, __l > __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            false,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Asserts `left >= right` and guides the explorer to minimize `left - right`.
#[macro_export]
macro_rules! always_ge {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::always(__host, __id, __l >= __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            false,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Reachability assertion `left > right` that guides the explorer to maximize `left - right`.
#[macro_export]
macro_rules! sometimes_gt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::sometimes(__host, __id, __l > __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            true,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Reachability assertion `left < right` that guides the explorer to minimize `left - right`.
#[macro_export]
macro_rules! sometimes_lt {
    ($host:expr, $id:expr, $left:expr, $right:expr) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let __l = $left;
        let __r = $right;
        $crate::DetHost::sometimes(__host, __id, __l < __r);
        $crate::DetHost::guide_numeric(
            __host,
            __id,
            false,
            $crate::IntoGuidanceI64::into_guidance_i64(__l),
            $crate::IntoGuidanceI64::into_guidance_i64(__r),
        );
    }};
}

/// Reachability assertion requiring all conditions to hold simultaneously, guiding on satisfied count.
#[macro_export]
macro_rules! sometimes_all {
    ($host:expr, $id:expr, $($cond:expr),+ $(,)?) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let mut __true_cnt: u32 = 0;
        let mut __total_cnt: u32 = 0;
        $(
            __total_cnt += 1;
            if $cond {
                __true_cnt += 1;
            }
        )+
        $crate::DetHost::sometimes(__host, __id, __true_cnt == __total_cnt);
        $crate::DetHost::guide_bool(__host, __id, __true_cnt, __total_cnt);
    }};
}

/// Safety assertion requiring at least one condition to hold, guiding toward all-false states.
#[macro_export]
macro_rules! always_some {
    ($host:expr, $id:expr, $($cond:expr),+ $(,)?) => {{
        let __host = &mut *($host);
        let __id: &str = $id;
        let mut __true_cnt: u32 = 0;
        let mut __total_cnt: u32 = 0;
        $(
            __total_cnt += 1;
            if $cond {
                __true_cnt += 1;
            }
        )+
        $crate::DetHost::always(__host, __id, __true_cnt > 0);
        $crate::DetHost::guide_bool(__host, __id, __total_cnt.saturating_sub(__true_cnt), __total_cnt);
    }};
}

/// In-memory deterministic [`DetHost`] for native `cargo test` unit testing of a
/// [`DetStateMachine`] without compiling to WebAssembly.
#[cfg(any(test, feature = "std"))]
#[derive(Debug, Clone)]
pub struct MockHost {
    /// Simulated logical clock in milliseconds returned by [`DetHost::now_ms`].
    pub now_ms: i64,
    /// Internal xorshift64* PRNG state for guest `rand_u64()` (kept non-zero by [`MockHost::new`]).
    pub rng_state: u64,
    /// Isolated xorshift64* PRNG state for [`DetHost::buggify`] so fault rolls never perturb `rng_state`.
    pub fault_rng_state: u64,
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
    /// Recorded boolean guidance signals `(id, true_count, total_count)`.
    pub guidance_bool: std::vec::Vec<(std::string::String, u32, u32)>,
}

#[cfg(any(test, feature = "std"))]
impl MockHost {
    /// Creates a fresh `MockHost` starting at `t = 0 ms` with the given PRNG seed.
    ///
    /// A zero seed is clamped to `1` so xorshift64* never gets stuck at zero.
    pub fn new(seed: u64) -> Self {
        Self {
            now_ms: 0,
            rng_state: seed.max(1),
            fault_rng_state: (seed ^ 0x9E37_79B9_7F4A_7C15).max(1),
            sent: std::vec::Vec::new(),
            commits: std::vec::Vec::new(),
            always_failures: std::vec::Vec::new(),
            sometimes_hits: std::collections::BTreeMap::new(),
            unreachable_hits: std::vec::Vec::new(),
            buggify_enabled: true,
            guidance_numeric: std::vec::Vec::new(),
            guidance_bool: std::vec::Vec::new(),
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
        if !self.buggify_enabled || ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        let mut x = self.fault_rng_state.max(1);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.fault_rng_state = x;
        let roll = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (roll % 1_000_000) < u64::from(ppm)
    }

    fn guide_numeric(&mut self, id: &str, maximize: bool, left: i64, right: i64) {
        self.guidance_numeric
            .push((std::string::String::from(id), maximize, left, right));
    }

    fn guide_bool(&mut self, id: &str, true_count: u32, total_count: u32) {
        self.guidance_bool
            .push((std::string::String::from(id), true_count, total_count));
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
        assert_eq!(h.guidance_bool[2], ("some_alive".into(), 2, 2));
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

        #[test]
        fn macro_exported_entrypoints_execute_cleanly() {
            init(0, 3, 0);
            on_tick();
            on_message(1, 2, 3, 4, 5);
            assert_eq!(on_client_write(10, 20), 1);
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
    fn exported_init_resets_state_cell_on_reinit() {
        exported_abi_check::init(1, 3, 0);
        exported_abi_check::on_tick();
        exported_abi_check::on_tick();
        exported_abi_check::init(2, 3, 0);
        assert_eq!(exported_abi_check::on_client_write(1, 2), 1);
    }
}
