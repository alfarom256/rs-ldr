//! Process-wide `DynApi` behind a spinlock with panic-safe unlock.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::DynApi;

const UNINIT: u8 = 0;
const INITIALIZING: u8 = 1;
const READY: u8 = 2;

pub struct Global {
    init: AtomicU8,
    lock: AtomicBool,
    data: UnsafeCell<MaybeUninit<DynApi<32>>>,
}

unsafe impl Sync for Global {}

impl Global {
    pub const fn new() -> Self {
        Self {
            init: AtomicU8::new(UNINIT),
            lock: AtomicBool::new(false),
            data: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

static GLOBAL: Global = Global::new();

fn ensure_init() {
    if GLOBAL.init.load(Ordering::Acquire) == READY {
        return;
    }
    match GLOBAL.init.compare_exchange(
        UNINIT,
        INITIALIZING,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => {
            unsafe {
                (*GLOBAL.data.get()).write(DynApi::new());
            }
            GLOBAL.init.store(READY, Ordering::Release);
        }
        Err(_) => {
            while GLOBAL.init.load(Ordering::Acquire) != READY {
                core::hint::spin_loop();
            }
        }
    }
}

struct LockGuard;

impl Drop for LockGuard {
    fn drop(&mut self) {
        GLOBAL.lock.store(false, Ordering::Release);
    }
}

/// Runs `f` with exclusive access to the process-wide `DynApi`.
///
/// Not reentrant: nested `with()` from the same thread spins forever.
/// Panic in `f` releases the lock (unless `panic = abort`).
pub fn with<F, R>(f: F) -> R
where
    F: FnOnce(&mut DynApi<32>) -> R,
{
    ensure_init();
    loop {
        if GLOBAL
            .lock
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
        core::hint::spin_loop();
    }
    let _guard = LockGuard;
    let api = unsafe { (*GLOBAL.data.get()).assume_init_mut() };
    f(api)
}
