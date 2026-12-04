// The allocator internals are only reachable where it is installed (see `INSTALLED`).
#![cfg_attr(not(any(target_os = "android", feature = "heap-telemetry")), allow(dead_code))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

struct RuntimeAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static BOA_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

const TAG_RUST: usize = 0;
const TAG_BOA: usize = 1;

thread_local! {
    static IN_BOA_SCOPE: Cell<bool> = const { Cell::new(false) };
}

pub struct BoaScopeGuard {
    prev: bool,
}

impl BoaScopeGuard {
    pub fn enter() -> Self {
        let prev = IN_BOA_SCOPE.try_with(|c| c.replace(true)).unwrap_or(false);
        Self { prev }
    }
}

impl Drop for BoaScopeGuard {
    fn drop(&mut self) {
        let _ = IN_BOA_SCOPE.try_with(|c| c.set(self.prev));
    }
}

#[inline]
fn header_layout(layout: Layout) -> Option<(Layout, usize)> {
    let offset = layout.align().max(size_of::<usize>());
    let total = offset.checked_add(layout.size())?;
    let padded = Layout::from_size_align(total, offset).ok()?;
    Some((padded, offset))
}

#[inline]
fn current_tag() -> usize {
    if IN_BOA_SCOPE.try_with(Cell::get).unwrap_or(false) {
        TAG_BOA
    } else {
        TAG_RUST
    }
}

/// The counting allocator is the process-wide allocator only on Android (where the runtime is the
/// `cdylib` loaded by the app) or when the `heap-telemetry` feature is enabled. Host binaries that
/// link this crate as an `rlib` (CLI, MCP server) keep the system allocator by default.
pub const INSTALLED: bool = cfg!(any(target_os = "android", feature = "heap-telemetry"));

#[cfg(any(target_os = "android", feature = "heap-telemetry"))]
#[global_allocator]
static ALLOCATOR: RuntimeAllocator = RuntimeAllocator;

unsafe impl GlobalAlloc for RuntimeAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some((padded, offset)) = header_layout(layout) else {
            return ptr::null_mut();
        };
        let base = unsafe { System.alloc(padded) };
        if base.is_null() {
            return ptr::null_mut();
        }
        let tag = current_tag();
        let user_ptr = unsafe { base.add(offset) };
        unsafe {
            ptr::write((user_ptr.sub(size_of::<usize>())) as *mut usize, tag);
        }
        LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        if tag == TAG_BOA {
            BOA_LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        user_ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let Some((padded, offset)) = header_layout(layout) else {
            return ptr::null_mut();
        };
        let base = unsafe { System.alloc_zeroed(padded) };
        if base.is_null() {
            return ptr::null_mut();
        }
        let tag = current_tag();
        let user_ptr = unsafe { base.add(offset) };
        unsafe {
            ptr::write((user_ptr.sub(size_of::<usize>())) as *mut usize, tag);
        }
        LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        if tag == TAG_BOA {
            BOA_LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        user_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some((padded, offset)) = header_layout(layout) else {
            return;
        };
        let tag = unsafe { ptr::read((ptr.sub(size_of::<usize>())) as *const usize) };
        let base = unsafe { ptr.sub(offset) };
        unsafe { System.dealloc(base, padded) };
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        if tag == TAG_BOA {
            BOA_LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, new_size: usize) -> *mut u8 {
        let Some((old_padded, offset)) = header_layout(old) else {
            return ptr::null_mut();
        };
        let Some(total_new) = offset.checked_add(new_size) else {
            return ptr::null_mut();
        };
        let tag = unsafe { ptr::read((ptr.sub(size_of::<usize>())) as *const usize) };
        let old_base = unsafe { ptr.sub(offset) };
        let new_base = unsafe { System.realloc(old_base, old_padded, total_new) };
        if new_base.is_null() {
            return ptr::null_mut();
        }
        if new_size >= old.size() {
            let delta = new_size - old.size();
            LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
            if tag == TAG_BOA {
                BOA_LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
            }
        } else {
            let delta = old.size() - new_size;
            LIVE_BYTES.fetch_sub(delta, Ordering::Relaxed);
            if tag == TAG_BOA {
                BOA_LIVE_BYTES.fetch_sub(delta, Ordering::Relaxed);
            }
        }
        unsafe { new_base.add(offset) }
    }
}

/// Live bytes allocated through the counting allocator, or `None` when it is not installed.
pub fn allocated_bytes() -> Option<u64> {
    INSTALLED.then(|| LIVE_BYTES.load(Ordering::Relaxed) as u64)
}

/// Live bytes allocated on threads while inside a [`BoaScopeGuard`] (Boa evaluation, host
/// bindings called from JS, and their transient Rust allocations). This is an attribution by
/// call scope, not a walk of the Boa GC heap.
pub fn boa_allocated_bytes() -> Option<u64> {
    INSTALLED.then(|| BOA_LIVE_BYTES.load(Ordering::Relaxed) as u64)
}
