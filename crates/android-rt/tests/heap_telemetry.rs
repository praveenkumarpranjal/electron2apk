//! Exercises the counting global allocator. Run with:
//! `cargo test -p android-rt --features heap-telemetry --test heap_telemetry`
#![cfg(feature = "heap-telemetry")]

use electron2apk_rt::memory::{allocated_bytes, boa_allocated_bytes, BoaScopeGuard, INSTALLED};
use std::alloc::{alloc, dealloc, realloc, Layout};

#[test]
fn boa_scope_attribution_tracks_alloc_realloc_and_free_across_alignments() {
    assert!(INSTALLED);
    for align in [1usize, 8, 16, 64, 4096] {
        let layout = Layout::from_size_align(1000, align).unwrap();
        let before = boa_allocated_bytes().unwrap();
        let p = {
            let _g = BoaScopeGuard::enter();
            unsafe { alloc(layout) }
        };
        assert!(!p.is_null());
        assert_eq!(p as usize % align, 0, "alignment {align} not honored");
        unsafe { p.write_bytes(0xAB, 1000) };
        // Other threads in the test binary may allocate concurrently, so compare with slack.
        assert!(boa_allocated_bytes().unwrap() >= before + 1000);
        // Growing outside the scope keeps the Boa attribution of the block.
        let q = unsafe { realloc(p, layout, 5000) };
        assert!(!q.is_null());
        assert_eq!(q as usize % align, 0);
        assert_eq!(unsafe { *q.add(999) }, 0xAB, "realloc lost contents");
        assert!(boa_allocated_bytes().unwrap() >= before + 5000);
        unsafe { dealloc(q, Layout::from_size_align(5000, align).unwrap()) };
    }
    // Allocations outside a scope count toward the total but not toward Boa.
    let total_before = allocated_bytes().unwrap();
    let v: Vec<u8> = vec![1; 1 << 20];
    assert!(allocated_bytes().unwrap() >= total_before + (1 << 20));
    drop(v);
}
