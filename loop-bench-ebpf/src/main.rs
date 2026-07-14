#![no_std]
#![no_main]

use core::{
    ffi::{c_int, c_void},
    ptr::{read_volatile, write_volatile},
};

use aya_ebpf::{
    helpers::{bpf_ktime_get_ns, bpf_loop},
    macros::kprobe,
    programs::ProbeContext,
};
use aya_log_ebpf::info;

const ITERATIONS: u32 = 10_000;

#[kprobe]
pub fn bench_native_loop(ctx: ProbeContext) -> u32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let mut sum: u64 = 0;

    for i in 0..ITERATIONS {
        unsafe {
            write_volatile(&mut sum, read_volatile(&sum) + i as u64);
        }
    }

    let end = unsafe { bpf_ktime_get_ns() };
    info!(&ctx, "native loop: {} ns", end - start);

    0
}

unsafe extern "C" fn bpf_loop_callback(i: u32, ctx: *mut c_void) -> c_int {
    let sum = ctx as *mut u64;

    unsafe {
        write_volatile(sum, read_volatile(sum) + i as u64);
    }

    0
}

#[kprobe]
pub fn bench_bpf_loop(ctx: ProbeContext) -> u32 {
    let start = unsafe { bpf_ktime_get_ns() };
    let mut sum: u64 = 0;
    let sum_ptr = &mut sum as *mut u64 as *mut c_void;
    let callback_ptr = bpf_loop_callback as *mut c_void;

    unsafe {
        bpf_loop(ITERATIONS, callback_ptr, sum_ptr, 0);
    }

    let end = unsafe { bpf_ktime_get_ns() };
    info!(&ctx, "bpf_loop: {} ns", end - start);

    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
