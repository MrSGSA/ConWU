//! Isolated lab. Non-loopback measurements require an explicit peer and invitation.
#![forbid(unsafe_code)]
#![recursion_limit = "256"]
mod lab;
use anyhow::Result;
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static HEAP: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn main() -> Result<()> {
    lab::run()
}
