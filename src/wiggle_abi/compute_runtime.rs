use crate::error::Error;
use crate::sandbox::Sandbox;
use crate::wiggle_abi::fastly_compute_runtime::FastlyComputeRuntime;
use std::sync::atomic::Ordering;
use wiggle::GuestMemory;

impl FastlyComputeRuntime for Sandbox {
    fn get_vcpu_ms(&mut self, _memory: &mut GuestMemory<'_>) -> Result<u64, Error> {
        // we internally track microseconds, because our wasmtime tick length
        // is too short for ms to work. but we want to shrink this to ms to
        // try to minimize timing attacks.
        Ok(self.active_cpu_time_us.load(Ordering::SeqCst) / 1000)
    }

    fn get_heap_mib(&mut self, _memory: &mut GuestMemory<'_>) -> Result<u32, Error> {
        Ok(self.get_heap_usage_mib())
    }

    fn has_domain_inspector(&mut self, _memory: &mut GuestMemory<'_>) -> Result<u32, Error> {
        // Domain Inspector is not available in Viceroy
        Ok(0)
    }

    fn has_image_optimizer(&mut self, _memory: &mut GuestMemory<'_>) -> Result<u32, Error> {
        // Image Optimizer is not available in Viceroy
        Ok(0)
    }

    fn has_origin_inspector(&mut self, _memory: &mut GuestMemory<'_>) -> Result<u32, Error> {
        // Origin Inspector is not available in Viceroy
        Ok(0)
    }
}
