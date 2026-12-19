pub fn unix_time_ns() -> u128 {
    #[cfg(all(target_os = "wasi", target_env = "p3"))]
    {
        let now = wasip3::clocks::system_clock::now();
        let seconds = u128::try_from(now.seconds).unwrap_or(0);
        seconds * 1_000_000_000 + u128::from(now.nanoseconds)
    }
    #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    }
}

pub async fn sleep_ms(ms: u64) {
    #[cfg(all(target_os = "wasi", target_env = "p3"))]
    {
        let target = wasip3::clocks::monotonic_clock::now().saturating_add(ms.saturating_mul(1_000_000));
        wasip3::clocks::monotonic_clock::wait_until(target).await;
    }
    #[cfg(not(all(target_os = "wasi", target_env = "p3")))]
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}
