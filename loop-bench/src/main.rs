use aya::programs::KProbe;
use tokio::time;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/loop-bench"
    )))?;

    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // can happen if there are no log statements in ebpf program
            log::warn!("failed to initialize ebpf logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;

            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let mut run_benchmark = |probe_name: &str| -> anyhow::Result<()> {
        let program: &mut KProbe = ebpf.program_mut(probe_name).unwrap().try_into()?;
        program.load()?;
        let link_id = program.attach("__arm64_sys_getpid", 0)?;
        unsafe { libc::getpid() }; // trigger
        program.detach(link_id)?;
        Ok(())
    };

    println!("running native loop bench");
    run_benchmark("bench_native_loop")?;
    time::sleep(time::Duration::from_millis(100)).await;

    println!("running bpf_loop bench");
    run_benchmark("bench_bpf_loop")?;
    time::sleep(time::Duration::from_millis(100)).await;

    // wait for logs to flush
    time::sleep(time::Duration::from_millis(500)).await;

    Ok(())
}
