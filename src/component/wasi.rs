//! Trivial wrappers around wasmtime-wasi implementations.
//!
//! This exists because Wasmtime's bindgen system doesn't gracefully handle
//! component implementations that are split between multiple crates.

use crate::component::bindings::wasi;
use crate::linking::ComponentCtx;
use wasmtime::component::Resource;
use wasmtime_wasi::cli::WasiCliView;
use wasmtime_wasi::clocks::WasiClocksView;
use wasmtime_wasi_io::IoView;

impl wasi::clocks::wall_clock::Host for ComponentCtx {
    fn now(&mut self) -> wasmtime::Result<wasi::clocks::wall_clock::Datetime> {
        let x =
            wasmtime_wasi::p2::bindings::clocks::wall_clock::Host::now(&mut self.clocks()).unwrap();
        Ok(wasi::clocks::wall_clock::Datetime {
            seconds: x.seconds,
            nanoseconds: x.nanoseconds,
        })
    }

    fn resolution(&mut self) -> wasmtime::Result<wasi::clocks::wall_clock::Datetime> {
        let x =
            wasmtime_wasi::p2::bindings::clocks::wall_clock::Host::resolution(&mut self.clocks())
                .unwrap();
        Ok(wasi::clocks::wall_clock::Datetime {
            seconds: x.seconds,
            nanoseconds: x.nanoseconds,
        })
    }
}

impl wasi::clocks::monotonic_clock::Host for ComponentCtx {
    fn now(&mut self) -> wasmtime::Result<wasi::clocks::monotonic_clock::Instant> {
        Ok(
            wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::now(&mut self.clocks())
                .unwrap(),
        )
    }

    fn resolution(&mut self) -> wasmtime::Result<wasi::clocks::monotonic_clock::Duration> {
        Ok(
            wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::resolution(
                &mut self.clocks(),
            )
            .unwrap(),
        )
    }

    fn subscribe_instant(
        &mut self,
        when: wasi::clocks::monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<wasi::clocks::monotonic_clock::Pollable>> {
        Ok(
            wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::subscribe_instant(
                &mut self.clocks(),
                when,
            )
            .unwrap(),
        )
    }

    fn subscribe_duration(
        &mut self,
        when: wasi::clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<wasi::clocks::monotonic_clock::Pollable>> {
        Ok(
            wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::subscribe_duration(
                &mut self.clocks(),
                when,
            )
            .unwrap(),
        )
    }
}

impl wasi::io::poll::Host for ComponentCtx {
    async fn poll(
        &mut self,
        pollables: Vec<Resource<wasi::io::poll::Pollable>>,
    ) -> wasmtime::Result<Vec<u32>> {
        Ok(
            wasmtime_wasi::p2::bindings::io::poll::Host::poll(&mut self.table(), pollables)
                .await
                .unwrap(),
        )
    }
}

impl wasi::io::poll::HostPollable for ComponentCtx {
    async fn ready(
        &mut self,
        pollable: Resource<wasi::io::poll::Pollable>,
    ) -> wasmtime::Result<bool> {
        Ok(
            wasmtime_wasi::p2::bindings::io::poll::HostPollable::ready(&mut self.table(), pollable)
                .await
                .unwrap(),
        )
    }
    async fn block(
        &mut self,
        pollable: Resource<wasi::io::poll::Pollable>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::poll::HostPollable::block(&mut self.table(), pollable)
            .await
            .unwrap();
        Ok(())
    }
    fn drop(&mut self, pollable: Resource<wasi::io::poll::Pollable>) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::poll::HostPollable::drop(&mut self.table(), pollable)
    }
}

impl wasi::io::error::Host for ComponentCtx {}

impl wasi::io::error::HostError for ComponentCtx {
    fn to_debug_string(
        &mut self,
        self_: Resource<wasi::io::error::Error>,
    ) -> wasmtime::Result<String> {
        Ok(
            wasmtime_wasi::p2::bindings::io::error::HostError::to_debug_string(
                &mut self.table(),
                self_,
            )
            .unwrap(),
        )
    }

    fn drop(&mut self, rep: Resource<wasi::io::error::Error>) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::error::HostError::drop(&mut self.table(), rep)
    }
}

impl wasi::io::streams::Host for ComponentCtx {
    fn convert_stream_error(
        &mut self,
        err: wasmtime_wasi::p2::StreamError,
    ) -> wasmtime::Result<wasi::io::streams::StreamError> {
        match err {
            wasmtime_wasi::p2::StreamError::Closed => Ok(wasi::io::streams::StreamError::Closed),
            wasmtime_wasi::p2::StreamError::LastOperationFailed(e) => Ok(
                wasi::io::streams::StreamError::LastOperationFailed(self.wasi_table.push(e)?),
            ),
            wasmtime_wasi::p2::StreamError::Trap(e) => Err(e),
        }
    }
}

impl wasi::io::streams::HostOutputStream for ComponentCtx {
    fn write(
        &mut self,
        stream: Resource<wasi::io::streams::OutputStream>,
        contents: Vec<u8>,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::write(
            &mut self.table(),
            stream,
            contents,
        )
    }

    async fn blocking_write_and_flush(
        &mut self,
        stream: Resource<wasi::io::streams::OutputStream>,
        contents: Vec<u8>,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_write_and_flush(
            &mut self.table(),
            stream,
            contents,
        )
        .await
    }

    fn flush(
        &mut self,
        stream: Resource<wasi::io::streams::OutputStream>,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::flush(&mut self.table(), stream)
    }

    async fn blocking_flush(
        &mut self,
        stream: Resource<wasi::io::streams::OutputStream>,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_flush(
            &mut self.table(),
            stream,
        )
        .await
    }

    fn check_write(
        &mut self,
        stream: Resource<wasi::io::streams::OutputStream>,
    ) -> Result<u64, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::check_write(
            &mut self.table(),
            stream,
        )
    }

    fn subscribe(
        &mut self,
        self_: Resource<wasi::io::streams::OutputStream>,
    ) -> wasmtime::Result<Resource<wasi::io::streams::Pollable>> {
        Ok(
            wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::subscribe(
                &mut self.table(),
                self_,
            )
            .unwrap(),
        )
    }

    fn write_zeroes(
        &mut self,
        self_: Resource<wasi::io::streams::OutputStream>,
        len: u64,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::write_zeroes(
            &mut self.table(),
            self_,
            len,
        )
    }

    async fn blocking_write_zeroes_and_flush(
        &mut self,
        self_: Resource<wasi::io::streams::OutputStream>,
        len: u64,
    ) -> Result<(), wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_write_zeroes_and_flush(
            &mut self.table(),
            self_,
            len,
        )
        .await
    }

    fn splice(
        &mut self,
        self_: Resource<wasi::io::streams::OutputStream>,
        src: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<u64, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::splice(
            &mut self.table(),
            self_,
            src,
            len,
        )
    }

    async fn blocking_splice(
        &mut self,
        self_: Resource<wasi::io::streams::OutputStream>,
        src: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<u64, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_splice(
            &mut self.table(),
            self_,
            src,
            len,
        )
        .await
    }

    async fn drop(
        &mut self,
        rep: Resource<wasi::io::streams::OutputStream>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::drop(&mut self.table(), rep)
            .await
    }
}

impl wasi::io::streams::HostInputStream for ComponentCtx {
    fn read(
        &mut self,
        self_: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<Vec<u8>, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::read(
            &mut self.table(),
            self_,
            len,
        )
    }

    async fn blocking_read(
        &mut self,
        self_: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<Vec<u8>, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::blocking_read(
            &mut self.table(),
            self_,
            len,
        )
        .await
    }

    fn skip(
        &mut self,
        self_: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<u64, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::skip(
            &mut self.table(),
            self_,
            len,
        )
    }

    async fn blocking_skip(
        &mut self,
        self_: Resource<wasi::io::streams::InputStream>,
        len: u64,
    ) -> Result<u64, wasmtime_wasi::p2::StreamError> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::blocking_skip(
            &mut self.table(),
            self_,
            len,
        )
        .await
    }

    fn subscribe(
        &mut self,
        self_: Resource<wasi::io::streams::InputStream>,
    ) -> wasmtime::Result<Resource<wasi::io::streams::Pollable>> {
        Ok(
            wasmtime_wasi::p2::bindings::io::streams::HostInputStream::subscribe(
                &mut self.table(),
                self_,
            )
            .unwrap(),
        )
    }

    async fn drop(
        &mut self,
        rep: Resource<wasi::io::streams::InputStream>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::drop(&mut self.table(), rep)
            .await
    }
}

impl wasi::random::random::Host for ComponentCtx {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        Ok(
            wasmtime_wasi::p2::bindings::random::random::Host::get_random_bytes(
                &mut self.wasi_random,
                len,
            )
            .unwrap(),
        )
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(
            wasmtime_wasi::p2::bindings::random::random::Host::get_random_u64(
                &mut self.wasi_random,
            )
            .unwrap(),
        )
    }
}

impl wasi::random::insecure::Host for ComponentCtx {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        Ok(
            wasmtime_wasi::p2::bindings::random::insecure::Host::get_insecure_random_bytes(
                &mut self.wasi_random,
                len,
            )
            .unwrap(),
        )
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(
            wasmtime_wasi::p2::bindings::random::insecure::Host::get_insecure_random_u64(
                &mut self.wasi_random,
            )
            .unwrap(),
        )
    }
}

impl wasi::random::insecure_seed::Host for ComponentCtx {
    fn insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok(
            wasmtime_wasi::p2::bindings::random::insecure_seed::Host::insecure_seed(
                &mut self.wasi_random,
            )
            .unwrap(),
        )
    }
}

impl wasi::cli::environment::Host for ComponentCtx {
    fn get_environment(&mut self) -> wasmtime::Result<Vec<(String, String)>> {
        Ok(
            wasmtime_wasi::p2::bindings::cli::environment::Host::get_environment(&mut self.cli())
                .unwrap(),
        )
    }

    fn get_arguments(&mut self) -> wasmtime::Result<Vec<String>> {
        Ok(
            wasmtime_wasi::p2::bindings::cli::environment::Host::get_arguments(&mut self.cli())
                .unwrap(),
        )
    }

    fn initial_cwd(&mut self) -> wasmtime::Result<Option<String>> {
        Ok(
            wasmtime_wasi::p2::bindings::cli::environment::Host::initial_cwd(&mut self.cli())
                .unwrap(),
        )
    }
}

impl wasi::cli::stdin::Host for ComponentCtx {
    fn get_stdin(&mut self) -> wasmtime::Result<Resource<wasi::cli::stdin::InputStream>> {
        Ok(wasmtime_wasi::p2::bindings::cli::stdin::Host::get_stdin(&mut self.cli()).unwrap())
    }
}

impl wasi::cli::stdout::Host for ComponentCtx {
    fn get_stdout(&mut self) -> wasmtime::Result<Resource<wasi::cli::stdout::OutputStream>> {
        Ok(wasmtime_wasi::p2::bindings::cli::stdout::Host::get_stdout(&mut self.cli()).unwrap())
    }
}

impl wasi::cli::stderr::Host for ComponentCtx {
    fn get_stderr(&mut self) -> wasmtime::Result<Resource<wasi::cli::stderr::OutputStream>> {
        Ok(wasmtime_wasi::p2::bindings::cli::stderr::Host::get_stderr(&mut self.cli()).unwrap())
    }
}

impl wasi::cli::exit::Host for ComponentCtx {
    fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::cli::exit::Host::exit(&mut self.cli(), status)
    }

    fn exit_with_code(&mut self, status_code: u8) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::cli::exit::Host::exit_with_code(&mut self.cli(), status_code)
    }
}

impl wasi::cli::terminal_input::HostTerminalInput for ComponentCtx {
    fn drop(
        &mut self,
        _handle: Resource<wasi::cli::terminal_input::TerminalInput>,
    ) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl wasi::cli::terminal_input::Host for ComponentCtx {}

impl wasi::cli::terminal_output::HostTerminalOutput for ComponentCtx {
    fn drop(
        &mut self,
        _handle: Resource<wasi::cli::terminal_output::TerminalOutput>,
    ) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl wasi::cli::terminal_output::Host for ComponentCtx {}

impl wasi::cli::terminal_stdin::Host for ComponentCtx {
    fn get_terminal_stdin(
        &mut self,
    ) -> wasmtime::Result<Option<Resource<wasi::cli::terminal_input::TerminalInput>>> {
        Ok(None)
    }
}

impl wasi::cli::terminal_stdout::Host for ComponentCtx {
    fn get_terminal_stdout(
        &mut self,
    ) -> wasmtime::Result<Option<Resource<wasi::cli::terminal_output::TerminalOutput>>> {
        Ok(None)
    }
}

impl wasi::cli::terminal_stderr::Host for ComponentCtx {
    fn get_terminal_stderr(
        &mut self,
    ) -> wasmtime::Result<Option<Resource<wasi::cli::terminal_output::TerminalOutput>>> {
        Ok(None)
    }
}
