//! Wasm guest debugging over the GDB remote protocol, for `--gdbstub`.
//!
//! This follows Wasmtime's own `wasmtime run -g`: the guest's engine compiles code with
//! [`wasmtime::Config::guest_debug`] instrumentation, and a separate debugger component (Wasmtime's
//! gdbstub component, vendored in `wasm_abi/gdbstub`) runs next to it in its own store. That
//! component listens on a TCP port for LLDB and drives the guest's store through
//! `wasmtime-internal-debugger`: setting breakpoints, single-stepping, and reading the Wasm VM
//! state at every pause.
//!
//! A debug session wraps a single [`Store`], so Viceroy runs one session per guest execution:
//! one for `viceroy run`, and one per request (or reused instance) for `viceroy serve`. Sessions
//! are run one at a time, as each one listens on the same address.

use {
    std::{
        future::Future,
        net::SocketAddr,
        pin::Pin,
        sync::{Arc, Mutex as SyncMutex},
    },
    tokio::sync::Mutex,
    wasmtime::{
        Engine, Store,
        component::{Component, Linker, Resource, ResourceTable},
    },
    wasmtime_internal_debugger as debugger,
    wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView},
};

/// Wasmtime's gdbstub debugger component, built from `wasm_abi/gdbstub` by `build.rs`.
const GDBSTUB_COMPONENT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/viceroy-gdbstub-component.wasm"));

/// Parse a `--gdbstub` address: either `ADDR:PORT`, or a bare `PORT` to listen on localhost.
pub fn parse_gdbstub_addr(addr: &str) -> Result<SocketAddr, String> {
    if let Ok(port) = addr.parse::<u16>() {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    addr.parse()
        .map_err(|_| format!("invalid gdbstub address `{addr}`: expected `PORT` or `ADDR:PORT`"))
}

/// The store data for the debugger component.
struct DebuggerHost {
    wasi: WasiCtx,
    table: ResourceTable,
}

impl WasiView for DebuggerHost {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// A gdbstub debug server, ready to run guest executions under a debugger.
pub(crate) struct Gdbstub {
    addr: SocketAddr,
    engine: Engine,
    component: Component,
    linker: Linker<DebuggerHost>,
    /// Held for the duration of each session, so that only one listens on `addr` at a time.
    session: Mutex<()>,
}

impl Gdbstub {
    /// Compile the gdbstub component, to listen on `addr` for each debug session.
    pub(crate) fn new(addr: SocketAddr) -> wasmtime::Result<Self> {
        // The debugger itself is not being debugged, so it gets an ordinary engine of its own.
        let engine = Engine::default();
        let component = Component::from_binary(&engine, GDBSTUB_COMPONENT)?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
        debugger::add_to_linker(&mut linker, |host: &mut DebuggerHost| &mut host.table)?;
        Ok(Self {
            addr,
            engine,
            component,
            linker,
            session: Mutex::new(()),
        })
    }

    /// Run `body` on `store` under the debugger.
    ///
    /// The guest starts paused: this waits for a debugger to connect to the gdbstub and resume it,
    /// then returns once `body` has finished, with its result. The outer error is for failures of
    /// the debugger itself.
    pub(crate) async fn run<T, R, F>(&self, store: Store<T>, body: F) -> wasmtime::Result<R>
    where
        T: Send + 'static,
        R: Send + 'static,
        F: for<'a> FnOnce(&'a mut Store<T>) -> Pin<Box<dyn Future<Output = R> + Send + 'a>>
            + Send
            + 'static,
    {
        let _session = self.session.lock().await;

        // The debuggee only reports whether its body succeeded, so smuggle the result out.
        let result = Arc::new(SyncMutex::new(None));
        let body = {
            let result = result.clone();
            debuggee_body(move |store: &mut Store<T>| {
                Box::pin(async move {
                    let r = body(store).await;
                    *result.lock().unwrap() = Some(r);
                    Ok(())
                })
            })
        };

        // The gdbstub needs the network to accept a debugger's connection, and nothing else.
        let wasi = WasiCtxBuilder::new()
            .inherit_network()
            .allow_tcp(true)
            .build();
        let mut debugger_store = Store::new(
            &self.engine,
            DebuggerHost {
                wasi,
                table: ResourceTable::new(),
            },
        );

        let instance = self
            .linker
            .instantiate_async(&mut debugger_store, &self.component)
            .await?;
        let command = debugger::DebuggerComponent::new(&mut debugger_store, &instance)?;

        let debuggee = debugger::Debuggee::new(store, body);
        let debuggee = debugger::add_debuggee(&mut debugger_store.data_mut().table, debuggee)?;

        // `debug` takes a `borrow<debuggee>`, but the generated bindings consume the resource
        // handle they are given, so hand them a borrow of our own to keep ownership here.
        let borrowed = Resource::new_borrow(debuggee.rep());
        let args = ["gdbstub".to_string(), self.addr.to_string()];
        command
            .bytecodealliance_wasmtime_debugger()
            .call_debug(&mut debugger_store, borrowed, &args)
            .await?;

        // The debugger has detached; let the guest run to completion, and pass on its result.
        let mut debuggee = debugger_store.data_mut().table.delete(debuggee)?;
        debuggee.finish().await?;
        let result = result.lock().unwrap().take();
        result.ok_or_else(|| wasmtime::format_err!("the debugged guest did not run to completion"))
    }
}

/// Give a closure the signature [`debugger::Debuggee::new`] wants, which closures can't
/// otherwise be inferred to have: generic over the lifetime of the store they are lent.
fn debuggee_body<T, F>(f: F) -> F
where
    F: for<'a> FnOnce(
        &'a mut Store<T>,
    ) -> Pin<Box<dyn Future<Output = wasmtime::Result<()>> + Send + 'a>>,
{
    f
}

#[cfg(test)]
mod tests {
    use super::parse_gdbstub_addr;

    #[test]
    fn bare_port_listens_on_localhost() {
        assert_eq!(
            parse_gdbstub_addr("1234").unwrap().to_string(),
            "127.0.0.1:1234"
        );
    }

    #[test]
    fn full_address_is_used_as_is() {
        assert_eq!(
            parse_gdbstub_addr("0.0.0.0:1234").unwrap().to_string(),
            "0.0.0.0:1234"
        );
        assert_eq!(
            parse_gdbstub_addr("[::1]:1234").unwrap().to_string(),
            "[::1]:1234"
        );
    }

    #[test]
    fn invalid_addresses_are_rejected() {
        for addr in ["", "localhost:1234", "65536", "1.2.3.4"] {
            assert!(parse_gdbstub_addr(addr).is_err(), "{addr}");
        }
    }
}
