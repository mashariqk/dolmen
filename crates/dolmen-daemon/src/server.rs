// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::error::{DaemonError, Result};
use crate::protocol::{DaemonRequest, DaemonResponse, ErrorCode, ProgressEvent};
use crate::runtime::RuntimePaths;
use crate::state::{Daemon, error_code};
use crate::wire::{IpcListener, server_handshake};

pub async fn serve(daemon: Daemon) -> Result<()> {
    let paths = RuntimePaths::current()?;
    serve_at(daemon, paths).await
}

pub async fn serve_at(daemon: Daemon, paths: RuntimePaths) -> Result<()> {
    let cookie = paths.read_cookie()?;
    let mut listener = IpcListener::bind(paths)?;
    let mut shutdown = daemon.subscribe_shutdown();
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(stream) => {
                        let daemon = daemon.clone();
                        let cookie = cookie.clone();
                        connections.spawn(async move {
                            if let Err(error) = handle_connection(daemon, stream, &cookie).await {
                                eprintln!("dolmend IPC connection closed: {error}");
                            }
                        });
                    }
                    Err(_) => continue,
                }
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn handle_connection(
    daemon: Daemon,
    stream: crate::wire::BoxedIo,
    cookie: &[u8],
) -> Result<()> {
    let mut shutdown = daemon.subscribe_shutdown();
    let mut wire = tokio::select! {
        changed = shutdown.changed() => {
            let _ = changed;
            return Ok(());
        }
        result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_handshake(stream, cookie),
        ) => {
            match result {
                Ok(wire) => wire?,
                Err(_) => return Err(DaemonError::Protocol),
            }
        }
    };
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let request = tokio::select! {
            changed = shutdown.changed() => {
                let _ = changed;
                return Ok(());
            }
            request = wire.receive::<DaemonRequest>() => request?,
        };
        let is_shutdown = matches!(request, DaemonRequest::Shutdown);
        let (progress, mut events) = mpsc::unbounded_channel::<ProgressEvent>();
        let mut handler = Box::pin(daemon.handle(request, progress));
        let response = loop {
            tokio::select! {
                event = events.recv() => {
                    if let Some(event) = event {
                        wire.send(&DaemonResponse::Progress(event)).await?;
                    }
                }
                result = &mut handler => break result,
            }
        };
        while let Ok(event) = events.try_recv() {
            wire.send(&DaemonResponse::Progress(event)).await?;
        }
        let response = match response {
            Ok(response) => response,
            Err(error) => DaemonResponse::Error {
                code: error_code(&error),
                message: error.to_string(),
            },
        };
        wire.send(&response).await?;
        if is_shutdown
            || matches!(
                response,
                DaemonResponse::Error {
                    code: ErrorCode::Shutdown,
                    ..
                }
            )
        {
            return Ok(());
        }
    }
}

pub async fn run() -> Result<()> {
    let daemon = Daemon::new().await?;
    let server = serve(daemon.clone());
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result,
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|_| DaemonError::Protocol)?;
            daemon.process(DaemonRequest::Shutdown).await?;
            server.await
        }
    }
}
