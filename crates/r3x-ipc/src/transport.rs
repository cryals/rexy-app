use crate::protocol::{
    IPC_PROTOCOL_VERSION, IpcCommand, IpcErrorPayload, IpcPayload, IpcRequest, IpcResponse,
    read_frame, write_frame,
};
use interprocess::local_socket::tokio::{Listener, Stream, prelude::*};
use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ListenerOptions, Name};
use r3x_domain::R3xError;
use r3x_security::verify_ipc_token;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;

const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 32;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_CONN_TIMEOUT: Duration = Duration::from_secs(30);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
pub enum SocketAddress {
    Namespaced(String),
    FilePath(PathBuf),
}

impl SocketAddress {
    #[must_use]
    pub fn default_daemon() -> Self {
        #[cfg(unix)]
        {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let uid = unsafe { libc::geteuid() };
                    std::env::temp_dir().join(format!("r3x-runtime-{uid}"))
                });
            Self::FilePath(base.join("r3x").join("daemon.sock"))
        }
        #[cfg(not(unix))]
        {
            Self::Namespaced("dev.rexy.r3x.daemon.v1.sock".to_owned())
        }
    }

    pub fn into_name(&self) -> Result<Name<'static>, R3xError> {
        match self {
            Self::Namespaced(ns) => ns
                .clone()
                .to_ns_name::<GenericNamespaced>()
                .map_err(|e| R3xError::Ipc(format!("invalid namespaced socket '{ns}': {e}"))),
            Self::FilePath(path) => path
                .clone()
                .to_fs_name::<GenericFilePath>()
                .map_err(|e| R3xError::Ipc(format!("invalid socket path {}: {e}", path.display()))),
        }
    }
}

pub trait IpcHandler: Send + Sync {
    fn handle(&self, command: IpcCommand) -> BoxFuture<'_, IpcPayload>;
}

pub struct IpcServer {
    listener: Listener,
    address: SocketAddress,
    auth_token: String,
    handler: Arc<dyn IpcHandler>,
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        if let SocketAddress::FilePath(ref path) = self.address {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl IpcServer {
    pub fn bind(
        address: SocketAddress,
        auth_token: impl Into<String>,
        handler: Arc<dyn IpcHandler>,
    ) -> Result<Self, R3xError> {
        if let SocketAddress::FilePath(ref path) = address {
            if let Some(parent) = path.parent() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    use std::os::unix::fs::PermissionsExt;
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true).mode(0o700);
                    builder.create(parent)?;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(parent)?;
                }
            }
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
        }
        let name = address.into_name()?;
        let opts = ListenerOptions::new().name(name);
        #[cfg(windows)]
        let opts = {
            use interprocess::os::windows::local_socket::ListenerOptionsExt;
            use interprocess::os::windows::security_descriptor::SecurityDescriptor;
            let sd = SecurityDescriptor::deserialize(widestring::u16cstr!(
                "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)"
            ))
            .map_err(|e| {
                R3xError::Ipc(format!("failed constructing IPC security descriptor: {e}"))
            })?;
            opts.security_descriptor(sd)
        };
        let listener = opts
            .create_tokio()
            .map_err(|e| R3xError::Ipc(format!("failed binding IPC listener: {e}")))?;

        #[cfg(unix)]
        if let SocketAddress::FilePath(ref path) = address {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(Self {
            listener,
            address,
            auth_token: auth_token.into(),
            handler,
        })
    }

    pub async fn run(self, cancel: CancellationToken) -> Result<(), R3xError> {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS));
        let mut tasks = JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                () = cancel.cancelled() => {
                    debug!("IPC server shutting down");
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    if let SocketAddress::FilePath(ref path) = self.address {
                        let _ = std::fs::remove_file(path);
                    }
                    return Ok(());
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok(stream) => {
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                warn!("IPC connection limit reached; rejecting client");
                                drop(stream);
                                continue;
                            };
                            let expected_token = self.auth_token.clone();
                            let handler = Arc::clone(&self.handler);
                            tasks.spawn(async move {
                                let _permit = permit;
                                match tokio::time::timeout(
                                    IPC_CONN_TIMEOUT,
                                    handle_connection(stream, &expected_token, handler),
                                )
                                .await
                                {
                                    Ok(Err(err)) => debug!(error = %err, "IPC client connection closed"),
                                    Err(_) => debug!("IPC client connection timed out"),
                                    Ok(Ok(())) => {}
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "IPC accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    mut stream: Stream,
    expected_token: &str,
    handler: Arc<dyn IpcHandler>,
) -> Result<(), R3xError> {
    let req: IpcRequest = tokio::time::timeout(IPC_IO_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| R3xError::Timeout(IPC_IO_TIMEOUT.as_millis() as u64))??;
    let response_payload = if req.protocol_version != IPC_PROTOCOL_VERSION {
        IpcPayload::Error(IpcErrorPayload {
            code: "E_IPC_VERSION_MISMATCH".to_owned(),
            message: format!(
                "IPC protocol version mismatch: server v{IPC_PROTOCOL_VERSION}, client v{}",
                req.protocol_version
            ),
            server_version: Some(IPC_PROTOCOL_VERSION),
            client_version: Some(req.protocol_version),
        })
    } else if !verify_ipc_token(expected_token, &req.auth_token) {
        IpcPayload::Error(IpcErrorPayload {
            code: "E_IPC_UNAUTHORIZED".to_owned(),
            message: "invalid IPC authorization token".to_owned(),
            server_version: Some(IPC_PROTOCOL_VERSION),
            client_version: Some(req.protocol_version),
        })
    } else {
        match req.command {
            IpcCommand::Handshake { .. } => IpcPayload::HandshakeAck {
                server_version: IPC_PROTOCOL_VERSION,
                daemon_pid: std::process::id(),
            },
            IpcCommand::Ping => IpcPayload::Pong {
                server_version: IPC_PROTOCOL_VERSION,
            },
            other => handler.handle(other).await,
        }
    };

    let resp = IpcResponse {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: req.request_id,
        payload: response_payload,
    };
    tokio::time::timeout(IPC_IO_TIMEOUT, write_frame(&mut stream, &resp))
        .await
        .map_err(|_| R3xError::Timeout(IPC_IO_TIMEOUT.as_millis() as u64))?
}

#[derive(Debug, Clone)]
pub struct IpcClient {
    address: SocketAddress,
    auth_token: String,
    protocol_version: u32,
}

impl IpcClient {
    #[must_use]
    pub fn new(address: SocketAddress, auth_token: impl Into<String>) -> Self {
        Self {
            address,
            auth_token: auth_token.into(),
            protocol_version: IPC_PROTOCOL_VERSION,
        }
    }

    #[must_use]
    pub fn with_protocol_version(mut self, version: u32) -> Self {
        self.protocol_version = version;
        self
    }

    pub async fn send(&self, command: IpcCommand) -> Result<IpcResponse, R3xError> {
        let name = self.address.into_name()?;
        let mut stream = Stream::connect(name)
            .await
            .map_err(|e| R3xError::Ipc(format!("failed connecting to IPC daemon: {e}")))?;

        let req = IpcRequest {
            protocol_version: self.protocol_version,
            request_id: Uuid::new_v4(),
            auth_token: self.auth_token.clone(),
            command,
        };
        write_frame(&mut stream, &req).await?;
        let resp: IpcResponse = read_frame(&mut stream).await?;
        if resp.request_id != req.request_id {
            return Err(R3xError::Ipc("IPC response request_id mismatch".to_owned()));
        }
        Ok(resp)
    }
}
