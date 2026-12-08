use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use async_trait::async_trait;
use exposure_core::{ExposureError, Result};
use tokio::net::{UnixListener, UnixStream};

use super::{BoxedStream, ParsedEndpoint, Transport, TransportListener, CONNECT_TIMEOUT};

/// Unix domain socket transport (`unix:///path/to/exposure.sock`) for local sidecar / IPC links.
#[derive(Debug, Default, Clone)]
pub struct UnixTransport;

struct UnixTransportListener {
    inner: UnixListener,
    path: PathBuf,
}

impl Drop for UnixTransportListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[async_trait]
impl TransportListener for UnixTransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let (stream, _) = self.inner.accept().await?;
        let synthetic = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Ok((Box::pin(stream), synthetic))
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }
}

#[async_trait]
impl Transport for UnixTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&ep.authority))
            .await
            .map_err(|_| ExposureError::Link(format!("unix connect {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("unix connect {}: {e}", ep.authority)))?;
        Ok(Box::pin(stream))
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        use std::os::unix::fs::FileTypeExt;

        let ep = ParsedEndpoint::parse(addr)?;
        let path = PathBuf::from(&ep.authority);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(&path).map_err(|e| {
                        ExposureError::Link(format!("remove stale unix socket {}: {e}", path.display()))
                    })?;
                } else {
                    return Err(ExposureError::Link(format!(
                        "unix bind {}: path already exists and is not a socket",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ExposureError::Link(format!(
                    "unix bind stat {}: {e}",
                    path.display()
                )));
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let listener = UnixListener::bind(&path)
            .map_err(|e| ExposureError::Link(format!("unix bind {}: {e}", ep.authority)))?;
        Ok(Box::new(UnixTransportListener {
            inner: listener,
            path,
        }))
    }
}
