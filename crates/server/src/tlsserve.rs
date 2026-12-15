//! Boucle d'acceptation HTTP(S) commune aux ports 7171 et 7272.
//! Injecte dans chaque requête l'adresse du client et le certificat client TLS éventuel.

use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

/// Certificat client (DER) présenté pendant la poignée de main TLS.
#[derive(Clone, Debug)]
pub struct PeerCert(pub Option<Vec<u8>>);

/// Adresse distante de la connexion.
#[derive(Clone, Copy, Debug)]
pub struct ClientAddr(pub SocketAddr);

pub async fn serve(listener: TcpListener, tls: Option<Arc<ServerConfig>>, app: Router) -> anyhow::Result<()> {
    let acceptor = tls.map(TlsAcceptor::from);
    loop {
        let (tcp, addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let app = app.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            match acceptor {
                Some(acc) => {
                    let tls = match tokio::time::timeout(Duration::from_secs(15), acc.accept(tcp)).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(%addr, "poignée de main TLS échouée: {e}");
                            return;
                        }
                        Err(_) => return,
                    };
                    let peer = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec());
                    serve_conn(TokioIo::new(tls), app, addr, PeerCert(peer)).await;
                }
                None => serve_conn(TokioIo::new(tcp), app, addr, PeerCert(None)).await,
            }
        });
    }
}

async fn serve_conn<I>(io: I, app: Router, addr: SocketAddr, peer: PeerCert)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(peer.clone());
        req.extensions_mut().insert(ClientAddr(addr));
        app.clone().oneshot(req)
    });
    if let Err(e) = Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(io, svc).await {
        tracing::debug!(%addr, "connexion: {e}");
    }
}
