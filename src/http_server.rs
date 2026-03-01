#![allow(unused)]

use hudsucker::hyper::{Body, Request, Response, Server, Method};
use hudsucker::hyper::service::{make_service_fn, service_fn};
use once_cell::sync::Lazy;
use serde_json::json;
use tokio::task::JoinHandle;
use std::convert::Infallible;
use std::sync::Mutex;

static HTTP_STATE: Lazy<Mutex<Option<HttpServerHandle>>> = Lazy::new(|| Mutex::new(None));
static HTTP_PORT: Lazy<Mutex<u16>> = Lazy::new(|| Mutex::new(10100));

struct HttpServerHandle {
  shutdown_tx: tokio::sync::oneshot::Sender<()>,
  join_handle: JoinHandle<()>,
}

async fn handle_request(req: Request<Body>) -> Result<Response<Body>, Infallible> {
  let full_path = req.uri().path_and_query()
    .map(|pq| pq.as_str())
    .unwrap_or("/");
  
  tracing::info!("Request: {} {}", req.method().as_str(), full_path);

  match (req.method(), req.uri().path()) {
    (&Method::GET, "/zzz/query_gateway") => {
      let response = json!({
        "retcode": 0,
        "message": "ok",
      });
      
      Ok(Response::builder()
        .status(200)
        .header("Content-Type", "application/json")
        .body(Body::from(response.to_string()))
        .unwrap())
    }
    (&Method::GET, "/zzz/ping") => {
      Ok(Response::builder()
        .status(200)
        .header("Content-Type", "text/html")
        .body(Body::from("success"))
        .unwrap())
    }
    _ => {
      let response = json!({
        "retcode": 1,
        "message": "Not Found",
      });
      Ok(Response::builder()
        .status(404)
        .header("Content-Type", "application/json")
        .body(Body::from(response.to_string()))
        .unwrap())
    }
  }
}

pub async fn start_webserver() {
  let mut state = HTTP_STATE.lock().expect("Failed to lock HTTP state!");

  // If webserver is already running, stop it first
  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    let _ = handle.join_handle.await;
  }

  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
  
  let make_svc = make_service_fn(|_conn| async {
    Ok::<_, Infallible>(service_fn(handle_request))
  });

  let http_port = match HTTP_PORT.lock() {
    Ok(port) => *port,
    Err(e) => {
      tracing::error!("Unable to lock HTTP port: {}", e);
      return;
    }
  };

  let addr = ([127, 0, 0, 1], http_port).into();
  let server = Server::bind(&addr)
    .serve(make_svc)
    .with_graceful_shutdown(async {
      shutdown_rx.await.ok();
    });

  tracing::info!("HTTP Server running at http://{}", addr);
  let join_handle = tokio::spawn(async move {
    if let Err(e) = server.await {
      tracing::error!("HTTP server error: {}", e);
    }
  });

  *state = Some(HttpServerHandle {
    shutdown_tx,
    join_handle,
  });
}

pub async fn stop_webserver() {
  let handle = {
    let mut state = HTTP_STATE
      .lock()
      .expect("Failed to lock HTTP state!");

    state.take()
  };

  if let Some(handle) = handle {
    let _ = handle.shutdown_tx.send(());
    let mut join_handle = handle.join_handle;

    match tokio::time::timeout(std::time::Duration::from_secs(1), &mut join_handle).await {
      Ok(_) => tracing::info!("HTTP server stopped cleanly"),
      Err(_) => {
        join_handle.abort();
        tracing::info!("HTTP server aborted (force stop due to active connections)");
      }
    }
  } else {
    tracing::error!("HTTP server is not running!");
  }
}