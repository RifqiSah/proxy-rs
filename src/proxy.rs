
use std::fs;
use std::net::SocketAddr;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::sync::Mutex;

use chrono::{Utc, Datelike};
use hudsucker::{
  async_trait::async_trait,
  certificate_authority::RcgenAuthority,
  hyper::{body::to_bytes, Body, Request, Response, StatusCode, Uri},
  *,
};
use once_cell::sync::Lazy;
use rcgen::{
  date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use registry::{Data, Hive, Security};
use rustls_pemfile as pemfile;
use tracing::instrument;

use crate::config::{load_config, Config};

static DATA_PATH: &str = "./data";
static CONFIG_PATH: &str = "./config.toml";

static PROXY_STATE: Lazy<Mutex<Option<ProxyHandle>>> = Lazy::new(|| Mutex::new(None));

static CONFIG: Lazy<Config> = Lazy::new(|| load_config(CONFIG_PATH));

static PROXY_PORT: Lazy<Mutex<u16>> = Lazy::new(|| { Mutex::new(CONFIG.proxy.port.unwrap_or(8080)) });
static PROXY_DOMAINS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| { Mutex::new(CONFIG.proxy.domains.list.clone()) });
static BLOCKED_URLS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| { Mutex::new(CONFIG.proxy.blocked_urls.list.clone()) });

struct ProxyHandle {
  shutdown_tx: tokio::sync::oneshot::Sender<()>,
  join_handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone, Default)]
struct ProxyHandler {
  request_id: Option<uuid::Uuid>,
}

fn should_intercept_uri(uri: &str) -> bool {
  PROXY_DOMAINS
    .lock()
    .map(|domains| domains.iter().any(|d| uri.contains(d.as_str())))
    .unwrap_or(false)
}

fn should_blocked_url(uri: &str) -> bool {
  BLOCKED_URLS
    .lock()
    .map(|blocked| blocked.iter().any(|b| uri.contains(b.as_str())))
    .unwrap_or(false)
}

#[async_trait]
impl HttpHandler for ProxyHandler {
  #[instrument(skip_all, fields())]
  async fn handle_request(
    &mut self,
    _ctx: &HttpContext,
    mut req: Request<Body>,
  ) -> RequestOrResponse {
    let request_id = uuid::Uuid::new_v4();
    self.request_id = Some(request_id);

    let method = req.method().clone();
    let original_uri = req.uri().to_string();
    
    if should_intercept_uri(&original_uri) || CONFIG.proxy.bypass == true {
      // Handle CONNECTs
      if method == "CONNECT" {
        let builder = Response::builder()
          .header("DecryptEndpoint", "Created")
          .status(StatusCode::OK);
        let res = builder.body(()).unwrap();

        // Respond to CONNECT
        *res.body()
      } else {
        let original_header = req.headers().clone();

        let body = std::mem::take(req.body_mut());
        let original_body = match to_bytes(body).await {
          Ok(bytes) => {
            let body_string = String::from_utf8_lossy(&bytes).to_string();
            *req.body_mut() = Body::from(bytes);
            Some(body_string)
          }
          Err(err) => {
            eprintln!("Failed to read request body: {}", err);
            None
          }
        };
        
        // =====
        // Blocked url handling
        // =====
        
        if should_blocked_url(&original_uri) {
          tracing::error!("BLOCKED! {} {} {:?}", method, original_uri, original_header);

          let error_response = Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap();

          return error_response.into();
        }

        // =====
        // Custom response handling
        // =====

        // if original_uri.contains("globaldp-prod-os01.zenlesszonezero.com") || original_uri.contains("globaldp-prod-os02.zenlesszonezero.com") {
        //   return crate::response::handle_zzz(method, original_uri).into();
        // }
        
        // =====
        // URL Redirect below
        // =====

        /*
        let uri_path_and_query = match req.uri().path_and_query() {
          Some(pq) => pq.as_str(),
          _none => {
            tracing::error!("⚠️ Failed to get path and query from URI");
            let error_response = Response::builder()
              .status(StatusCode::BAD_REQUEST)
              .body(Body::empty())
              .unwrap();

            return error_response.into();
          }
        };

        // Create new URI.
        let server_addr = match SERVER.lock() {
          Ok(addr) => addr.clone(),
          Err(e) => {
            tracing::error!("⚠️ Failed to lock SERVER: {}", e);
            let error_response = Response::builder()
              .status(StatusCode::INTERNAL_SERVER_ERROR)
              .body(Body::empty())
              .unwrap();

            return error_response.into();
          }
        };

        let new_uri = match Uri::from_str(
          format!("{}{}", server_addr, uri_path_and_query).as_str(),
        ) {
          Ok(uri) => uri,
          Err(e) => {
            tracing::error!("⚠️ Failed to create new URI: {}", e);
            let error_response = Response::builder()
              .status(StatusCode::BAD_REQUEST)
              .body(Body::empty())
              .unwrap();
            return error_response.into();
          }
        };

        tracing::info!("REDIRECT! {} {}", original_uri, new_uri.to_string());
        *req.uri_mut() = new_uri;
        */

        tracing::info!("[{request_id}] {method} {original_uri} {original_header:?} {original_body:?}");
        *req.uri_mut() = Uri::from_str(format!("{}", original_uri).as_str()).unwrap();
      }
    }

    req.into()
  }

  #[instrument(skip_all, fields())]
  async fn handle_response(
    &mut self,
    _ctx: &HttpContext,
    mut response: Response<Body>,
  ) -> Response<Body> {
    let request_id = self.request_id
      .map(|id| id.to_string())
      .unwrap_or_else(|| "unknown".to_string());

    let status = response.status();
    let headers = response.headers().clone();

    let body = std::mem::take(response.body_mut());
    match to_bytes(body).await {
      Ok(bytes) => {
        let body_string = String::from_utf8_lossy(&bytes).to_string();
        tracing::info!("[{request_id}] RES {status} {headers:?} {body_string:?}");
        *response.body_mut() = Body::from(bytes);
      }
      Err(err) => {
        eprintln!("Failed to read response body: {}", err);
      }
    }

    response
  }

  async fn should_intercept(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
    should_intercept_uri(&req.uri().to_string())
  }
}

pub fn create_hidden_command(program: &str) -> Command {
  let mut cmd = Command::new(program);
  cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
  cmd
}

pub async fn create_proxy_internal(
  proxy_port: u16,
  certificate_path: String,
  shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) {
  let cert_path = PathBuf::from(certificate_path);
  let pk_path = cert_path.join("private.key");
  let ca_path = cert_path.join("cert.crt");

  let read_or_regen = |path: &PathBuf, label: &str| -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| {
      tracing::warn!("Encountered {} reading {}. Regenerating CA cert...", e, label);
      generate_ca_files(&PathBuf::from(DATA_PATH));
      fs::read(path).unwrap_or_else(|e| panic!("Could not read {} after regeneration: {}", label, e))
    })
  };

  let pk_bytes = read_or_regen(&pk_path, "private key");
  let ca_bytes = read_or_regen(&ca_path, "certificate");

  let private_key = rustls::PrivateKey(
    pemfile::pkcs8_private_keys(&mut pk_bytes.as_slice())
      .expect("Failed to parse private key")
      .into_iter()
      .next()
      .expect("No private key found"),
  );

  let ca_cert = rustls::Certificate(
    pemfile::certs(&mut ca_bytes.as_slice())
      .expect("Failed to parse CA certificate")
      .into_iter()
      .next()
      .expect("No certificate found"),
  );

  let authority = RcgenAuthority::new(private_key, ca_cert, 1_000)
    .expect("Failed to create Certificate Authority");

  let proxy = ProxyBuilder::new()
    .with_addr(SocketAddr::from(([0, 0, 0, 0], proxy_port)))
    .with_rustls_client()
    .with_ca(authority)
    .with_http_handler(ProxyHandler::default())
    .build();

  proxy.start(async { shutdown_rx.await.ok(); }).await.ok();
}

pub fn connect_to_proxy(proxy_port: u16) -> Result<(), String> {
  let server_string = format!("http=127.0.0.1:{};https=127.0.0.1:{}", proxy_port, proxy_port);

  let settings = Hive::CurrentUser
    .open(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", Security::AllAccess)
    .map_err(|e| format!("Failed to open Internet Settings registry key: {}", e))?;

  settings
    .set_value("ProxyServer", &Data::String(server_string.parse().map_err(|e| format!("Failed to parse server string: {}", e))?))
    .map_err(|e| format!("Failed to set ProxyServer: {}", e))?;

  settings
    .set_value("ProxyEnable", &Data::U32(1))
    .map_err(|e| format!("Failed to set ProxyEnable: {}", e))?;

  tracing::info!("Connected to proxy on port {}.", proxy_port);

  Ok(())
}

pub fn disconnect_from_proxy() {
  match Hive::CurrentUser.open(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", Security::AllAccess) {
    Ok(settings) => match settings.set_value("ProxyEnable", &Data::U32(0)) {
      Ok(_) => tracing::info!("Disconnected from proxy."),
      Err(e) => tracing::error!("Failed to disable proxy: {}", e),
    },
    Err(e) => tracing::error!("Failed to open Internet Settings registry key: {}", e),
  }
}

pub fn generate_ca_files(path: &Path) {
  let mut params = CertificateParams::default();
  let mut details = DistinguishedName::new();

  details.push(DnType::CommonName, "InformatePS");
  details.push(DnType::OrganizationName, "Informate");
  details.push(DnType::CountryName, "ID");
  details.push(DnType::LocalityName, "ID");

  params.distinguished_name = details;
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![
    KeyUsagePurpose::DigitalSignature,
    KeyUsagePurpose::KeyCertSign,
    KeyUsagePurpose::CrlSign,
  ];

  let now = Utc::now();
  params.not_before = date_time_ymd(now.year(), now.month() as u8, now.day() as u8);
  params.not_after = date_time_ymd(now.year() + 10, now.month() as u8, now.day() as u8);

  let key_pair = KeyPair::generate().unwrap();
  let cert = params.self_signed(&key_pair).unwrap();

  let cert_dir = path.join("ca");
  if let Err(e) = fs::create_dir_all(&cert_dir) {
    tracing::error!("Failed to create cert dir: {}", e);
    return;
  }

  let cert_path = cert_dir.join("cert.crt");
  let key_path = cert_dir.join("private.key");

  match fs::write(&cert_path, cert.pem()) {
    Ok(_) => tracing::info!("Wrote certificate to {}", cert_path.display()),
    Err(e) => tracing::error!("Error writing certificate: {}", e),
  }

  match fs::write(&key_path, key_pair.serialize_pem()) {
    Ok(_) => tracing::info!("Wrote private key to {}", key_path.display()),
    Err(e) => tracing::error!("Error writing private key: {}", e),
  }

  install_ca_files(&cert_path);
}

pub fn install_ca_files(cert_path: &Path) {
  create_hidden_command("certutil")
    .args(["-addstore", "-f", "Root", &cert_path.to_string_lossy()])
    .output()
    .expect("Failed to install certificate");

  tracing::info!("Installed certificate: {}", cert_path.display());
}

pub async fn start_proxy() -> Result<String, String> {
  let _ = &*CONFIG;
  let _ = &*PROXY_DOMAINS;
  let _ = &*BLOCKED_URLS;
  let _ = &*PROXY_PORT;

  let mut state = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    let _ = handle.join_handle.await;

    disconnect_from_proxy();
  }

  let proxy_port = *PROXY_PORT
    .lock()
    .map_err(|e| format!("Failed to lock proxy port: {}", e))?;

  let cert_path = PathBuf::from(DATA_PATH).join("ca").to_string_lossy().to_string();
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

  let join_handle = tokio::spawn(async move {
    create_proxy_internal(proxy_port, cert_path, shutdown_rx).await;
  });

  *state = Some(ProxyHandle { shutdown_tx, join_handle });

  connect_to_proxy(proxy_port).map_err(|e| {
    tracing::error!("Failed to connect to proxy: {}", e);
    e
  })?;

  Ok(format!("Proxy started on port {}", proxy_port))
}

pub async fn stop_proxy() -> Result<String, String> {
  let handle = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?
    .take();

  match handle {
    Some(h) => {
      let _ = h.shutdown_tx.send(());
      let _ = h.join_handle.await;
      disconnect_from_proxy();
      Ok("Proxy stopped successfully".to_string())
    }
    None => Err("Proxy is not running".to_string()),
  }
}