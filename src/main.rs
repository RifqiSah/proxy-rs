use chrono::{Utc, Datelike};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use tracing::instrument;
use tracing::level_filters::LevelFilter;
use tracing_appender::rolling;
use tracing_subscriber::{fmt, Layer};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt as _;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::{path::PathBuf, str::FromStr, sync::Mutex};
use tokio::runtime::Runtime;

use hudsucker::{
  async_trait::async_trait,
  certificate_authority::RcgenAuthority,
  hyper::{Body, Request, Response, StatusCode},
  *,
};
use rcgen::{
  date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose
};

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use hudsucker::hyper::Uri;
use rustls_pemfile as pemfile;

use registry::{Data, Hive, Security};

static DATA_PATH: &str = "./data";
static SERVER: Lazy<Mutex<String>> = Lazy::new(|| Mutex::new("https://api.rifqisah.com".to_string()));

static PROXY_STATE: Lazy<Mutex<Option<ProxyHandle>>> = Lazy::new(|| Mutex::new(None));
static PROXY_PORT: Lazy<Mutex<u16>> = Lazy::new(|| Mutex::new(8080));

static DEFAULT_PROXY_DOMAINS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| {
  Mutex::new(vec![
    "hoyoverse.com".to_string(),
    "mihoyo.com".to_string(),
    "yuanshen.com".to_string(),
    "starrails.com".to_string(),
    "bhsr.com".to_string(),
    "bh3.com".to_string(),
    "honkaiimpact3.com".to_string(),
    "mob.com".to_string(),
    "zenlesszonezero.com".to_string(),
    "yuanshen.com:12401".to_string(),
    "juequling.com".to_string(),
    "hyg.com".to_string(),
    "kurogame.com".to_string(),
    "kurogame.net".to_string(),
    "aki-game.net".to_string(),
    "aki-game2.net".to_string(),
  ])
});

static DEFAULT_BLOCKED_DOMAINS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| {
  Mutex::new(vec![
    // "log".to_string(),
    // "minor-api-os.hoyoverse.com".to_string(),

    // "log-upload-os.hoyoverse.com".to_string(),
    // "overseauspider.yuanshen.com".to_string(),
    // "sg-public-data-api.hoyoverse.com".to_string(),
    // "dump.gamesafe.qq.com".to_string(),
    // // GI
    // "apm-log-upload-os.hoyoverse.com".to_string(),
    // "ys-log-upload-os.hoyoverse.com".to_string(),
    // // HSR
    // "hkrpg-log-upload-os.hoyoverse.com".to_string(),
    // // ZZZ
    // "zzz-log-upload-os.hoyoverse.com".to_string(),
    // Wuwa
    "pc.crashsight.wetest.net".to_string(),
  ])
});

static DEFAULT_BLOCKED_URLS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| {
  Mutex::new(vec![
    "/sdk/upload".to_string(),
    "/sdk/dataUpload".to_string(),
    "/common/h5log/log/batch".to_string(),
    "/crash/dataUpload".to_string(),
    "/crashdump/dataUpload".to_string(),
    "/client/event/dataUpload".to_string(),
    "/log".to_string(),
    "/asm/dataUpload".to_string(),
    "/sophon/dataUpload".to_string()
  ])
});

static USER_PROXY_DOMAINS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| {
  Mutex::new(Vec::new())
});

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ProxyLogEntry {
  pub timestamp: String,
  pub original_url: String,
  pub redirected_url: String,
}

struct ProxyHandle {
  _runtime: Runtime,
  shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

#[derive(Clone)]
struct ProxyHandler;

fn log_proxy_redirection(original_url: String, redirected_url: String) {
  let timestamp = Utc::now().format("%H:%M:%S").to_string();
  let _log_entry = ProxyLogEntry {
    timestamp,
    original_url,
    redirected_url,
  };

  tracing::info!("");
}

// Helper function to check if URI should be intercepted based on domain list
fn should_intercept_uri(uri: &str) -> bool {
  // Only use user-configured domains for interception
  if let Ok(user_domains) = USER_PROXY_DOMAINS.lock() {
    if !user_domains.is_empty() {
      for domain in user_domains.iter() {
        if uri.contains(domain) {
          return true;
        }
      }
    }
  }

  false
}

fn should_blocked_domains(uri: &str) -> bool {
   if let Ok(blocked_domains) = DEFAULT_BLOCKED_DOMAINS.lock() {
    if !blocked_domains.is_empty() {
      for domain in blocked_domains.iter() {
        if uri.contains(domain) {
          return true;
        }
      }
    }
  }

  false
}

fn should_blocked_url(uri: &str) -> bool {
   if let Ok(blocked_urls) = DEFAULT_BLOCKED_URLS.lock() {
    if !blocked_urls.is_empty() {
      for domain in blocked_urls.iter() {
        if uri.contains(domain) {
          return true;
        }
      }
    }
  }

  false
}

#[async_trait]
impl HttpHandler for ProxyHandler {
  #[instrument(skip_all, fields())]
  async fn handle_request(
    &mut self,
    _ctx: &HttpContext,
    mut req: Request<Body>,
  ) -> RequestOrResponse {
    let uri = req.uri().to_string();

    if should_intercept_uri(&uri) {
      // Handle CONNECTs
      if req.method().as_str() == "CONNECT" {
        let builder = Response::builder()
          .header("DecryptEndpoint", "Created")
          .status(StatusCode::OK);
        let res = builder.body(()).unwrap();

        // Respond to CONNECT
        *res.body()
      } else {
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

        let original_uri = req.uri().to_string();

        // check if blocked
        if should_blocked_domains(&original_uri) || should_blocked_url(&original_uri) {
          let error_response = Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap();

          tracing::error!("Blocked!");

          return error_response.into();
        }

        // Create new URI.
        /*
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

        // Log the proxy redirection
        log_proxy_redirection(original_uri, new_uri.to_string());

        // Set request URI to the new one.
        *req.uri_mut() = new_uri;
        */

        tracing::info!("");
        *req.uri_mut() = Uri::from_str(format!("{}", original_uri).as_str()).unwrap();
      }
    }

    req.into()
  }

  async fn handle_response(
    &mut self,
    _context: &HttpContext,
    response: Response<Body>,
  ) -> Response<Body> {
    response
  }

  async fn should_intercept(&mut self, _ctx: &HttpContext, _req: &Request<Body>) -> bool {
    let uri = _req.uri().to_string();
    should_intercept_uri(&uri)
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

  // Get the certificate and private key.
  let mut private_key_bytes: &[u8] = &match fs::read(&pk_path) {
    // Try regenerating the CA stuff and read it again. If that doesn't work, quit.
    Ok(b) => b,
    Err(e) => {
      tracing::warn!("Encountered {}. Regenerating CA cert and retrying...", e);
      let data_path = DATA_PATH;
      generate_ca_files(&PathBuf::from(data_path));

      fs::read(&pk_path).expect("Could not read private key")
    }
  };

  let mut ca_cert_bytes: &[u8] = &match fs::read(&ca_path) {
    // Try regenerating the CA stuff and read it again. If that doesn't work, quit.
    Ok(b) => b,
    Err(e) => {
      tracing::warn!("Encountered {}. Regenerating CA cert and retrying...", e);
      let data_path = DATA_PATH;
      generate_ca_files(&PathBuf::from(data_path));

      fs::read(&ca_path).expect("Could not read certificate")
    }
  };

  // Parse the private key and certificate.
  let private_key_der = pemfile::pkcs8_private_keys(&mut private_key_bytes)
    .expect("Failed to parse private key")
    .into_iter()
    .next()
    .expect("No private key found");
  let private_key = rustls::PrivateKey(private_key_der);

  let ca_cert_der = pemfile::certs(&mut ca_cert_bytes)
    .expect("Failed to parse CA certificate")
    .into_iter()
    .next()
    .expect("No certificate found");
  let ca_cert = rustls::Certificate(ca_cert_der);

  // Create the certificate authority.
  let authority = RcgenAuthority::new(private_key, ca_cert, 1_000)
    .expect("Failed to create Certificate Authority");

  // Create an instance of the proxy.
  let proxy = ProxyBuilder::new()
    .with_addr(SocketAddr::from(([0, 0, 0, 0], proxy_port)))
    .with_rustls_client()
    .with_ca(authority)
    .with_http_handler(ProxyHandler)
    .build();

  // Start the proxy.
  let shutdown_signal = async {
    shutdown_rx.await.ok();
  };

  proxy.start(shutdown_signal).await.ok();
}

pub fn connect_to_proxy(proxy_port: u16) -> Result<(), String> {
  // Create 'ProxyServer' string.
  let server_string: String = format!(
    "http=127.0.0.1:{};https=127.0.0.1:{}",
    proxy_port, proxy_port
  );

  // Fetch the 'Internet Settings' registry key.
  let settings = Hive::CurrentUser
    .open(
      r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
      // Only write should be needed but too many cases of Culti not being able to read/write proxy settings
      Security::AllAccess,
    )
    .unwrap();

  // Set registry values.
  if let Err(e) = settings.set_value("ProxyServer", &Data::String(server_string.parse().map_err(|e| format!("Failed to parse server string: {}", e))?)) {
    return Err(format!("Failed to set ProxyServer registry value: {}", e));
  }

  if let Err(e) = settings.set_value("ProxyEnable", &Data::U32(1)) {
    return Err(format!("Failed to set ProxyEnable registry value: {}", e));
  }

  // Display the proxy domains being used
  if let Ok(user_domains) = USER_PROXY_DOMAINS.lock() {
    tracing::info!("Connected to the proxy on port {}.", proxy_port);
    tracing::info!("Active proxy domains ({} total):", user_domains.len());
  } else {
    tracing::info!("Connected to the proxy.");
  }

  Ok(())
}

pub fn disconnect_from_proxy() {
  // Fetch the 'Internet Settings' registry key with error handling
  match Hive::CurrentUser.open(
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    Security::AllAccess,
  ) {
    Ok(settings) => {
      // Set registry values with error handling
      match settings.set_value("ProxyEnable", &Data::U32(0)) {
        Ok(_) => {
          tracing::info!("Disconnected from proxy.");
        }
        Err(e) => {
          tracing::error!("⚠️ Failed to disable proxy in registry: {}", e);
        }
      }
    }
    Err(e) => {
      tracing::error!("⚠️ Failed to open Internet Settings registry key: {}", e);
    }
  }
}

pub fn generate_ca_files(path: &Path) {
  let mut params = CertificateParams::default();
  let mut details = DistinguishedName::new();

  // Set certificate details.
  details.push(DnType::CommonName, "InformatePS");
  details.push(DnType::OrganizationName, "Informate");
  details.push(DnType::CountryName, "ID");
  details.push(DnType::LocalityName, "ID");

  // Set details in the parameter.
  params.distinguished_name = details;
  // Set other properties.
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![
    KeyUsagePurpose::DigitalSignature,
    KeyUsagePurpose::KeyCertSign,
    KeyUsagePurpose::CrlSign,
  ];

  // Set valid period
  let now = Utc::now();
  params.not_before = date_time_ymd(now.year(), now.month() as u8, now.day() as u8);
  params.not_after = date_time_ymd(now.year() + 10, now.month() as u8, now.day() as u8);

  // Create certificate.
  let key_pair = KeyPair::generate().unwrap();
  let cert = params.self_signed(&key_pair).unwrap();
  let cert_crt = cert.pem();
  let private_key = key_pair.serialize_pem();

  // Make certificate directory.
  let cert_dir = path.join("ca");
  match fs::create_dir_all(&cert_dir) {
    Ok(_) => {}
    Err(e) => {
      tracing::error!("{}", e);
    }
  };

  // Write the certificate to a file.
  let cert_path = cert_dir.join("cert.crt");
  match fs::write(&cert_path, cert_crt) {
    Ok(_) => tracing::info!("Wrote certificate to {}", cert_path.to_str().unwrap()),
    Err(e) => tracing::error!(
      "Error writing certificate to {}: {}",
      cert_path.to_str().unwrap(),
      e
    ),
  }

  // Write the private key to a file.
  let private_key_path = cert_dir.join("private.key");
  match fs::write(&private_key_path, private_key) {
    Ok(_) => tracing::info!(
      "Wrote private key to {}",
      private_key_path.to_str().unwrap()
    ),
    Err(e) => tracing::error!(
      "Error writing private key to {}: {}",
      private_key_path.to_str().unwrap(),
      e
    ),
  }

  // Install certificate into the system's Root CA store.
  install_ca_files(&cert_path);
}

pub fn install_ca_files(cert_path: &Path) {
  create_hidden_command("certutil")
    .args(["-addstore", "-f", "Root", &cert_path.to_string_lossy()])
    .output()
    .expect("Failed to install certificate");

  tracing::info!("Installed certificate: {}", cert_path.to_string_lossy());
}

pub fn get_proxy_addr() -> Result<String, String> {
  SERVER
    .lock()
    .map(|addr| addr.clone())
    .map_err(|e| format!("Failed to get proxy address: {}", e))
}

pub fn set_proxy_addr(addr: String) -> Result<String, String> {
  SERVER
    .lock()
    .map(|mut server| {
      *server = addr.clone();
      format!("Proxy address set to: {}", addr)
    })
    .map_err(|e| format!("Failed to set proxy address: {}", e))
}

pub fn get_proxy_port() -> Result<u16, String> {
  PROXY_PORT
    .lock()
    .map(|port| *port)
    .map_err(|e| format!("Failed to get proxy port: {}", e))
}

pub fn set_proxy_port(port: u16) -> Result<String, String> {
  PROXY_PORT
    .lock()
    .map(|mut proxy_port| {
      *proxy_port = port;
      format!("Proxy port set to: {}", port)
    })
    .map_err(|e| format!("Failed to set proxy port: {}", e))
}

pub fn find_available_port() -> Result<u16, String> {
  use std::net::{TcpListener, SocketAddr};

  // Try to find an available port starting from 8080
  for port in 8080..=8999 {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpListener::bind(addr).is_ok() {
      return Ok(port);
    }
  }

  Err("No available port found in range 8080-8999".to_string())
}

pub fn start_proxy_with_port(port: u16) -> Result<String, String> {
  set_proxy_port(port)?;
  start_proxy()
}

pub fn start_proxy() -> Result<String, String> {
  let mut state = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

  // If proxy is already running, stop it first
  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    disconnect_from_proxy();
  }

  // Check if user proxy domains are empty, if so, initialize with default domains
  let domains_to_use = {
    let mut user_domains = USER_PROXY_DOMAINS
      .lock()
      .map_err(|e| format!("Failed to lock user domains: {}", e))?;

    if user_domains.is_empty() {
      if let Ok(default_domains) = DEFAULT_PROXY_DOMAINS.lock() {
        *user_domains = default_domains.clone();
        tracing::info!("User proxy domains were empty, initialized with default domains");
      }
    }

    user_domains.clone()
  };

  // Log the proxy domains that will be used
  tracing::info!("Proxy starting with the following domains:");
  for (index, domain) in domains_to_use.iter().enumerate() {
    tracing::info!("  {}. {}", index + 1, domain);
  }

  // // Blocked domains
  // tracing::info!("Blocked domains:");
  // if let Ok(blocked_domains) = DEFAULT_BLOCKED_DOMAINS.lock() {
  //   tracing::info!("Blocked domains ({} total)", blocked_domains.len())
  // }

  let runtime = Runtime::new().map_err(|e| format!("Failed to create runtime: {}", e))?;
  let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

  let data_path = DATA_PATH;
  let cert_path = PathBuf::from(data_path)
    .join("ca")
    .to_string_lossy()
    .to_string();

  let proxy_port = match PROXY_PORT.lock() {
    Ok(port) => *port,
    Err(e) => {
      return Err(format!("Failed to lock PROXY_PORT: {}", e));
    }
  };

  runtime.spawn(create_proxy_internal(proxy_port, cert_path, shutdown_rx));

  *state = Some(ProxyHandle {
    _runtime: runtime,
    shutdown_tx,
  });

  // Re-establish proxy connection after starting
  if let Err(e) = connect_to_proxy(proxy_port) {
    tracing::error!("⚠️ Failed to connect to proxy: {}", e);
  }

  Ok(format!("Proxy started successfully on port {} with {} domains configured", proxy_port, domains_to_use.len()))
}

pub fn stop_proxy() -> Result<String, String> {
  let mut state = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    disconnect_from_proxy();
    Ok("Proxy stopped successfully".to_string())
  } else {
    Err("Proxy is not running".to_string())
  }
}

pub fn check_proxy_status() -> Result<bool, String> {
  Ok(is_proxy_running())
}

pub fn is_proxy_running() -> bool {
  PROXY_STATE
    .lock()
    .map(|state| state.is_some())
    .unwrap_or(false)
}

pub fn get_proxy_domains() -> Result<Vec<String>, String> {
  DEFAULT_PROXY_DOMAINS
    .lock()
    .map(|domains| domains.clone())
    .map_err(|e| format!("Failed to get default proxy domains: {}", e))
}

pub fn get_user_proxy_domains() -> Result<Vec<String>, String> {
  USER_PROXY_DOMAINS
      .lock()
      .map(|domains| domains.clone())
      .map_err(|e| format!("Failed to get user proxy domains: {}", e))
}

pub fn get_all_proxy_domains() -> Result<Vec<String>, String> {
  let mut all_domains = Vec::new();

  if let Ok(default_domains) = DEFAULT_PROXY_DOMAINS.lock() {
    all_domains.extend(default_domains.clone());
  }

  if let Ok(user_domains) = USER_PROXY_DOMAINS.lock() {
    all_domains.extend(user_domains.clone());
  }

  Ok(all_domains)
}

pub fn get_active_proxy_domains() -> Result<Vec<String>, String> {
  USER_PROXY_DOMAINS
    .lock()
    .map(|domains| domains.clone())
    .map_err(|e| format!("Failed to get active proxy domains: {}", e))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub is_running: bool,
    pub port: u16,
    pub active_domains: Vec<String>,
    pub domains_count: usize,
}

pub fn get_proxy_status_with_domains() -> Result<ProxyStatus, String> {
  let is_running = is_proxy_running();
  let port = match PROXY_PORT.lock() {
    Ok(port) => *port,
    Err(e) => {
      return Err(format!("Failed to lock PROXY_PORT: {}", e));
    }
  };
  let active_domains = match USER_PROXY_DOMAINS.lock() {
    Ok(domains) => domains.clone(),
    Err(e) => {
      tracing::error!("⚠️ Failed to lock USER_PROXY_DOMAINS: {}", e);
      Vec::new()
    }
  };
  let domains_count = active_domains.len();

  Ok(ProxyStatus {
    is_running,
    port,
    active_domains,
    domains_count,
  })
}

pub fn initialize_user_domains_if_empty() -> Result<Vec<String>, String> {
  let mut user_domains = USER_PROXY_DOMAINS
    .lock()
    .map_err(|e| format!("Failed to lock user domains: {}", e))?;

  // If user domains are empty, initialize with default domains
  if user_domains.is_empty() {
    if let Ok(default_domains) = DEFAULT_PROXY_DOMAINS.lock() {
      *user_domains = default_domains.clone();
    }
  }

  Ok(user_domains.clone())
}

pub fn force_stop_proxy() -> Result<String, String> {
  let mut state = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    disconnect_from_proxy();
    Ok("Proxy force stopped successfully".to_string())
  } else {
    Ok("Proxy was not running".to_string())
  }
}

#[cfg(windows)]
fn enable_ansi_support() {
  use windows::Win32::System::Console::{
    GetStdHandle, GetConsoleMode, SetConsoleMode,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
  };
  use windows::Win32::Foundation::HANDLE;
  use windows::Win32::System::Console::CONSOLE_MODE;

  unsafe {
    let handle: HANDLE = GetStdHandle(STD_OUTPUT_HANDLE).unwrap();
    let mut mode: CONSOLE_MODE = CONSOLE_MODE(0);
    if GetConsoleMode(handle, &mut mode).is_ok() {
      let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }
  }
}

#[cfg(not(windows))]
fn enable_ansi_support() {}

#[tokio::main]
async fn main() {
  enable_ansi_support();

  let file_appender = rolling::daily("logs", "app.log");
  let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

  let file_layer = fmt::layer()
    .with_file(false)
    .with_target(false)
    .with_ansi(false)
    .with_writer(non_blocking)
    .with_filter(LevelFilter::INFO);

  let console_layer = fmt::layer()
    .with_file(false)
    .with_target(false)
    .with_ansi(true)
    .with_writer(std::io::stdout)
    .with_filter(LevelFilter::INFO);

  tracing_subscriber::registry()
    .with(console_layer)
    .with(file_layer)
    .init();

  let _ = start_proxy();

  tokio::signal::ctrl_c().await.unwrap();
  let _ = stop_proxy();

  std::mem::forget(guard);
}