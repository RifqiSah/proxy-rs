use chrono::{Utc, Datelike};
use once_cell::sync::Lazy;
use tracing::instrument;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::{path::PathBuf, str::FromStr, sync::Mutex};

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

static PROXY_STATE: Lazy<Mutex<Option<ProxyHandle>>> = Lazy::new(|| Mutex::new(None));
static PROXY_PORT: Lazy<Mutex<u16>> = Lazy::new(|| Mutex::new(8080));

static DEFAULT_PROXY_DOMAINS: Lazy<Mutex<Vec<String>>> = Lazy::new(|| {
  Mutex::new(vec![
    ".json".to_string(),
    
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
    "hg-cdn.com".to_string(),
    "gryphline.com".to_string(),
    "dna-panstudio.com".to_string(),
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
    "/log/".to_string(),
    "/h5log/".to_string(),
    "/h5/upload".to_string(),
    "/asm/dataUpload".to_string(),
    "/sophon/dataUpload".to_string()
  ])
});

struct ProxyHandle {
  shutdown_tx: tokio::sync::oneshot::Sender<()>,
  join_handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct ProxyHandler;

// Helper function to check if URI should be intercepted based on domain list
fn should_intercept_uri(uri: &str) -> bool {
  if let Ok(user_domains) = DEFAULT_PROXY_DOMAINS.lock() {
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

// Helper function to check if url is blocked or not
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
    let method = req.method().as_str();
    let original_uri = req.uri().to_string();
    
    if should_intercept_uri(&original_uri) {
      // Handle CONNECTs
      if method == "CONNECT" {
        let builder = Response::builder()
          .header("DecryptEndpoint", "Created")
          .status(StatusCode::OK);
        let res = builder.body(()).unwrap();

        // Respond to CONNECT
        *res.body()
      } else {
        let original_header = req.headers();

        // check if blocked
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

        tracing::info!("{} {} {:?}", method, original_uri, original_header);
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
    Ok(b) => b,
    Err(e) => {
      // Try regenerating the CA stuff and read it again. If that doesn't work, quit.
      tracing::warn!("Encountered {}. Regenerating CA cert and retrying...", e);

      let data_path = DATA_PATH;
      generate_ca_files(&PathBuf::from(data_path));

      fs::read(&pk_path).expect("Could not read private key")
    }
  };

  let mut ca_cert_bytes: &[u8] = &match fs::read(&ca_path) {
    Ok(b) => b,
    Err(e) => {
      // Try regenerating the CA stuff and read it again. If that doesn't work, quit.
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
  if let Ok(user_domains) = DEFAULT_PROXY_DOMAINS.lock() {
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

pub async fn start_proxy() -> Result<String, String> {
  let mut state = PROXY_STATE
    .lock()
    .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

  // If proxy is already running, stop it first
  if let Some(handle) = state.take() {
    let _ = handle.shutdown_tx.send(());
    let _ = handle.join_handle.await;

    disconnect_from_proxy();
  }

  // Check if user proxy domains are empty, if so, initialize with default domains
  let domains_to_use = {
    let user_domains = DEFAULT_PROXY_DOMAINS
      .lock()
      .map_err(|e| format!("Failed to lock user domains: {}", e))?;

    user_domains.clone()
  };

  // Log the proxy domains that will be used
  tracing::info!("Proxy starting with the following domains:");
  for (index, domain) in domains_to_use.iter().enumerate() {
    tracing::info!(" {}. {}", index + 1, domain);
  }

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

  let join_handle = tokio::spawn(async move {
    let _ = create_proxy_internal(proxy_port, cert_path, shutdown_rx).await;
  });

  *state = Some(ProxyHandle {
    shutdown_tx,
    join_handle,
  });
  
  // Re-establish proxy connection after starting
  if let Err(e) = connect_to_proxy(proxy_port) {
    tracing::error!("⚠️ Failed to connect to proxy: {}", e);
  }

  Ok(format!("Proxy started successfully on port {} with {} domains configured", proxy_port, domains_to_use.len()))
}

pub async fn stop_proxy() -> Result<String, String> {
  let handle = {
    let mut state = PROXY_STATE
      .lock()
      .map_err(|e| format!("Failed to lock proxy state: {}", e))?;

    state.take()
  };
  
  if let Some(handle) = handle {
    let _ = handle.shutdown_tx.send(());
    let _ = handle.join_handle.await;
    
    disconnect_from_proxy();
    Ok("Proxy stopped successfully".to_string())
  } else {
    Err("Proxy is not running".to_string())
  }
}
