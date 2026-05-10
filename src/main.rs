#![recursion_limit = "512"]

mod config;
mod proxy;
mod response;
mod http_server;

use chrono::Local;
use tracing_subscriber::{fmt, layer::SubscriberExt as _, util::SubscriberInitExt as _, EnvFilter};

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

  let log_dir = "logs";
  std::fs::create_dir_all(log_dir).unwrap();
  let date = Local::now().format("%Y-%m-%d").to_string();
  let log_file_path = format!("{}/app-{}.log", log_dir, date);

  let file = std::fs::OpenOptions::new().create(true).write(true).append(true).open(log_file_path).unwrap();
  let (non_blocking, guard) = tracing_appender::non_blocking(file);

  let env_filter = EnvFilter::try_from_default_env()
    .unwrap_or_else(|_| EnvFilter::new("proxy_rs=debug,hudsucker=warn"));

  let file_layer = fmt::layer()
    // .with_file(false)
    // .with_target(false)
    .with_ansi(false)
    .with_writer(non_blocking);
    // .with_filter(LevelFilter::INFO);

  let console_layer = fmt::layer()
    // .with_file(false)
    // .with_target(false)
    .with_ansi(true)
    .with_writer(std::io::stdout);
    // .with_filter(LevelFilter::INFO);

  tracing_subscriber::registry()
    .with(env_filter)
    .with(console_layer)
    .with(file_layer)
    .init();

  let _ = proxy::start_proxy().await;
  // let _ = http_server::start_webserver().await;

  tokio::signal::ctrl_c().await.unwrap();

  // let _ = http_server::stop_webserver().await;
  let _ = proxy::stop_proxy().await;

  std::mem::forget(guard);
}