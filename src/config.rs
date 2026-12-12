use std::fs;

use serde::Deserialize;

#[derive(Deserialize, Debug, Clone)]
pub struct Config {
  pub proxy: ProxyConfig,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ProxyConfig {
  #[allow(dead_code)]
  pub port: Option<u16>,
  pub bypass: bool,
  pub domains: DomainConfig,
  pub blocked_urls: BlockedUrlConfig,
}

#[derive(Deserialize, Debug, Clone)]
pub struct DomainConfig {
  pub list: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct BlockedUrlConfig {
  pub list: Vec<String>,
}

fn default_config() -> Config {
  Config {
    proxy: ProxyConfig {
      port: Some(8080),
      bypass: false,
      domains: DomainConfig {
        list: vec![
          ".json".to_string(),
        ],
      },
      blocked_urls: BlockedUrlConfig {
        list: vec![
          "/log/".to_string(),
        ],
      },
    },
  }
}

pub fn load_config(file: &str) -> Config {
  let content = match fs::read_to_string(file) {
    Ok(c) => c,
    Err(e) => {
      tracing::warn!("Failed to read config file '{}': {}. Using defaults.", file, e);
      return default_config();
    }
  };

  match toml::from_str::<Config>(&content) {
    Ok(cfg) => {
      tracing::debug!("Config loaded from '{}'", file);
      tracing::debug!("{:?}\n", cfg);

      if cfg.proxy.bypass == true {
        tracing::warn!("BYPASS MODE ACTIVE!")
      }

      cfg
    }
    Err(e) => {
      tracing::error!("Failed to parse config file '{}': {}. Using defaults.", file, e);
      default_config()
    }
  }
}