#![allow(unused)]

use hudsucker::hyper::{Body, Response, StatusCode};
use serde_json::json;

pub fn handle_zzz(method: &str, uri: String) -> Response<Body> {
  let body = json!({
    "retcode": 0,
    "region_list": [
      {
        "area": 3,
        "biz": "nap_global",
        "retcode": 0,
        "dispatch_url": "http://127.0.0.1:10100/zzz/query_gateway",
        "env": 2,
        "is_recommend": true,
        "name": "prod_gf_jp",
        "ping_url": "http://127.0.0.1:10100/zzz/ping",
        "title": "Asia",
      },
    ],
  });

  tracing::warn!("INTERCEPT! {} {} with custom response {}", method, uri, body.to_string());

  let builder = Response::builder()
    .header("Content-Type", "application/json")
    .status(StatusCode::OK)
    .body(Body::from(body.to_string()))
    .unwrap();

  builder
}