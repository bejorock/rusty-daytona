//! Bounded strict JSON response processing shared by snapshot resource reads.

use crate::{filesystem, network_error, DaytonaClient, Error, JsonParser};
use serde_json::Value;

#[cfg(test)]
thread_local! {
    pub(crate) static RESOURCE_CHUNK_OBSERVER: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>> = const { std::cell::RefCell::new(None) };
}

impl DaytonaClient {
    pub(crate) async fn read_resource_json(&self, url: String) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json(response).await
    }

    pub(crate) async fn read_mac_catalog_json(&self, url: String) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| JsonParser::parse_mac_catalog(body))
            .await
    }

    pub(crate) async fn read_organization_limits_json(&self, url: String) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| JsonParser::parse_organization_limits(body))
            .await
    }

    pub(crate) async fn read_project_budget_json(&self, url: String) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| JsonParser::parse_project_budget(body))
            .await
    }

    pub(crate) async fn read_mac_resource_json(
        &self,
        url: String,
        models: bool,
    ) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| JsonParser::parse_mac(body, models))
            .await
    }

    pub(crate) async fn read_mac_reservation_json(&self, url: String) -> Result<Value, Error> {
        let response = self.response(url).await?;
        self.decode_mac_reservation_json(response).await
    }

    pub(crate) async fn decode_mac_reservation_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| {
            JsonParser::parse_mac_reservation_detail(body)
        })
        .await
    }

    pub(crate) async fn decode_mac_reservation_batch_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_resource_json_with(response, |body| {
            JsonParser::parse_mac_reservation_batch(body)
        })
        .await
    }

    pub(crate) async fn decode_resource_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse(body))
            .await
    }

    pub(crate) async fn decode_preview_endpoints_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse_preview_endpoints(body))
            .await
    }

    pub(crate) async fn decode_sandbox_network_policy_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| {
            JsonParser::parse_sandbox_network_policy(body)
        })
        .await
    }

    pub(crate) async fn decode_sandbox_secrets_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse_sandbox_secrets(body))
            .await
    }

    pub(crate) async fn decode_sandbox_lifecycle_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse_sandbox_lifecycle(body))
            .await
    }

    pub(crate) async fn decode_sandbox_name_json(
        &self,
        response: reqwest::Response,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse_sandbox_name(body))
            .await
    }

    pub(crate) async fn read_image_json(&self, url: String, page: bool) -> Result<Value, Error> {
        let response = self.response(url).await?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        self.decode_image_json(response, page).await
    }

    pub(crate) async fn decode_image_json(
        &self,
        response: reqwest::Response,
        page: bool,
    ) -> Result<Value, Error> {
        self.decode_resource_json_with(response, |body| JsonParser::parse_image(body, page))
            .await
    }

    async fn decode_resource_json_with(
        &self,
        response: reqwest::Response,
        decode: impl FnOnce(&[u8]) -> Result<Value, Error>,
    ) -> Result<Value, Error> {
        let body = collect_resource_body(response, self.max_body.min(65_536), |len| {
            #[cfg(test)]
            if let Some(observer) = &self.test_body_chunk_observer {
                let _ = observer.send(len);
            }
            #[cfg(not(test))]
            let _ = len;
        })
        .await?;
        decode(&body)
    }
}

/// Collects a strictly typed, identity-encoded resource response under an actual-byte limit.
pub(crate) async fn collect_resource_body(
    mut response: reqwest::Response,
    limit: usize,
    mut record_chunk: impl FnMut(usize),
) -> Result<Vec<u8>, Error> {
    let mut types = response
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter();
    if !types
        .next()
        .is_some_and(|value| filesystem::valid_stat_json_type(value.as_bytes()))
        || types.next().is_some()
    {
        return Err(Error::InvalidResponse);
    }
    let mut encodings = response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter();
    if let Some(encoding) = encodings.next() {
        if !encoding
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
            || encodings.next().is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        record_chunk(chunk.len());
        #[cfg(test)]
        RESOURCE_CHUNK_OBSERVER.with(|observer| {
            if let Some(sender) = observer.borrow_mut().take() {
                let _ = sender.send(());
            }
        });
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(Error::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
