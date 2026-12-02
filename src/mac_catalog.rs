//! Bounded read-only catalog projection; not a booking, availability or price guarantee.
//! Pinned Python v2: `services.py:1124-1131`, `_api_core.py:198-225` at
//! commit `7559e8fccd41458acce94f3f6c04b318a8c12511`. Rust uses finite f64,
//! i64, strict bounded transport, private fields and redacted Debug, unlike the
//! Python models. No full parity or deployed behavior is implied.

use crate::{
    encode_sandbox_id, mac_models, take_int, take_num, take_string, DaytonaClient, Error, MacModel,
};
use serde_json::{Map, Value};
use std::fmt;

/// One catalog response in server order.
pub struct MacCatalog {
    regions: Vec<MacCatalogRegion>,
}
/// A region and its reported model entries.
pub struct MacCatalogRegion {
    id: String,
    default_model: String,
    models: Vec<MacCatalogModel>,
}
/// A model, reported availability, and optional price.
pub struct MacCatalogModel {
    model: MacModel,
    available: i64,
    price: Option<MacPrice>,
}
/// Reported price fields; the display rate may be rounded and is not a billing guarantee.
pub struct MacPrice {
    currency: String,
    cents_per_hour: f64,
    period_cents: i64,
    period_seconds: i64,
}

macro_rules! redacted_debug {
    ($($t:ident),+ $(,)?) => {$ (
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($t), "([REDACTED])"))
            }
        }
    )+};
}
redacted_debug!(MacCatalog, MacCatalogRegion, MacCatalogModel, MacPrice);

impl MacCatalog {
    pub fn regions(&self) -> &[MacCatalogRegion] {
        &self.regions
    }
}
impl MacCatalogRegion {
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    pub fn expose_default_model(&self) -> &str {
        &self.default_model
    }
    pub fn models(&self) -> &[MacCatalogModel] {
        &self.models
    }
}
impl MacCatalogModel {
    pub fn model(&self) -> &MacModel {
        &self.model
    }
    pub fn available(&self) -> i64 {
        self.available
    }
    pub fn price(&self) -> Option<&MacPrice> {
        self.price.as_ref()
    }
}
impl MacPrice {
    pub fn expose_currency(&self) -> &str {
        &self.currency
    }
    pub fn cents_per_hour(&self) -> f64 {
        self.cents_per_hour
    }
    pub fn period_cents(&self) -> i64 {
        self.period_cents
    }
    pub fn period_seconds(&self) -> i64 {
        self.period_seconds
    }
}

impl DaytonaClient {
    /// Reads one bounded catalog. Reported availability and pricing are advisory,
    /// not a booking, quote, authorization or guarantee of future charges.
    pub async fn get_mac_catalog(&self, region: Option<&str>) -> Result<MacCatalog, Error> {
        let url = format!("{}{}", self.base, catalog_route(region));
        project(self.read_mac_catalog_json(url).await?)
    }
}

pub(crate) fn catalog_route(region: Option<&str>) -> String {
    let mut route = String::from("/mac-catalog");
    if let Some(region) = region {
        route.push_str("?region_ids=");
        route.push_str(&encode_sandbox_id(region).replace("%20", "+"));
    }
    route
}

fn object(value: Value) -> Result<Map<String, Value>, Error> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Error::InvalidResponse),
    }
}
pub(crate) fn project(value: Value) -> Result<MacCatalog, Error> {
    let mut root = object(value)?;
    let Some(Value::Array(regions)) = root.remove("regions") else {
        return Err(Error::InvalidResponse);
    };
    // Validate all container shapes before either count or scalar projection.
    let mut total = 0usize;
    for region in &regions {
        let Value::Object(region) = region else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::Array(models)) = region.get("models") else {
            return Err(Error::InvalidResponse);
        };
        total = total.saturating_add(models.len());
    }
    if regions.len() > 200 || total > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let regions = regions
        .into_iter()
        .map(project_region)
        .collect::<Result<_, _>>()?;
    Ok(MacCatalog { regions })
}
fn project_region(value: Value) -> Result<MacCatalogRegion, Error> {
    let mut region = object(value)?;
    let id = take_string(&mut region, "id")?;
    let default_model = take_string(&mut region, "default_model")?;
    let Some(Value::Array(models)) = region.remove("models") else {
        return Err(Error::InvalidResponse);
    };
    let models = models
        .into_iter()
        .map(project_entry)
        .collect::<Result<_, _>>()?;
    Ok(MacCatalogRegion {
        id,
        default_model,
        models,
    })
}
fn project_entry(value: Value) -> Result<MacCatalogModel, Error> {
    let mut entry = object(value)?;
    let model = mac_models::model(entry.remove("model").ok_or(Error::InvalidResponse)?)?;
    let available = take_int(&mut entry, "available")?;
    let price = match entry.remove("price") {
        Some(Value::Null) => None,
        Some(value) => Some(project_price(value)?),
        None => return Err(Error::InvalidResponse),
    };
    Ok(MacCatalogModel {
        model,
        available,
        price,
    })
}
fn project_price(value: Value) -> Result<MacPrice, Error> {
    let mut price = object(value)?;
    Ok(MacPrice {
        currency: take_string(&mut price, "currency")?,
        cents_per_hour: take_num(&mut price, "cents_per_hour")?,
        period_cents: take_int(&mut price, "period_cents")?,
        period_seconds: take_int(&mut price, "period_seconds")?,
    })
}
