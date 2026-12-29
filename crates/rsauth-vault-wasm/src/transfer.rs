//! The two devices use their own clocks and vault memory (ADR-032).

use rsauth_vault::{Header, Memory, RetiredKey, TransferContext, TransferRequest, VaultTransfer};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};
use zeroize::Zeroizing;

use crate::{epoch, invalid, keys, read, system, thrown, write};

#[derive(Deserialize)]
struct Device {
    origin: String,
    account: String,
    header: Header,
    memory: Memory,
    retired: Vec<RetiredKey>,
}

impl Device {
    fn context(&self) -> Result<TransferContext<'_>, JsValue> {
        let now = epoch((js_sys::Date::now() / 1000.0).floor())
            .ok_or_else(|| invalid("Invalid device clock."))?;
        Ok(TransferContext {
            origin: &self.origin,
            account: &self.account,
            header: &self.header,
            memory: &self.memory,
            retired: &self.retired,
            now,
        })
    }
}

#[derive(Serialize)]
struct Opened {
    keys: Zeroizing<String>,
    memory: Memory,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Approval {
    request_id: String,
    proof: Zeroizing<String>,
    sealed: String,
}

#[wasm_bindgen(js_name = VaultTransfer)]
#[derive(Debug)]
pub struct WasmVaultTransfer(Option<VaultTransfer>);

fn consumed() -> JsValue {
    invalid("This vault transfer has ended.")
}

#[wasm_bindgen(js_class = VaultTransfer)]
impl WasmVaultTransfer {
    #[wasm_bindgen(constructor)]
    pub fn new(device: JsValue) -> Result<Self, JsValue> {
        let device: Device = read(device)?;
        let transfer = VaultTransfer::begin(&mut system, device.context()?).map_err(thrown)?;
        Ok(Self(Some(transfer)))
    }

    pub fn request(&self) -> Result<JsValue, JsValue> {
        write(self.0.as_ref().ok_or_else(consumed)?.request())
    }

    pub fn qr(&self) -> Result<JsValue, JsValue> {
        let transfer = self.0.as_ref().ok_or_else(consumed)?;
        Ok(JsValue::from_str(&transfer.qr()))
    }

    pub fn finish(&mut self, device: JsValue, sealed: &str) -> Result<JsValue, JsValue> {
        let transfer = self.0.take().ok_or_else(consumed)?;
        let device: Device = read(device)?;
        let (keys, memory) = transfer.finish(device.context()?, sealed).map_err(thrown)?;
        write(&Opened {
            keys: keys.export(),
            memory,
        })
    }
}

#[wasm_bindgen(js_name = transferRequestId)]
pub fn transfer_request_id(scanned: String) -> Result<String, JsValue> {
    let scanned = Zeroizing::new(scanned);
    rsauth_vault::transfer_request_id(&scanned)
        .map(str::to_owned)
        .map_err(thrown)
}

#[wasm_bindgen(js_name = approveTransfer)]
pub fn approve_transfer(
    device: JsValue,
    held: String,
    request: JsValue,
    scanned: String,
) -> Result<JsValue, JsValue> {
    let scanned = Zeroizing::new(scanned);
    let held = Zeroizing::new(held);
    let device: Device = read(device)?;
    let request: TransferRequest = read(request)?;
    let keys = keys(&held)?;
    let sealed =
        rsauth_vault::approve_transfer(&mut system, device.context()?, &keys, &request, &scanned)
            .map_err(thrown)?;
    write(&Approval {
        request_id: request.request_id,
        proof: Zeroizing::new(keys.proof()),
        sealed,
    })
}
