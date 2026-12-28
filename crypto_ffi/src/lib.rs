use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use matrix_sdk_crypto::store::types::BackupDecryptionKey;
use matrix_sdk_crypto::secret_storage::{AesHmacSha2EncryptedData, SecretStorageKey};
use matrix_sdk_crypto::types::events::room::encrypted::EncryptedEvent;
use matrix_sdk_crypto::types::requests::{
    AnyIncomingResponse, AnyOutgoingRequest, OutgoingRequest, OutgoingVerificationRequest,
    ToDeviceRequest,
};
use matrix_sdk_crypto::{
    AttachmentDecryptor, DecryptionSettings, EncryptionSettings, EncryptionSyncChanges,
    MediaEncryptionInfo, OlmMachine, OlmMachineBuilder, SasState, TrustRequirement, UserIdentity,
    Verification, VerificationRequestState,
};
use matrix_sdk_sqlite::SqliteCryptoStore;
use ruma::api::client::backup::get_backup_keys::v3::Response as GetBackupKeysResponse;
use ruma::api::client::keys::claim_keys::v3::Response as KeysClaimResponse;
use ruma::api::client::keys::get_keys::v3::Response as KeysQueryResponse;
use ruma::api::client::keys::upload_keys::v3::Response as KeysUploadResponse;
use ruma::api::client::keys::upload_signatures::v3::{
    Request as SignatureUploadRequest, Response as SignatureUploadResponse,
};
use ruma::api::client::sync::sync_events::DeviceLists;
use ruma::api::client::to_device::send_event_to_device::v3::Response as ToDeviceResponse;
use ruma::api::{IncomingResponse, IncomingResponseExt};
use ruma::events::key::verification::VerificationMethod;
use ruma::events::secret::request::SecretName;
use ruma::events::secret_storage::key::SecretStorageKeyEventContent;
use ruma::events::{AnyToDeviceEvent, EventContentFromType};
use ruma::serde::Raw;
use ruma::{
    OneTimeKeyAlgorithm, OwnedDeviceId, OwnedRoomId, OwnedTransactionId, OwnedUserId, RoomId, UInt,
    UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

struct CryptoHandle {
    rt: tokio::runtime::Runtime,
    machine: OlmMachine,
    last_error: Mutex<String>,
}

impl CryptoHandle {
    fn set_error(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = msg.into();
        }
    }

    fn clear_error(&self) {
        if let Ok(mut g) = self.last_error.lock() {
            g.clear();
        }
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn handles() -> &'static Mutex<HashMap<u64, std::sync::Arc<CryptoHandle>>> {
    static MAP: OnceLock<Mutex<HashMap<u64, std::sync::Arc<CryptoHandle>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_handle(id: u64) -> Option<std::sync::Arc<CryptoHandle>> {
    handles().lock().ok()?.get(&id).cloned()
}

unsafe fn slice_to_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err("null input pointer".into());
    }
    let bytes = slice::from_raw_parts(ptr, len);
    std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))
}

unsafe fn write_out(data: &[u8], out_ptr: *mut u8, out_cap: usize) -> i64 {
    if out_ptr.is_null() || out_cap < data.len() {
        return data.len() as i64;
    }
    let out = slice::from_raw_parts_mut(out_ptr, out_cap);
    out[..data.len()].copy_from_slice(data);
    data.len() as i64
}

#[derive(Serialize)]
struct WireOutgoingRequest {
    id: String,
    kind: String,
    method: String,
    path: String,
    body: String,
}

fn serialize_to_device(req: &ToDeviceRequest, id: &str) -> Result<WireOutgoingRequest, String> {
    let mut messages: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for (uid, dev_map) in &req.messages {
        let mut inner = BTreeMap::new();
        for (did, raw_ev) in dev_map {
            let val: Value = serde_json::from_str(raw_ev.json().get())
                .map_err(|e| format!("to_device serialize error: {e}"))?;
            inner.insert(did.to_string(), val);
        }
        messages.insert(uid.to_string(), inner);
    }
    let body = serde_json::to_string(&serde_json::json!({ "messages": messages }))
        .map_err(|e| e.to_string())?;
    let ev_type = req.event_type.to_string();
    let txn = req.txn_id.to_string();
    Ok(WireOutgoingRequest {
        id: id.to_string(),
        kind: "to_device".into(),
        method: "PUT".into(),
        path: format!("/_matrix/client/v3/sendToDevice/{ev_type}/{txn}"),
        body,
    })
}

fn encode_outgoing_request(req: OutgoingRequest) -> Result<Option<WireOutgoingRequest>, String> {
    let id = req.request_id().to_string();
    let wire = match req.request() {
        AnyOutgoingRequest::KeysUpload(r) => {
            let body = serde_json::to_string(&serde_json::json!({
                "device_keys": r.device_keys,
                "one_time_keys": r.one_time_keys,
                "fallback_keys": r.fallback_keys,
            }))
            .map_err(|e| e.to_string())?;
            WireOutgoingRequest {
                id,
                kind: "keys_upload".into(),
                method: "POST".into(),
                path: "/_matrix/client/v3/keys/upload".into(),
                body,
            }
        }
        AnyOutgoingRequest::KeysQuery(r) => {
            let body = serde_json::to_string(&serde_json::json!({
                "timeout": r.timeout.map(|d| d.as_millis() as u64).unwrap_or(10_000),
                "device_keys": r.device_keys,
            }))
            .map_err(|e| e.to_string())?;
            WireOutgoingRequest {
                id,
                kind: "keys_query".into(),
                method: "POST".into(),
                path: "/_matrix/client/v3/keys/query".into(),
                body,
            }
        }
        AnyOutgoingRequest::KeysClaim(r) => {
            let body = serde_json::to_string(&serde_json::json!({
                "timeout": r.timeout.map(|d| d.as_millis() as u64).unwrap_or(10_000),
                "one_time_keys": r.one_time_keys,
            }))
            .map_err(|e| e.to_string())?;
            WireOutgoingRequest {
                id,
                kind: "keys_claim".into(),
                method: "POST".into(),
                path: "/_matrix/client/v3/keys/claim".into(),
                body,
            }
        }
        AnyOutgoingRequest::ToDeviceRequest(r) => serialize_to_device(r, &id)?,
        AnyOutgoingRequest::SignatureUpload(r) => {
            let body = serde_json::to_string(&r.signed_keys).map_err(|e| e.to_string())?;
            WireOutgoingRequest {
                id,
                kind: "signature_upload".into(),
                method: "POST".into(),
                path: "/_matrix/client/v3/keys/signatures/upload".into(),
                body,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(wire))
}

fn parse_device_lists(val: &Value) -> DeviceLists {
    let mut dl = DeviceLists::new();
    if let Some(arr) = val.get("changed").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(uid) = OwnedUserId::try_from(s) {
                    dl.changed.push(uid);
                }
            }
        }
    }
    if let Some(arr) = val.get("left").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(uid) = OwnedUserId::try_from(s) {
                    dl.left.push(uid);
                }
            }
        }
    }
    dl
}

fn parse_otk_counts(val: &Value) -> BTreeMap<OneTimeKeyAlgorithm, UInt> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if let Some(n) = v.as_u64() {
                let alg = OneTimeKeyAlgorithm::from(k.as_str());
                if let Some(u) = UInt::new(n) {
                    out.insert(alg, u);
                }
            }
        }
    }
    out
}

fn parse_unused_fallback_keys(val: &Value) -> Option<Vec<OneTimeKeyAlgorithm>> {
    let arr = val.as_array()?;
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            out.push(OneTimeKeyAlgorithm::from(s));
        }
    }
    Some(out)
}

fn parse_to_device(val: &Value) -> Vec<Raw<AnyToDeviceEvent>> {
    let mut out = Vec::new();
    let Some(events) = val.get("events").and_then(|v| v.as_array()) else {
        return out;
    };
    for ev in events {
        if let Ok(raw) = serde_json::to_string(ev) {
            if let Ok(r) = Raw::from_json_string(raw) {
                out.push(r);
            }
        }
    }
    out
}

fn parse_ruma_resp<R: IncomingResponse>(body: &str) -> Result<R, String> {
    let resp = http::Response::builder()
        .status(200)
        .body(body.as_bytes())
        .map_err(|e| e.to_string())?;
    R::try_from_http_response(resp).map_err(|e| format!("ruma response parse error: {e:?}"))
}

fn open_inner(store_dir: &str, user_id: &str, device_id: &str) -> Result<u64, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio init failed: {e}"))?;
    let uid: OwnedUserId =
        UserId::parse(user_id).map_err(|e| format!("invalid user_id '{user_id}': {e}"))?;
    let did: OwnedDeviceId = device_id.into();
    let path = PathBuf::from(store_dir);

    let machine = rt
        .block_on(async {
            let store = SqliteCryptoStore::open(&path, None)
                .await
                .map_err(|e| format!("crypto store open failed: {e}"))?;
            OlmMachineBuilder::new(&uid, &did)
                .with_crypto_store(store)
                .build()
                .await
                .map_err(|e| format!("OlmMachine init failed: {e}"))
        })?;

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let handle = std::sync::Arc::new(CryptoHandle {
        rt,
        machine,
        last_error: Mutex::new(String::new()),
    });
    handles()
        .lock()
        .map_err(|_| "handle table poisoned".to_string())?
        .insert(id, handle);
    Ok(id)
}

fn receive_sync_inner(h: &CryptoHandle, sync_json: &str) -> Result<String, String> {
    let val: Value =
        serde_json::from_str(sync_json).map_err(|e| format!("invalid sync JSON: {e}"))?;
    let to_device_events = val
        .get("to_device")
        .map(parse_to_device)
        .unwrap_or_default();
    let changed_devices = val
        .get("device_lists")
        .map(parse_device_lists)
        .unwrap_or_default();
    let otk_counts = val
        .get("device_one_time_keys_count")
        .map(parse_otk_counts)
        .unwrap_or_default();
    let unused_fallback = val
        .get("device_unused_fallback_key_types")
        .and_then(parse_unused_fallback_keys);
    let next_batch = val
        .get("next_batch")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let settings = DecryptionSettings {
        sender_device_trust_requirement: TrustRequirement::Untrusted,
    };

    let (to_device_out, room_keys) = h
        .rt
        .block_on(async {
            let changes = EncryptionSyncChanges {
                to_device_events,
                changed_devices: &changed_devices,
                one_time_keys_counts: &otk_counts,
                unused_fallback_keys: unused_fallback.as_deref(),
                next_batch_token: next_batch,
            };
            h.machine
                .receive_sync_changes(changes, &settings)
                .await
                .map_err(|e| format!("receive_sync_changes failed: {e}"))
        })?;

    Ok(serde_json::json!({
        "to_device_count": to_device_out.len(),
        "room_keys_received": room_keys.len(),
    })
    .to_string())
}

fn outgoing_requests_inner(h: &CryptoHandle) -> Result<String, String> {
    let reqs = h
        .rt
        .block_on(h.machine.outgoing_requests())
        .map_err(|e| format!("outgoing_requests failed: {e}"))?;
    let mut out = Vec::new();
    for r in reqs {
        if let Some(w) = encode_outgoing_request(r)? {
            out.push(w);
        }
    }
    serde_json::to_string(&out).map_err(|e| e.to_string())
}

fn mark_request_sent_inner(
    h: &CryptoHandle,
    req_id: &str,
    kind: &str,
    resp_json: &str,
) -> Result<String, String> {
    let txn_id: OwnedTransactionId = req_id.into();
    let body = if resp_json.trim().is_empty() {
        "{}"
    } else {
        resp_json
    };

    h.rt.block_on(async {
        match kind {
            "keys_upload" => {
                let parsed: KeysUploadResponse = parse_ruma_resp(body)?;
                h.machine
                    .mark_request_as_sent(&txn_id, AnyIncomingResponse::KeysUpload(&parsed))
                    .await
                    .map_err(|e| format!("mark keys_upload failed: {e}"))?;
            }
            "keys_query" => {
                let parsed: KeysQueryResponse = parse_ruma_resp(body)?;
                h.machine
                    .mark_request_as_sent(&txn_id, AnyIncomingResponse::KeysQuery(&parsed))
                    .await
                    .map_err(|e| format!("mark keys_query failed: {e}"))?;
            }
            "keys_claim" => {
                let parsed: KeysClaimResponse = parse_ruma_resp(body)?;
                h.machine
                    .mark_request_as_sent(&txn_id, AnyIncomingResponse::KeysClaim(&parsed))
                    .await
                    .map_err(|e| format!("mark keys_claim failed: {e}"))?;
            }
            "to_device" => {
                let parsed = ToDeviceResponse::new();
                h.machine
                    .mark_request_as_sent(&txn_id, AnyIncomingResponse::ToDevice(&parsed))
                    .await
                    .map_err(|e| format!("mark to_device failed: {e}"))?;
            }
            "signature_upload" => {
                let parsed: SignatureUploadResponse = parse_ruma_resp(body)?;
                h.machine
                    .mark_request_as_sent(&txn_id, AnyIncomingResponse::SignatureUpload(&parsed))
                    .await
                    .map_err(|e| format!("mark signature_upload failed: {e}"))?;
            }
            other => return Err(format!("unknown outgoing request kind: {other}")),
        }
        Ok::<(), String>(())
    })?;

    Ok(r#"{"ok":true}"#.into())
}

fn decrypt_event_inner(h: &CryptoHandle, room_id: &str, event_json: &str) -> Result<String, String> {
    let rid: OwnedRoomId =
        RoomId::parse(room_id).map_err(|e| format!("invalid room_id '{room_id}': {e}"))?;
    let raw: Raw<EncryptedEvent> = Raw::from_json_string(event_json.to_string())
        .map_err(|e| format!("invalid encrypted event JSON: {e}"))?;
    let settings = DecryptionSettings {
        sender_device_trust_requirement: TrustRequirement::Untrusted,
    };
    let dec = h
        .rt
        .block_on(h.machine.decrypt_room_event(&raw, &rid, &settings))
        .map_err(|e| format!("decrypt failed: {e}"))?;
    Ok(dec.event.json().get().to_string())
}

#[derive(Serialize)]
struct EncryptResult {
    encrypted_content: Value,
    outgoing_requests: Vec<WireOutgoingRequest>,
}

fn encrypt_event_inner(
    h: &CryptoHandle,
    room_id: &str,
    members_json: &str,
    event_type: &str,
    content_json: &str,
) -> Result<String, String> {
    let rid: OwnedRoomId =
        RoomId::parse(room_id).map_err(|e| format!("invalid room_id '{room_id}': {e}"))?;
    let member_strs: Vec<String> = serde_json::from_str(members_json)
        .map_err(|e| format!("invalid members JSON: {e}"))?;
    let mut users: Vec<OwnedUserId> = Vec::with_capacity(member_strs.len());
    for m in &member_strs {
        let uid = UserId::parse(m).map_err(|e| format!("invalid member user_id '{m}': {e}"))?;
        users.push(uid);
    }
    let raw_content: Raw<ruma::events::AnyMessageLikeEventContent> =
        Raw::from_json_string(content_json.to_string())
            .map_err(|e| format!("invalid content JSON: {e}"))?;

    let (encrypted_raw, outgoing) = h.rt.block_on(async {
        h.machine
            .update_tracked_users(users.iter().map(|u| u.as_ref()))
            .await
            .map_err(|e| format!("update_tracked_users failed: {e}"))?;

        let mut reqs = Vec::new();
        if let Some((txn_id, claim_req)) = h
            .machine
            .get_missing_sessions(users.iter().map(|u| u.as_ref()))
            .await
            .map_err(|e| format!("get_missing_sessions failed: {e}"))?
        {
            let body = serde_json::to_string(&serde_json::json!({
                "timeout": claim_req.timeout.map(|d| d.as_millis() as u64).unwrap_or(10_000),
                "one_time_keys": claim_req.one_time_keys,
            }))
            .map_err(|e| e.to_string())?;
            reqs.push(WireOutgoingRequest {
                id: txn_id.to_string(),
                kind: "keys_claim".into(),
                method: "POST".into(),
                path: "/_matrix/client/v3/keys/claim".into(),
                body,
            });
        }

        let share_reqs = h
            .machine
            .share_room_key(
                &rid,
                users.iter().map(|u| u.as_ref()),
                EncryptionSettings::default(),
            )
            .await
            .map_err(|e| format!("share_room_key failed: {e}"))?;
        for sr in share_reqs {
            let td = sr.as_ref();
            reqs.push(serialize_to_device(td, &td.txn_id.to_string())?);
        }

        let encrypted = h
            .machine
            .encrypt_room_event_raw(&rid, event_type, &raw_content)
            .await
            .map_err(|e| format!("encrypt_room_event_raw failed: {e}"))?;

        Ok::<_, String>((encrypted.content, reqs))
    })?;

    let enc_val: Value =
        serde_json::from_str(encrypted_raw.json().get()).map_err(|e| e.to_string())?;
    serde_json::to_string(&EncryptResult {
        encrypted_content: enc_val,
        outgoing_requests: outgoing,
    })
    .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct SecretStorageEncryptedWrapper {
    encrypted: BTreeMap<String, AesHmacSha2EncryptedData>,
}

#[derive(Deserialize)]
struct SecretStorageKeyInfoWrapper {
    key_id: String,
    content: Box<serde_json::value::RawValue>,
}

fn encode_outgoing_verification_request(
    req: OutgoingVerificationRequest,
) -> Result<Option<WireOutgoingRequest>, String> {
    match req {
        OutgoingVerificationRequest::ToDevice(td) => {
            Ok(Some(serialize_to_device(&td, &td.txn_id.to_string())?))
        }
        OutgoingVerificationRequest::InRoom(_) => Ok(None),
    }
}

fn encode_signature_upload(req: SignatureUploadRequest) -> Result<WireOutgoingRequest, String> {
    let body = serde_json::to_string(&req.signed_keys).map_err(|e| e.to_string())?;
    Ok(WireOutgoingRequest {
        id: String::new(),
        kind: "signature_upload".into(),
        method: "POST".into(),
        path: "/_matrix/client/v3/keys/signatures/upload".into(),
        body,
    })
}

fn drain_outgoing_into(h: &CryptoHandle, out: &mut Vec<WireOutgoingRequest>) -> Result<(), String> {
    let reqs = h
        .rt
        .block_on(h.machine.outgoing_requests())
        .map_err(|e| format!("outgoing_requests failed: {e}"))?;
    for r in reqs {
        if let Some(w) = encode_outgoing_request(r)? {
            out.push(w);
        }
    }
    Ok(())
}

fn request_self_verification_inner(h: &CryptoHandle) -> Result<String, String> {
    let own_uid = h.machine.user_id().to_owned();
    let methods = vec![VerificationMethod::SasV1];

    let started = h.rt.block_on(async {
        if let Some(UserIdentity::Own(own)) = h
            .machine
            .get_identity(&own_uid, None)
            .await
            .map_err(|e| format!("get_identity failed: {e}"))?
        {
            let (req, out_req) = own
                .request_verification_with_methods(methods)
                .await
                .map_err(|e| format!("request_verification failed: {e}"))?;
            return Ok::<_, String>(Some((req.flow_id().as_str().to_string(), out_req)));
        }

        let devices = h
            .machine
            .get_user_devices(&own_uid, None)
            .await
            .map_err(|e| format!("get_user_devices failed: {e}"))?;
        if let Some(other) = devices.devices().find(|d| !d.is_our_own_device()) {
            let (req, out_req) = other.request_verification_with_methods(methods);
            return Ok(Some((req.flow_id().as_str().to_string(), out_req)));
        }

        h.machine
            .update_tracked_users([own_uid.as_ref()])
            .await
            .map_err(|e| format!("update_tracked_users failed: {e}"))?;
        Ok(None)
    })?;

    let mut outgoing = Vec::new();
    let (status, flow_id) = match started {
        Some((fid, out_req)) => {
            if let Some(w) = encode_outgoing_verification_request(out_req)? {
                outgoing.push(w);
            }
            ("ok", fid)
        }
        None => ("need_sync", String::new()),
    };
    drain_outgoing_into(h, &mut outgoing)?;

    Ok(serde_json::json!({
        "status": status,
        "flow_id": flow_id,
        "outgoing_requests": outgoing,
    })
    .to_string())
}

fn emojis_to_json(emojis: Option<[matrix_sdk_crypto::Emoji; 7]>) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(arr) = emojis {
        for e in arr {
            out.push(serde_json::json!({
                "symbol": e.symbol,
                "description": e.description,
            }));
        }
    }
    out
}

fn poll_verification_inner(h: &CryptoHandle) -> Result<String, String> {
    let (has_backup_key, device_verified) = h.rt.block_on(async {
        let saved = h
            .machine
            .backup_machine()
            .get_backup_keys()
            .await
            .map(|k| k.decryption_key.is_some())
            .unwrap_or(false);
        let has_key = if saved {
            true
        } else {
            h.machine
                .store()
                .get_secrets_from_inbox(&SecretName::RecoveryKey)
                .await
                .map(|items| !items.is_empty())
                .unwrap_or(false)
        };
        let verified = if let Ok(Some(dev)) = h
            .machine
            .get_device(h.machine.user_id(), h.machine.device_id(), None)
            .await
        {
            dev.is_verified()
        } else {
            false
        } || h.machine.cross_signing_status().await.is_complete();
        (has_key, verified)
    });

    let own_uid = h.machine.user_id();
    let reqs = h.machine.get_verification_requests(own_uid);

    let chosen = reqs
        .iter()
        .find(|r| !r.is_done() && !r.is_cancelled())
        .or_else(|| reqs.iter().find(|r| r.is_done()))
        .or_else(|| reqs.iter().rev().find(|r| r.is_cancelled()));

    let active = match chosen {
        None => Value::Null,
        Some(r) => {
            let mut emojis = Vec::new();
            let mut cancel_reason = String::new();
            let stage = match r.state() {
                VerificationRequestState::Created { .. } => "created",
                VerificationRequestState::Requested { .. } => "requested",
                VerificationRequestState::Ready { .. } => "ready",
                VerificationRequestState::Transitioned {
                    verification: Verification::SasV1(sas),
                    ..
                } => match sas.state() {
                    SasState::Created { .. } => "sas_created",
                    SasState::Started { .. } => "sas_started",
                    SasState::Accepted { .. } => "sas_accepted",
                    SasState::KeysExchanged { emojis: es, .. } => {
                        emojis = emojis_to_json(es.map(|x| x.emojis).or_else(|| sas.emoji()));
                        "emojis"
                    }
                    SasState::Confirmed => {
                        emojis = emojis_to_json(sas.emoji());
                        "confirmed"
                    }
                    SasState::Done { .. } => "done",
                    SasState::Cancelled(info) => {
                        cancel_reason = info.reason().to_string();
                        "cancelled"
                    }
                },
                VerificationRequestState::Transitioned { .. } => "sas_created",
                VerificationRequestState::Done => "done",
                VerificationRequestState::Cancelled(info) => {
                    cancel_reason = info.reason().to_string();
                    "cancelled"
                }
            };
            serde_json::json!({
                "flow_id": r.flow_id().as_str(),
                "stage": stage,
                "we_started": r.we_started(),
                "emojis": emojis,
                "cancel_reason": cancel_reason,
            })
        }
    };

    Ok(serde_json::json!({
        "has_backup_key": has_backup_key,
        "device_verified": device_verified,
        "active": active,
    })
    .to_string())
}

fn accept_verification_inner(h: &CryptoHandle, flow_id: &str) -> Result<String, String> {
    let own_uid = h.machine.user_id();
    let mut outgoing = Vec::new();

    let handled_sas = match h.machine.get_verification(own_uid, flow_id) {
        Some(Verification::SasV1(sas)) => {
            if matches!(sas.state(), SasState::Started { .. }) {
                if let Some(out) = sas.accept() {
                    if let Some(w) = encode_outgoing_verification_request(out)? {
                        outgoing.push(w);
                    }
                }
                true
            } else {
                false
            }
        }
        _ => false,
    };

    if !handled_sas {
        if let Some(req) = h.machine.get_verification_request(own_uid, flow_id) {
            match req.state() {
                VerificationRequestState::Requested { .. } => {
                    if let Some(out) = req.accept_with_methods(vec![VerificationMethod::SasV1]) {
                        if let Some(w) = encode_outgoing_verification_request(out)? {
                            outgoing.push(w);
                        }
                    }
                }
                VerificationRequestState::Ready { .. } => {
                    let started = h
                        .rt
                        .block_on(req.start_sas())
                        .map_err(|e| format!("start_sas failed: {e}"))?;
                    if let Some((_sas, out)) = started {
                        if let Some(w) = encode_outgoing_verification_request(out)? {
                            outgoing.push(w);
                        }
                    }
                }
                VerificationRequestState::Transitioned {
                    verification: Verification::SasV1(sas),
                    ..
                } => {
                    if matches!(sas.state(), SasState::Started { .. }) {
                        if let Some(out) = sas.accept() {
                            if let Some(w) = encode_outgoing_verification_request(out)? {
                                outgoing.push(w);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    drain_outgoing_into(h, &mut outgoing)?;
    Ok(serde_json::json!({ "outgoing_requests": outgoing }).to_string())
}

fn confirm_sas_inner(h: &CryptoHandle, flow_id: &str) -> Result<String, String> {
    let own_uid = h.machine.user_id();
    let sas = match h.machine.get_verification(own_uid, flow_id) {
        Some(Verification::SasV1(sas)) => Some(sas),
        _ => match h.machine.get_verification_request(own_uid, flow_id) {
            Some(req) => match req.state() {
                VerificationRequestState::Transitioned {
                    verification: Verification::SasV1(sas),
                    ..
                } => Some(sas),
                _ => None,
            },
            None => None,
        },
    };
    let Some(sas) = sas else {
        return Err(format!("no active SAS verification for flow_id '{flow_id}'"));
    };

    let (reqs, sig_req) = h
        .rt
        .block_on(sas.confirm())
        .map_err(|e| format!("sas.confirm failed: {e}"))?;

    let mut outgoing = Vec::new();
    for r in reqs {
        if let Some(w) = encode_outgoing_verification_request(r)? {
            outgoing.push(w);
        }
    }
    if let Some(sr) = sig_req {
        outgoing.push(encode_signature_upload(sr)?);
    }
    drain_outgoing_into(h, &mut outgoing)?;

    Ok(serde_json::json!({ "outgoing_requests": outgoing }).to_string())
}

fn cancel_verification_inner(h: &CryptoHandle, flow_id: &str) -> Result<String, String> {
    let own_uid = h.machine.user_id();
    let mut outgoing = Vec::new();

    if let Some(Verification::SasV1(sas)) = h.machine.get_verification(own_uid, flow_id) {
        if let Some(out) = sas.cancel() {
            if let Some(w) = encode_outgoing_verification_request(out)? {
                outgoing.push(w);
            }
        }
    } else if let Some(req) = h.machine.get_verification_request(own_uid, flow_id) {
        if let Some(out) = req.cancel() {
            if let Some(w) = encode_outgoing_verification_request(out)? {
                outgoing.push(w);
            }
        }
    }

    drain_outgoing_into(h, &mut outgoing)?;
    Ok(serde_json::json!({ "outgoing_requests": outgoing }).to_string())
}

fn decrypt_and_import_room_keys(
    h: &CryptoHandle,
    backup_dec_key: BackupDecryptionKey,
    backup_version: &str,
    room_keys_json: &str,
) -> Result<String, String> {
    let backup_resp: GetBackupKeysResponse = parse_ruma_resp(room_keys_json)?;

    let mut decrypted_map: BTreeMap<OwnedRoomId, BTreeMap<String, _>> = BTreeMap::new();
    let mut failed_sessions = 0usize;
    for (room_id, room_backup) in backup_resp.rooms {
        let mut sessions = BTreeMap::new();
        for (session_id, raw_key_data) in room_backup.sessions {
            let Ok(key_data) = raw_key_data.deserialize() else {
                failed_sessions += 1;
                continue;
            };
            let Ok(val) = serde_json::to_value(&key_data.session_data) else {
                failed_sessions += 1;
                continue;
            };
            let (Some(eph), Some(mac), Some(ct)) = (
                val.get("ephemeral").and_then(|v| v.as_str()),
                val.get("mac").and_then(|v| v.as_str()),
                val.get("ciphertext").and_then(|v| v.as_str()),
            ) else {
                failed_sessions += 1;
                continue;
            };
            match backup_dec_key.decrypt_v1(eph, mac, ct) {
                Ok(plain) => {
                    if let Ok(backed_up) = serde_json::from_str(&plain) {
                        sessions.insert(session_id, backed_up);
                    } else {
                        failed_sessions += 1;
                    }
                }
                Err(_) => {
                    failed_sessions += 1;
                }
            }
        }
        if !sessions.is_empty() {
            decrypted_map.insert(room_id, sessions);
        }
    }

    let (imported, total) = h.rt.block_on(async {
        h.machine
            .backup_machine()
            .save_decryption_key(Some(backup_dec_key), Some(backup_version.to_string()))
            .await
            .map_err(|e| format!("save_decryption_key failed: {e}"))?;
        let res = h
            .machine
            .backup_machine()
            .import_backed_up_room_keys(decrypted_map, |_, _| {})
            .await
            .map_err(|e| format!("import_backed_up_room_keys failed: {e}"))?;
        Ok::<_, String>((res.imported_count, res.total_count))
    })?;

    Ok(serde_json::json!({
        "imported": imported,
        "total": total,
        "failed": failed_sessions,
    })
    .to_string())
}

fn import_backup_with_stored_key_inner(
    h: &CryptoHandle,
    backup_version: &str,
    room_keys_json: &str,
) -> Result<String, String> {
    let (maybe_key, from_inbox) = h.rt.block_on(async {
        let keys = h
            .machine
            .backup_machine()
            .get_backup_keys()
            .await
            .map_err(|e| format!("get_backup_keys failed: {e}"))?;
        if let Some(dk) = keys.decryption_key {
            return Ok::<_, String>((Some(dk), false));
        }

        let inbox = h
            .machine
            .store()
            .get_secrets_from_inbox(&SecretName::RecoveryKey)
            .await
            .map_err(|e| format!("get_secrets_from_inbox failed: {e}"))?;
        for raw_secret in inbox.into_iter().rev() {
            if let Ok(dk) = BackupDecryptionKey::from_base64(raw_secret.trim()) {
                return Ok((Some(dk), true));
            }
        }
        Ok((None, false))
    })?;
    let Some(dec_key) = maybe_key else {
        return Err("no gossipped backup decryption key stored yet".into());
    };
    let out = decrypt_and_import_room_keys(h, dec_key, backup_version, room_keys_json)?;
    if from_inbox {
        let _ = h
            .rt
            .block_on(h.machine.store().delete_secrets_from_inbox(&SecretName::RecoveryKey));
    }
    Ok(out)
}

fn import_backup_inner(
    h: &CryptoHandle,
    recovery_key: &str,
    key_info_json: &str,
    backup_secret_json: &str,
    backup_version: &str,
    room_keys_json: &str,
) -> Result<String, String> {
    let key_info_str = key_info_json.trim();
    let backup_secret_str = backup_secret_json.trim();

    let backup_dec_key = if !key_info_str.is_empty() && !backup_secret_str.is_empty() {
        let info_wrap: SecretStorageKeyInfoWrapper = serde_json::from_str(key_info_str)
            .map_err(|e| format!("invalid secret storage key info JSON: {e}"))?;
        let key_content = SecretStorageKeyEventContent::from_parts(&info_wrap.key_id, &info_wrap.content)
            .map_err(|e| format!("invalid secret storage key info: {e}"))?;
        let sss_key = SecretStorageKey::from_account_data(recovery_key.trim(), key_content)
            .map_err(|e| format!("invalid recovery key: {e}"))?;
        let wrapper: SecretStorageEncryptedWrapper = serde_json::from_str(backup_secret_str)
            .map_err(|e| format!("invalid m.megolm_backup.v1 JSON: {e}"))?;
        let enc_data = wrapper
            .encrypted
            .get(sss_key.key_id())
            .ok_or_else(|| "m.megolm_backup.v1 not encrypted with default recovery key".to_string())?;
        let secret_name = SecretName::from("m.megolm_backup.v1");
        let plaintext = sss_key
            .decrypt(enc_data, &secret_name)
            .map_err(|e| format!("failed to decrypt backup secret (wrong recovery key?): {e}"))?;
        let b64_key = std::str::from_utf8(&plaintext)
            .map_err(|e| format!("decrypted backup key is not UTF-8: {e}"))?
            .trim();
        BackupDecryptionKey::from_base64(b64_key)
            .map_err(|e| format!("invalid backup decryption key: {e}"))?
    } else {
        let trimmed = recovery_key.trim();
        if let Ok(k) = BackupDecryptionKey::from_base64(trimmed) {
            k
        } else {
            let decoded = B64
                .decode(trimmed)
                .map_err(|e| format!("could not decode backup key: {e}"))?;
            let as_b64 = B64.encode(decoded);
            BackupDecryptionKey::from_base64(&as_b64)
                .map_err(|e| format!("invalid backup key bytes: {e}"))?
        }
    };

    decrypt_and_import_room_keys(h, backup_dec_key, backup_version, room_keys_json)
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_open(
    store_dir_ptr: *const u8,
    store_dir_len: usize,
    user_id_ptr: *const u8,
    user_id_len: usize,
    device_id_ptr: *const u8,
    device_id_len: usize,
    err_ptr: *mut u8,
    err_cap: usize,
) -> u64 {
    let result = (|| {
        let dir = slice_to_str(store_dir_ptr, store_dir_len)?;
        let uid = slice_to_str(user_id_ptr, user_id_len)?;
        let did = slice_to_str(device_id_ptr, device_id_len)?;
        open_inner(dir, uid, did)
    })();
    match result {
        Ok(id) => id,
        Err(msg) => {
            if !err_ptr.is_null() && err_cap > 0 {
                let bytes = msg.as_bytes();
                let n = bytes.len().min(err_cap);
                slice::from_raw_parts_mut(err_ptr, n).copy_from_slice(&bytes[..n]);
            }
            0
        }
    }
}

#[no_mangle]
pub extern "C" fn bm_crypto_close(handle: u64) {
    if let Ok(mut map) = handles().lock() {
        map.remove(&handle);
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_last_error(
    handle: u64,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return write_out(b"invalid crypto handle", out_ptr, out_cap);
    };
    let msg = h
        .last_error
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "poisoned error lock".into());
    write_out(msg.as_bytes(), out_ptr, out_cap)
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_receive_sync(
    handle: u64,
    sync_ptr: *const u8,
    sync_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = slice_to_str(sync_ptr, sync_len).and_then(|s| receive_sync_inner(&h, s));
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_outgoing_requests(
    handle: u64,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    match outgoing_requests_inner(&h) {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_mark_request_sent(
    handle: u64,
    req_id_ptr: *const u8,
    req_id_len: usize,
    kind_ptr: *const u8,
    kind_len: usize,
    resp_ptr: *const u8,
    resp_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = (|| {
        let rid = slice_to_str(req_id_ptr, req_id_len)?;
        let kind = slice_to_str(kind_ptr, kind_len)?;
        let resp = slice_to_str(resp_ptr, resp_len)?;
        mark_request_sent_inner(&h, rid, kind, resp)
    })();
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_decrypt_event(
    handle: u64,
    room_ptr: *const u8,
    room_len: usize,
    ev_ptr: *const u8,
    ev_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = (|| {
        let rid = slice_to_str(room_ptr, room_len)?;
        let ev = slice_to_str(ev_ptr, ev_len)?;
        decrypt_event_inner(&h, rid, ev)
    })();
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_encrypt_event(
    handle: u64,
    room_ptr: *const u8,
    room_len: usize,
    members_ptr: *const u8,
    members_len: usize,
    ev_type_ptr: *const u8,
    ev_type_len: usize,
    content_ptr: *const u8,
    content_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = (|| {
        let rid = slice_to_str(room_ptr, room_len)?;
        let members = slice_to_str(members_ptr, members_len)?;
        let ev_type = slice_to_str(ev_type_ptr, ev_type_len)?;
        let content = slice_to_str(content_ptr, content_len)?;
        encrypt_event_inner(&h, rid, members, ev_type, content)
    })();
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_import_backup(
    handle: u64,
    rec_key_ptr: *const u8,
    rec_key_len: usize,
    key_info_ptr: *const u8,
    key_info_len: usize,
    backup_secret_ptr: *const u8,
    backup_secret_len: usize,
    version_ptr: *const u8,
    version_len: usize,
    room_keys_ptr: *const u8,
    room_keys_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = (|| {
        let rk = slice_to_str(rec_key_ptr, rec_key_len)?;
        let ki = slice_to_str(key_info_ptr, key_info_len)?;
        let bs = slice_to_str(backup_secret_ptr, backup_secret_len)?;
        let ver = slice_to_str(version_ptr, version_len)?;
        let keys = slice_to_str(room_keys_ptr, room_keys_len)?;
        import_backup_inner(&h, rk, ki, bs, ver, keys)
    })();
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_request_self_verification(
    handle: u64,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    match request_self_verification_inner(&h) {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_poll_verification(
    handle: u64,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    match poll_verification_inner(&h) {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_accept_verification(
    handle: u64,
    flow_ptr: *const u8,
    flow_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = slice_to_str(flow_ptr, flow_len).and_then(|f| accept_verification_inner(&h, f));
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_confirm_sas(
    handle: u64,
    flow_ptr: *const u8,
    flow_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = slice_to_str(flow_ptr, flow_len).and_then(|f| confirm_sas_inner(&h, f));
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_cancel_verification(
    handle: u64,
    flow_ptr: *const u8,
    flow_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = slice_to_str(flow_ptr, flow_len).and_then(|f| cancel_verification_inner(&h, f));
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

fn decrypt_attachment_inner(ciphertext: &[u8], file_json: &str) -> Result<Vec<u8>, String> {
    let info: MediaEncryptionInfo = serde_json::from_str(file_json)
        .map_err(|e| format!("invalid encrypted file JSON: {e}"))?;
    let mut cursor = Cursor::new(ciphertext);
    let mut dec = AttachmentDecryptor::new(&mut cursor, info)
        .map_err(|e| format!("decryptor init failed: {e}"))?;
    let mut plain = Vec::new();
    dec.read_to_end(&mut plain)
        .map_err(|e| format!("attachment decrypt failed: {e}"))?;
    Ok(plain)
}

fn encrypt_attachment_inner(plaintext: &[u8]) -> Result<(Vec<u8>, String), String> {
    use matrix_sdk_crypto::AttachmentEncryptor;
    let mut reader = Cursor::new(plaintext);
    let mut enc = AttachmentEncryptor::new(&mut reader);
    let mut ct = Vec::new();
    enc.read_to_end(&mut ct)
        .map_err(|e| format!("attachment encrypt failed: {e}"))?;
    let info = enc.finish();
    let info_json = serde_json::to_string(&info)
        .map_err(|e| format!("serialize MediaEncryptionInfo failed: {e}"))?;
    Ok((ct, info_json))
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_encrypt_attachment(
    pt_ptr: *const u8,
    pt_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    if pt_len > 0 && pt_ptr.is_null() {
        return -1;
    }
    let pt = if pt_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(pt_ptr, pt_len)
    };
    let Ok((ct, info_json)) = encrypt_attachment_inner(pt) else {
        return -1;
    };
    let info_bytes = info_json.as_bytes();
    let Ok(info_len_u32) = u32::try_from(info_bytes.len()) else {
        return -1;
    };
    let Some(total) = 4usize
        .checked_add(info_bytes.len())
        .and_then(|n| n.checked_add(ct.len()))
    else {
        return -1;
    };
    if out_ptr.is_null() || out_cap < total {
        return total as i64;
    }
    let out = slice::from_raw_parts_mut(out_ptr, total);
    out[0..4].copy_from_slice(&info_len_u32.to_le_bytes());
    out[4..4 + info_bytes.len()].copy_from_slice(info_bytes);
    out[4 + info_bytes.len()..total].copy_from_slice(&ct);
    total as i64
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_decrypt_attachment(
    ct_ptr: *const u8,
    ct_len: usize,
    file_ptr: *const u8,
    file_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    if ct_len > 0 && ct_ptr.is_null() {
        return -1;
    }
    let ct = if ct_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ct_ptr, ct_len)
    };
    let res = slice_to_str(file_ptr, file_len).and_then(|f| decrypt_attachment_inner(ct, f));
    match res {
        Ok(plain) => write_out(&plain, out_ptr, out_cap),
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn bm_crypto_import_backup_with_stored_key(
    handle: u64,
    ver_ptr: *const u8,
    ver_len: usize,
    keys_ptr: *const u8,
    keys_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i64 {
    let Some(h) = get_handle(handle) else {
        return -1;
    };
    h.clear_error();
    let res = (|| {
        let ver = slice_to_str(ver_ptr, ver_len)?;
        let keys = slice_to_str(keys_ptr, keys_len)?;
        import_backup_with_stored_key_inner(&h, ver, keys)
    })();
    match res {
        Ok(json) => write_out(json.as_bytes(), out_ptr, out_cap),
        Err(e) => {
            h.set_error(e);
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alice_and_bob_full_e2ee_round_trip_and_persistence() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();

        let alice_id = open_inner(
            alice_dir.path().to_str().unwrap(),
            "@alice:example.org",
            "ALICEDEV",
        )
        .unwrap();
        let bob_id = open_inner(
            bob_dir.path().to_str().unwrap(),
            "@bob:example.org",
            "BOBDEV",
        )
        .unwrap();

        let alice = get_handle(alice_id).unwrap();
        let bob = get_handle(bob_id).unwrap();

        // Both upload their initial device & one-time keys.
        let alice_out: Vec<Value> =
            serde_json::from_str(&outgoing_requests_inner(&alice).unwrap()).unwrap();
        assert!(alice_out.iter().any(|r| r["kind"] == "keys_upload"));
        let alice_upload = alice_out
            .iter()
            .find(|r| r["kind"] == "keys_upload")
            .unwrap();
        let alice_upload_body: Value =
            serde_json::from_str(alice_upload["body"].as_str().unwrap()).unwrap();
        mark_request_sent_inner(
            &alice,
            alice_upload["id"].as_str().unwrap(),
            "keys_upload",
            r#"{"one_time_key_counts":{"signed_curve25519":50}}"#,
        )
        .unwrap();

        let bob_out: Vec<Value> =
            serde_json::from_str(&outgoing_requests_inner(&bob).unwrap()).unwrap();
        let bob_upload = bob_out
            .iter()
            .find(|r| r["kind"] == "keys_upload")
            .unwrap();
        mark_request_sent_inner(
            &bob,
            bob_upload["id"].as_str().unwrap(),
            "keys_upload",
            r#"{"one_time_key_counts":{"signed_curve25519":50}}"#,
        )
        .unwrap();

        // Bob tracks Alice and handles keys_query.
        let room_id = "!secret:example.org";
        bob.rt
            .block_on(
                bob.machine
                    .update_tracked_users([UserId::parse("@alice:example.org").unwrap().as_ref()]),
            )
            .unwrap();
        let bob_q: Vec<Value> =
            serde_json::from_str(&outgoing_requests_inner(&bob).unwrap()).unwrap();
        let q_req = bob_q.iter().find(|r| r["kind"] == "keys_query").unwrap();
        let query_resp = serde_json::json!({
            "device_keys": {
                "@alice:example.org": {
                    "ALICEDEV": alice_upload_body["device_keys"]
                }
            }
        });
        mark_request_sent_inner(
            &bob,
            q_req["id"].as_str().unwrap(),
            "keys_query",
            &query_resp.to_string(),
        )
        .unwrap();

        // Bob calls encrypt_event -> gets keys_claim for Alice's OTK, fulfills it, then re-calls encrypt_event.
        let enc1: Value = serde_json::from_str(
            &encrypt_event_inner(
                &bob,
                room_id,
                r#"["@alice:example.org","@bob:example.org"]"#,
                "m.room.message",
                r#"{"msgtype":"m.text","body":"hello crimson E2EE"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let claim_req = enc1["outgoing_requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == "keys_claim")
            .unwrap();
        let alice_otks = alice_upload_body["one_time_keys"].as_object().unwrap();
        let (otk_id, otk_val) = alice_otks.iter().next().unwrap();
        let claim_resp = serde_json::json!({
            "one_time_keys": {
                "@alice:example.org": {
                    "ALICEDEV": {
                        otk_id: otk_val
                    }
                }
            }
        });
        mark_request_sent_inner(
            &bob,
            claim_req["id"].as_str().unwrap(),
            "keys_claim",
            &claim_resp.to_string(),
        )
        .unwrap();

        // Second call now shares the Megolm room key via to_device and encrypts the message!
        let enc2: Value = serde_json::from_str(
            &encrypt_event_inner(
                &bob,
                room_id,
                r#"["@alice:example.org","@bob:example.org"]"#,
                "m.room.message",
                r#"{"msgtype":"m.text","body":"hello crimson E2EE"}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let to_dev_reqs: Vec<&Value> = enc2["outgoing_requests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "to_device")
            .collect();
        assert!(!to_dev_reqs.is_empty());

        let mut alice_to_device = Vec::new();
        for td in &to_dev_reqs {
            let path = td["path"].as_str().unwrap();
            let ev_type = path.split('/').nth(5).unwrap();
            let body: Value = serde_json::from_str(td["body"].as_str().unwrap()).unwrap();
            if let Some(ev_content) = body["messages"]["@alice:example.org"]["ALICEDEV"].as_object() {
                alice_to_device.push(serde_json::json!({
                    "type": ev_type,
                    "sender": "@bob:example.org",
                    "content": ev_content,
                }));
            }
            mark_request_sent_inner(&bob, td["id"].as_str().unwrap(), "to_device", "{}").unwrap();
        }

        // Alice receives Bob's to_device m.room_key event.
        let sync_for_alice = serde_json::json!({
            "next_batch": "s1",
            "to_device": { "events": alice_to_device },
            "device_lists": { "changed": [], "left": [] },
            "device_one_time_keys_count": { "signed_curve25519": 49 }
        });
        let rx: Value = serde_json::from_str(
            &receive_sync_inner(&alice, &sync_for_alice.to_string()).unwrap(),
        )
        .unwrap();
        assert!(rx["room_keys_received"].as_u64().unwrap() >= 1);

        // Build full room event and decrypt as Alice!
        let enc_ev = serde_json::json!({
            "type": "m.room.encrypted",
            "event_id": "$enc_msg_1",
            "sender": "@bob:example.org",
            "origin_server_ts": 12345,
            "room_id": room_id,
            "content": enc2["encrypted_content"],
        });
        let dec: Value =
            serde_json::from_str(&decrypt_event_inner(&alice, room_id, &enc_ev.to_string()).unwrap())
                .unwrap();
        assert_eq!(dec["content"]["body"], "hello crimson E2EE");

        // Close and reopen Alice's store from disk — decryption MUST still succeed!
        drop(alice);
        bm_crypto_close(alice_id);
        let alice_reopened_id = open_inner(
            alice_dir.path().to_str().unwrap(),
            "@alice:example.org",
            "ALICEDEV",
        )
        .unwrap();
        let alice_reopened = get_handle(alice_reopened_id).unwrap();
        let dec2: Value = serde_json::from_str(
            &decrypt_event_inner(&alice_reopened, room_id, &enc_ev.to_string()).unwrap(),
        )
        .unwrap();
        assert_eq!(dec2["content"]["body"], "hello crimson E2EE");

        drop(alice_reopened);
        drop(bob);
        bm_crypto_close(alice_reopened_id);
        bm_crypto_close(bob_id);
    }

    fn deliver_to_device(
        sender: &CryptoHandle,
        sender_uid: &str,
        recipient: &CryptoHandle,
        recipient_uid: &str,
        recipient_did: &str,
        reqs: &[Value],
    ) {
        let mut events = Vec::new();
        for td in reqs {
            if td["kind"] != "to_device" {
                continue;
            }
            let path = td["path"].as_str().unwrap();
            let ev_type = path.split('/').nth(5).unwrap();
            let body: Value = serde_json::from_str(td["body"].as_str().unwrap()).unwrap();
            if let Some(ev_content) = body["messages"][recipient_uid][recipient_did]
                .as_object()
                .or_else(|| body["messages"][recipient_uid]["*"].as_object())
            {
                events.push(serde_json::json!({
                    "type": ev_type,
                    "sender": sender_uid,
                    "content": ev_content,
                }));
            }
            let req_id = td["id"].as_str().unwrap();
            if !req_id.is_empty() {
                let _ = mark_request_sent_inner(sender, req_id, "to_device", "{}");
            }
        }
        if !events.is_empty() {
            let sync = serde_json::json!({
                "next_batch": "s_verif",
                "to_device": { "events": events },
                "device_lists": { "changed": [], "left": [] },
                "device_one_time_keys_count": { "signed_curve25519": 50 }
            });
            receive_sync_inner(recipient, &sync.to_string()).unwrap();
        }
    }

    #[test]
    fn two_devices_sas_emoji_verification_round_trip() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let uid = "@alice:example.org";

        let id_a = open_inner(dir_a.path().to_str().unwrap(), uid, "DEVA").unwrap();
        let id_b = open_inner(dir_b.path().to_str().unwrap(), uid, "DEVB").unwrap();
        let dev_a = get_handle(id_a).unwrap();
        let dev_b = get_handle(id_b).unwrap();

        // Upload keys for both devices.
        let out_a: Vec<Value> =
            serde_json::from_str(&outgoing_requests_inner(&dev_a).unwrap()).unwrap();
        let up_a = out_a.iter().find(|r| r["kind"] == "keys_upload").unwrap();
        let body_a: Value = serde_json::from_str(up_a["body"].as_str().unwrap()).unwrap();
        mark_request_sent_inner(
            &dev_a,
            up_a["id"].as_str().unwrap(),
            "keys_upload",
            r#"{"one_time_key_counts":{"signed_curve25519":50}}"#,
        )
        .unwrap();

        let out_b: Vec<Value> =
            serde_json::from_str(&outgoing_requests_inner(&dev_b).unwrap()).unwrap();
        let up_b = out_b.iter().find(|r| r["kind"] == "keys_upload").unwrap();
        let body_b: Value = serde_json::from_str(up_b["body"].as_str().unwrap()).unwrap();
        mark_request_sent_inner(
            &dev_b,
            up_b["id"].as_str().unwrap(),
            "keys_upload",
            r#"{"one_time_key_counts":{"signed_curve25519":50}}"#,
        )
        .unwrap();

        // Both track @alice:example.org and exchange /keys/query responses.
        let parsed_uid = UserId::parse(uid).unwrap();
        dev_a
            .rt
            .block_on(dev_a.machine.update_tracked_users([parsed_uid.as_ref()]))
            .unwrap();
        dev_b
            .rt
            .block_on(dev_b.machine.update_tracked_users([parsed_uid.as_ref()]))
            .unwrap();

        let query_resp = serde_json::json!({
            "device_keys": {
                uid: {
                    "DEVA": body_a["device_keys"],
                    "DEVB": body_b["device_keys"],
                }
            }
        });
        for dev in [&dev_a, &dev_b] {
            let qs: Vec<Value> =
                serde_json::from_str(&outgoing_requests_inner(dev).unwrap()).unwrap();
            for q in qs.iter().filter(|r| r["kind"] == "keys_query") {
                mark_request_sent_inner(
                    dev,
                    q["id"].as_str().unwrap(),
                    "keys_query",
                    &query_resp.to_string(),
                )
                .unwrap();
            }
        }

        // DEVA starts self verification.
        let start_res: Value =
            serde_json::from_str(&request_self_verification_inner(&dev_a).unwrap()).unwrap();
        assert_eq!(start_res["status"], "ok");
        let flow_id = start_res["flow_id"].as_str().unwrap().to_string();
        assert!(!flow_id.is_empty());
        deliver_to_device(
            &dev_a,
            uid,
            &dev_b,
            uid,
            "DEVB",
            start_res["outgoing_requests"].as_array().unwrap(),
        );

        let poll_b1: Value = serde_json::from_str(&poll_verification_inner(&dev_b).unwrap()).unwrap();
        assert_eq!(poll_b1["has_backup_key"], false);
        assert_eq!(poll_b1["active"]["stage"], "requested");

        // DEVB accepts request.
        let acc_b1: Value =
            serde_json::from_str(&accept_verification_inner(&dev_b, &flow_id).unwrap()).unwrap();
        deliver_to_device(
            &dev_b,
            uid,
            &dev_a,
            uid,
            "DEVA",
            acc_b1["outgoing_requests"].as_array().unwrap(),
        );

        let poll_a1: Value = serde_json::from_str(&poll_verification_inner(&dev_a).unwrap()).unwrap();
        assert_eq!(poll_a1["active"]["stage"], "ready");

        // DEVA starts SAS.
        let acc_a1: Value =
            serde_json::from_str(&accept_verification_inner(&dev_a, &flow_id).unwrap()).unwrap();
        deliver_to_device(
            &dev_a,
            uid,
            &dev_b,
            uid,
            "DEVB",
            acc_a1["outgoing_requests"].as_array().unwrap(),
        );

        let poll_b2: Value = serde_json::from_str(&poll_verification_inner(&dev_b).unwrap()).unwrap();
        assert_eq!(poll_b2["active"]["stage"], "sas_started");

        // DEVB accepts SAS.
        let acc_b2: Value =
            serde_json::from_str(&accept_verification_inner(&dev_b, &flow_id).unwrap()).unwrap();
        deliver_to_device(
            &dev_b,
            uid,
            &dev_a,
            uid,
            "DEVA",
            acc_b2["outgoing_requests"].as_array().unwrap(),
        );

        // Pump outgoing to_device messages until both reach emojis.
        let mut emojis_a = None;
        let mut emojis_b = None;
        for _ in 0..8 {
            let oa: Vec<Value> =
                serde_json::from_str(&outgoing_requests_inner(&dev_a).unwrap()).unwrap();
            deliver_to_device(&dev_a, uid, &dev_b, uid, "DEVB", &oa);
            let ob: Vec<Value> =
                serde_json::from_str(&outgoing_requests_inner(&dev_b).unwrap()).unwrap();
            deliver_to_device(&dev_b, uid, &dev_a, uid, "DEVA", &ob);

            let pa: Value = serde_json::from_str(&poll_verification_inner(&dev_a).unwrap()).unwrap();
            let pb: Value = serde_json::from_str(&poll_verification_inner(&dev_b).unwrap()).unwrap();
            if pa["active"]["stage"] == "emojis" {
                emojis_a = Some(pa["active"]["emojis"].clone());
            }
            if pb["active"]["stage"] == "emojis" {
                emojis_b = Some(pb["active"]["emojis"].clone());
            }
            if emojis_a.is_some() && emojis_b.is_some() {
                break;
            }
        }

        let ea = emojis_a.expect("DEVA never reached emojis stage");
        let eb = emojis_b.expect("DEVB never reached emojis stage");
        assert_eq!(ea.as_array().unwrap().len(), 7);
        assert_eq!(ea, eb);

        // Both confirm emojis match!
        let cf_a: Value =
            serde_json::from_str(&confirm_sas_inner(&dev_a, &flow_id).unwrap()).unwrap();
        deliver_to_device(
            &dev_a,
            uid,
            &dev_b,
            uid,
            "DEVB",
            cf_a["outgoing_requests"].as_array().unwrap(),
        );
        let cf_b: Value =
            serde_json::from_str(&confirm_sas_inner(&dev_b, &flow_id).unwrap()).unwrap();
        deliver_to_device(
            &dev_b,
            uid,
            &dev_a,
            uid,
            "DEVA",
            cf_b["outgoing_requests"].as_array().unwrap(),
        );

        for _ in 0..4 {
            let oa: Vec<Value> =
                serde_json::from_str(&outgoing_requests_inner(&dev_a).unwrap()).unwrap();
            deliver_to_device(&dev_a, uid, &dev_b, uid, "DEVB", &oa);
            let ob: Vec<Value> =
                serde_json::from_str(&outgoing_requests_inner(&dev_b).unwrap()).unwrap();
            deliver_to_device(&dev_b, uid, &dev_a, uid, "DEVA", &ob);
        }

        let done_a: Value = serde_json::from_str(&poll_verification_inner(&dev_a).unwrap()).unwrap();
        let done_b: Value = serde_json::from_str(&poll_verification_inner(&dev_b).unwrap()).unwrap();
        assert_eq!(done_a["active"]["stage"], "done");
        assert_eq!(done_b["active"]["stage"], "done");

        drop(dev_a);
        drop(dev_b);
        bm_crypto_close(id_a);
        bm_crypto_close(id_b);
    }

    #[test]
    fn import_backup_with_stored_key_without_recovery_key() {
        let dir = tempfile::tempdir().unwrap();
        let id = open_inner(dir.path().to_str().unwrap(), "@alice:example.org", "DEVB").unwrap();
        let h = get_handle(id).unwrap();

        let p0: Value = serde_json::from_str(&poll_verification_inner(&h).unwrap()).unwrap();
        assert_eq!(p0["has_backup_key"], false);

        // Simulate receiving a gossipped backup decryption key.
        let key = BackupDecryptionKey::new();
        h.rt.block_on(
            h.machine
                .backup_machine()
                .save_decryption_key(Some(key), Some("1".to_string())),
        )
        .unwrap();

        let p1: Value = serde_json::from_str(&poll_verification_inner(&h).unwrap()).unwrap();
        assert_eq!(p1["has_backup_key"], true);

        let res: Value = serde_json::from_str(
            &import_backup_with_stored_key_inner(&h, "1", r#"{"rooms":{}}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(res["imported"], 0);
        assert_eq!(res["total"], 0);
        assert_eq!(res["failed"], 0);

        drop(h);
        bm_crypto_close(id);
    }

    #[test]
    fn import_backup_reads_gossipped_key_from_secrets_inbox() {
        use matrix_sdk_crypto::store::types::{Changes, SecretsInboxItem};
        use matrix_sdk_crypto::store::CryptoStore;
        let dir = tempfile::tempdir().unwrap();
        let uid = UserId::parse("@alice:example.org").unwrap();
        let did: OwnedDeviceId = "DEVINB".into();
        let key = BackupDecryptionKey::new();
        let key_b64 = key.to_base64();

        // Seed secrets_inbox through SqliteCryptoStore using the exact CryptoStore::save_changes path.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let store = rt
            .block_on(SqliteCryptoStore::open(dir.path(), None))
            .unwrap();
        rt.block_on(async {
            let mut changes = Changes::default();
            changes.secrets.push(SecretsInboxItem {
                secret_name: SecretName::RecoveryKey,
                secret: key_b64.into(),
            });
            CryptoStore::save_changes(&store, changes).await.unwrap();
            let _ = (&uid, &did);
        });
        drop(store);
        drop(rt);

        let id = open_inner(dir.path().to_str().unwrap(), "@alice:example.org", "DEVINB").unwrap();
        let h = get_handle(id).unwrap();

        let p1: Value = serde_json::from_str(&poll_verification_inner(&h).unwrap()).unwrap();
        assert_eq!(p1["has_backup_key"], true);

        let res: Value = serde_json::from_str(
            &import_backup_with_stored_key_inner(&h, "1", r#"{"rooms":{}}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(res["imported"], 0);
        assert_eq!(res["total"], 0);
        assert_eq!(res["failed"], 0);

        let remaining = h
            .rt
            .block_on(h.machine.store().get_secrets_from_inbox(&SecretName::RecoveryKey))
            .unwrap();
        assert!(remaining.is_empty());

        let saved = h
            .rt
            .block_on(h.machine.backup_machine().get_backup_keys())
            .unwrap();
        assert!(saved.decryption_key.is_some());

        drop(h);
        bm_crypto_close(id);
    }

    #[test]
    fn encrypt_and_decrypt_attachment_round_trip() {
        use matrix_sdk_crypto::AttachmentEncryptor;
        let sample = b"blood-matrix-secret-png-bytes";
        let mut reader = Cursor::new(&sample[..]);
        let mut enc = AttachmentEncryptor::new(&mut reader);
        let mut ct = Vec::new();
        enc.read_to_end(&mut ct).unwrap();
        let info = enc.finish();
        let mut info_val = serde_json::to_value(&info).unwrap();
        info_val["url"] = serde_json::json!("mxc://example.org/abc123");
        let file_json = serde_json::to_string(&info_val).unwrap();
        let plain = decrypt_attachment_inner(&ct, &file_json).unwrap();
        assert_eq!(plain, sample);
    }

    #[test]
    fn bm_crypto_encrypt_attachment_and_decrypt_round_trip() {
        let sample = b"blood-matrix-ffi-meme-bytes-12345";
        let need = unsafe {
            bm_crypto_encrypt_attachment(sample.as_ptr(), sample.len(), std::ptr::null_mut(), 0)
        };
        assert!(need > 4);
        let mut packed = vec![0u8; need as usize];
        let written = unsafe {
            bm_crypto_encrypt_attachment(
                sample.as_ptr(),
                sample.len(),
                packed.as_mut_ptr(),
                packed.len(),
            )
        };
        assert_eq!(written, need);
        let info_len = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
        let info_json = std::str::from_utf8(&packed[4..4 + info_len]).unwrap();
        let ct = &packed[4 + info_len..];
        let mut info_val: Value = serde_json::from_str(info_json).unwrap();
        info_val["url"] = serde_json::json!("mxc://example.org/test");
        let file_json = serde_json::to_string(&info_val).unwrap();
        let plain = decrypt_attachment_inner(ct, &file_json).unwrap();
        assert_eq!(plain, sample);
    }
}
