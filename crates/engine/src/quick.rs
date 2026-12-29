//! Quick Access gets searchable labels only. Secret values stay in this process.
use crate::clipboard::copy_secret_with_auto_clear;
use asterwarden_core::{
    CipherType, VaultItem, VaultService, VaultStatus,
    templates::{is_template_definition, parse_template_definition, resolve_template_id},
    totp::generate_totp,
};
use serde_json::{Value, json};

fn summary(item: &VaultItem) -> Value {
    let login = item.login.as_ref();
    let protected = item.reprompt;
    let username = login
        .map(|l| l.username.as_str())
        .or_else(|| item.identity.as_ref().map(|i| i.email.as_str()))
        .unwrap_or("");
    let hosts: Vec<_> = login
        .into_iter()
        .flat_map(|l| &l.uris)
        .filter_map(|u| url::Url::parse(u).ok()?.host_str().map(str::to_owned))
        .collect();
    json!({
        "id":item.id,"name":item.name,"type":item.cipher_type,"reprompt":protected,
        "username": if protected {""} else {username},
        "hosts":if protected {vec![]} else {hosts},
        "hasTotp":!protected && login.is_some_and(|l|!l.totp.is_empty()),
        "hasPasskey":!protected && login.is_some_and(|l|l.has_passkey)
    })
}

/// Main list includes only display metadata and template descriptors. This is
/// deliberately not a VaultItem, so a summary cannot be used as an edit payload.
pub fn list_item(item: &VaultItem) -> Value {
    let labels = summary(item);
    let mut fields = vec![];
    let mut notes = String::new();
    if is_template_definition(item) {
        fields.push(json!({"name":"aw:template_def","value":"v1"}));
        if let Some(def) = parse_template_definition(item) {
            notes = serde_json::to_string(&def).unwrap_or_default();
        }
    } else if let Some(template) = resolve_template_id(item) {
        fields.push(json!({"name":"aw:template","value":template}));
    }
    let subtitle = if item.reprompt {
        String::new()
    } else {
        match item.cipher_type {
            CipherType::Login => labels["username"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| labels["hosts"][0].as_str())
                .unwrap_or("")
                .to_owned(),
            CipherType::Card | CipherType::Identity => item.subtitle(),
            CipherType::SshKey => item
                .ssh_key
                .as_ref()
                .map(|k| k.key_fingerprint.clone())
                .unwrap_or_default(),
            CipherType::SecureNote => String::new(),
        }
    };
    json!({
        "id":item.id, "name":item.name, "cipherType":item.cipher_type, "subtitle":subtitle,
        "folderId":item.folder_id,"collectionIds":item.collection_ids,"organizationId":item.organization_id,
        "favorite":item.favorite,"reprompt":item.reprompt,"revisionDate":item.revision_date,
        "localVersion":item.local_version,
        "archivedDate":item.archived_date,"deletedDate":item.deleted_date,
        "fields":fields,"notes":notes,
        "login":item.login.as_ref().map(|l|json!({
            "username":labels["username"], "uris":labels["hosts"],"hasTotp":labels["hasTotp"],
            "hasPasskey":labels["hasPasskey"],"hasPassword":!item.reprompt && !l.password.is_empty()
        }))
    })
}

pub fn snapshot(svc: &VaultService) -> Value {
    let unlocked = svc.status() == VaultStatus::Unlocked;
    let items: Vec<_> = svc
        .items
        .iter()
        .filter(|i| unlocked && i.archived_date.is_none() && !is_template_definition(i))
        .map(summary)
        .collect();
    json!({"unlocked":unlocked,"items":items,"biometricEnabled":svc.has_biometric_enabled(),"accountId":svc.active_account_id()})
}

pub fn copy(svc: &VaultService, params: &Value, quick: bool) -> Result<Value, String> {
    if svc.status() != VaultStatus::Unlocked
        || svc.active_account_id() != params["accountId"].as_str()
    {
        return Err("Vault locked or account changed".into());
    }
    let item = svc
        .items
        .iter()
        .find(|i| {
            Some(i.id.as_str()) == params["id"].as_str()
                && (!quick || i.archived_date.is_none())
                && !is_template_definition(i)
        })
        .ok_or("Item not found")?;
    if item.reprompt {
        return Err("Master password required".into());
    }
    let login = item.login.as_ref();
    let value = match params["field"].as_str() {
        Some("username") => login
            .map(|l| l.username.clone())
            .or_else(|| item.identity.as_ref().map(|i| i.email.clone())),
        Some("totp") => login
            .and_then(|l| generate_totp(&l.totp))
            .map(|otp| otp.code),
        Some("primary") => login
            .map(|l| l.password.clone())
            .or_else(|| item.card.as_ref().map(|c| c.number.clone()))
            .or_else(|| item.ssh_key.as_ref().map(|k| k.public_key.clone()))
            .or_else(|| item.identity.as_ref().map(|i| i.email.clone()))
            .or_else(|| Some(item.notes.clone())),
        _ => None,
    }
    .filter(|v| !v.is_empty())
    .ok_or("No value to copy")?;
    let seconds = resolve_copy_clear_secs(params);
    copy_secret_with_auto_clear(value, seconds)?;
    Ok(json!({"copied":true}))
}

fn resolve_copy_clear_secs(params: &Value) -> u64 {
    params["clearSecs"].as_u64().unwrap_or(30).min(3600)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quick_access_omits_secrets_and_url_paths() {
        let mut item: VaultItem = serde_json::from_value(json!({
            "id":"1","name":"Example","cipherType":"Login","notes":"private","favorite":false,
            "login":{"username":"user","password":"private","totp":"private","hasPasskey":true,
                "uris":["https://example.com/private?token=private"]},
            "fields":[{"name":"key","value":"private","hidden":true}]
        }))
        .unwrap();
        let data = summary(&item);
        assert_eq!(data["hosts"][0], "example.com");
        assert!(!data.to_string().contains("private"));
        let row = list_item(&item);
        assert!(!row.to_string().contains("private"));
        assert_eq!(row["login"]["hasPassword"], true);
        assert!(serde_json::from_value::<VaultItem>(row).is_err());
        item.reprompt = true;
        assert_eq!(summary(&item)["username"], "");
        assert_eq!(summary(&item)["hosts"], json!([]));
    }

    #[tokio::test]
    async fn detail_requires_the_current_unlocked_account_and_respects_reprompt() {
        use crate::{EngineRuntime, dispatch_rpc};
        use std::sync::Arc;
        use tokio::sync::{Mutex, Notify, mpsc};

        let _guard = crate::TEST_DATA_DIR_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aw-detail-{}", uuid::Uuid::new_v4()));
        asterwarden_core::store::set_data_dir_override(dir.clone());
        let active_dir = asterwarden_core::store::data_dir();
        let _ = std::fs::create_dir_all(&active_dir);
        let mut vault = VaultService::load();
        vault.start_demo().unwrap();
        let row = vault.items.iter_mut().find(|i| i.login.is_some()).unwrap();
        row.reprompt = false;
        row.login.as_mut().unwrap().password = "test-detail-only".into();
        let id = row.id.clone();
        let params = json!({"accountId":vault.active_account_id(), "id":id});
        let (event_tx, _events) = mpsc::unbounded_channel();
        let engine = Arc::new(EngineRuntime {
            vault: Arc::new(Mutex::new(vault)),
            event_tx,
            flush_notify: Arc::new(Notify::new()),
            realtime_stop: Mutex::new(None),
            ssh_agent_stop: Mutex::new(None),
            ssh_approvals: Default::default(),
            passkey_cancel: Mutex::new(None),
            passkey_seq: Default::default(),
            reprompt_auth: Default::default(),
        });
        for method in ["get_snapshot", "quick_snapshot"] {
            let data = dispatch_rpc(&engine, method, json!({})).await.unwrap();
            assert!(!data.to_string().contains("test-detail-only"));
        }
        let detail = dispatch_rpc(&engine, "item_detail", params.clone())
            .await
            .unwrap();
        assert_eq!(detail["login"]["password"], "test-detail-only");
        let other = json!({"accountId":"different", "id":id});
        assert!(dispatch_rpc(&engine, "item_detail", other).await.is_err());
        engine
            .vault
            .lock()
            .await
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .unwrap()
            .reprompt = true;
        assert!(
            dispatch_rpc(&engine, "item_detail", params.clone())
                .await
                .is_err()
        );
        engine.vault.lock().await.lock();
        for method in ["item_detail", "search_ids", "list_sends", "quick_copy"] {
            assert!(dispatch_rpc(&engine, method, params.clone()).await.is_err());
        }
        drop(engine);
        if active_dir == dir {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn quick_copy_honors_clear_secs_param() {
        assert_eq!(resolve_copy_clear_secs(&json!({})), 30);
        assert_eq!(resolve_copy_clear_secs(&json!({ "clearSecs": 15 })), 15);
        assert_eq!(resolve_copy_clear_secs(&json!({ "clearSecs": 0 })), 0);
        assert_eq!(resolve_copy_clear_secs(&json!({ "clearSecs": 99999 })), 3600);
    }
}
