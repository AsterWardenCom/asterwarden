//! Invoked by the isolated web-vault integration runner, never against configured accounts.
#![cfg(feature = "v2-preview")]
use asterwarden_core::{
    ServerConfig, ServerPreset, VaultLoginOutcome, VaultService, VaultStatus, store,
};
use std::io::BufRead;

#[tokio::test]
#[ignore = "requires a disposable loopback Vaultwarden and synthetic web account"]
async fn web_vault_roundtrip() {
    let temp = std::env::temp_dir().join(format!("aw-vw-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&temp).unwrap();
    store::set_data_dir_override(temp.clone());
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(temp);
    let mut input = std::io::stdin().lock().lines();
    let mut next = || zeroize::Zeroizing::new(input.next().unwrap().unwrap());
    let port = next().parse::<u16>().unwrap();
    let email = next();
    assert!(email.starts_with("aw-") && email.ends_with("@example.com"));
    let pw = next();
    let secret = next();
    let server = ServerConfig {
        preset: ServerPreset::Custom,
        base_url: Some(format!("http://127.0.0.1:{port}")),
    };
    let mut svc = VaultService::load();
    assert_eq!(svc.status(), VaultStatus::LoggedOut);
    let outcome = svc.login(server, &email, &pw, None, None).await.unwrap();
    assert!(matches!(outcome, VaultLoginOutcome::Unlocked));
    assert!(svc.is_v2_session(), "server did not create a V2 account");
    let check = |v: &VaultService| {
        let item = v
            .items
            .iter()
            .find(|i| i.name == "Web fixture")
            .expect("missing web login");
        let login = item.login.as_ref().unwrap();
        assert!(login.username == "fixture-user" && login.password == *secret);
        assert!(item.notes == "web-notes");
    };
    check(&svc);
    svc.sync().await.unwrap();
    check(&svc);
    svc.lock();
    assert!(svc.items.is_empty());
    drop(svc);
    let mut svc = VaultService::load();
    assert_eq!(svc.status(), VaultStatus::Locked);
    assert!(svc.unlock("incorrect").is_err());
    svc.unlock(&pw).unwrap();
    check(&svc);
    svc.sync().await.unwrap();
    check(&svc);
    println!("READY_FOR_WEB_EDIT");
    assert!(*next() == "edited");
    #[cfg(feature="v2-create")] {
        use asterwarden_core::{ProjectChange, VaultError};
        let mut stale=svc.items[0].clone();
        stale.notes="stale".into();
        let account=svc.active_account_id().unwrap().to_owned();
        let vault=tokio::sync::Mutex::new(svc);
        let result=VaultService::change_project(&vault,&account,ProjectChange::Save{item:Box::new(stale)}).await;
        assert!(matches!(result,Err(VaultError::Custom(e)) if e=="V2_CONFLICT"));
        svc=vault.into_inner();
        println!("PASS stale Aster edit rejected");
    }
    svc.sync().await.unwrap();
    assert!(svc.items.iter().any(|i| i.name == "Web fixture"
        && i.notes == "web-edited"
        && i.login.as_ref().is_some_and(|l| l.password == *secret)));
    println!("PASS web -> Aster V2 login, sync, restart, unlock and web edit");
    #[cfg(feature="v2-create")] {
        use asterwarden_core::{types::*,ProjectChange::*,ssh_keygen::*,templates::*};
        let account=svc.active_account_id().unwrap().to_owned();
        let original=svc.items[0].clone();
        let vault=tokio::sync::Mutex::new(svc);
        macro_rules! write_op {
            ($op:expr)=>{{VaultService::change_project(&vault,&account,$op).await.unwrap()}}
        }
        assert!(VaultService::change_project(&vault,"other",CreateFolder{name:"blocked".into()}).await.is_err());
        let folder=write_op!(CreateFolder{name:"Folder".into()});
        write_op!(RenameFolder{id:folder.clone(),name:"Renamed".into()});
        assert!(vault.lock().await.folders.iter().any(|f|f.name=="Renamed"));
        println!("PASS folder create and rename");
        let field=|name:&str,value:&str,ty:u8| DecryptedField{name:name.into(),value:value.into(),field_type:ty,hidden:ty==1,linked_id:(ty==3).then_some(100)};
        let blank=|name:&str,cipher_type:CipherType| {
            let mut item = original.clone();
            item.name = name.into();
            item.cipher_type = cipher_type;
            item.id = String::new();
            item.creation_date = None;
            item.revision_date = None;
            item.login = None;
            item.notes = "initial".into();
            item.fields = vec![];
            item
        };
        let mut login=blank("login",CipherType::Login);
        let mut login_data = original.login.clone().unwrap();
        login_data.username = "aster-fixture".into();
        login_data.password = secret.to_string();
        login_data.uris = vec!["https://example.com/".into()];
        login_data.uri_items = vec![];
        login.login = Some(login_data);
        login.fields=vec![field("Text","plain",0),field("Secret","hidden",1),field("Flag","true",2),field("Link","",3)];
        let mut card=blank("card",CipherType::Card);
        card.card=Some(DecryptedCard{number:"4111111111111111".into(),brand:"Visa".into(),code:"321".into(),cardholder_name:"Test Example".into(),exp_month:"9".into(),exp_year:"2031".into()});
        let mut identity=blank("identity",CipherType::Identity);
        let mut id_data = DecryptedIdentity::default();
        id_data.first_name = "Test".into();
        id_data.last_name = "Example".into();
        id_data.email = "test@example.com".into();
        identity.identity = Some(id_data);
        let mut ssh=blank("ssh",CipherType::SshKey);
        let pair=generate_ssh_keypair(SshKeyAlgorithm::Ed25519,"fixture").unwrap();
        ssh.ssh_key=Some(pair.clone());
        let mut drafts=vec![login,blank("note",CipherType::SecureNote),card,identity,ssh];
        let mut definition=blank("definition",CipherType::SecureNote);
        definition.fields=vec![field("aw:template_def","v1",0)];
        drafts.push(definition);
        let templates=include_str!("../../../packages/shared/src/templates.ts");
        for id in templates.lines().filter_map(|l|l.strip_prefix("    id: '").and_then(|i|i.strip_suffix("',"))).chain(["custom:nas"]) {
            let mut note=blank(id,CipherType::SecureNote);
            note.fields=vec![field("aw:template",id,0),field("User","test",0),field("Token","hidden",1)];
            drafts.push(note);
        }
        assert!(drafts.len()>=17);
        let mut ids=vec![];
        for mut item in drafts {
            let label=item.name.clone();
            item.name=format!("Aster {label}");
            println!("CASE {label}");
            let id=write_op!(Save{item:Box::new(item)});
            let mut edited=vault.lock().await.items.iter().find(|i|i.id==id).unwrap().clone();
            edited.notes=if label=="definition"{r#"{"id":"custom:nas","name":"Example","fields":[]}"#.into()}else{format!("notes-{label}")};
            edited.folder_id=Some(folder.clone());
            write_op!(Save{item:Box::new(edited)});
            ids.push((id,label));
        }
        println!("PASS native and template create, edit and move");
        let id=ids[0].0.clone();
        write_op!(Favorite{id:id.clone(),favorite:true});
        for flag in [true,false]{write_op!(Archive{id:id.clone(),archived:flag});}
        for flag in [true,false]{write_op!(Trash{id:id.clone(),deleted:flag});}
        write_op!(DeleteFolder{id:folder});
        // Verify V2 PermanentDelete on a disposable trashed note + V2 Send CRUD + serverVersion!
        let disposable_id=write_op!(Save{item:Box::new(blank("Disposable V2",CipherType::SecureNote))});
        write_op!(Trash{id:disposable_id.clone(),deleted:true});
        write_op!(PermanentDelete{id:disposable_id.clone()});
        assert!(vault.lock().await.trashed_items.iter().all(|i|i.id!=disposable_id));
        {
            let mut s=vault.lock().await;
            let ver=s.refresh_server_version().await;
            assert!(ver.as_deref().is_some_and(|v| v.contains("Vaultwarden")), "unexpected server version: {ver:?}");
            assert_eq!(s.encryption_version(), 2);
            let created_send=s.create_text_send(&asterwarden_core::send::NewTextSendParams{
                name:"Rust V2 Send".into(),
                text:format!("v2-send-{}",*secret),
                notes:Some("v2-note".into()),
                hidden:false,
                deletion_hours:24,
                max_access_count:Some(5),
                password:None,
                hide_email:true,
            }).await.unwrap();
            assert_eq!(created_send.name, "Rust V2 Send");
            assert_eq!(created_send.text, format!("v2-send-{}",*secret));
            s.refresh_sends().await.unwrap();
            assert!(s.sends.iter().any(|x| x.id == created_send.id && x.text == format!("v2-send-{}",*secret)));
            let updated_send=s.update_send(&asterwarden_core::send::UpdateSendParams{
                id:created_send.id.clone(),
                name:"Rust V2 Send Edited".into(),
                notes:Some("edited".into()),
                text:Some("updated-secret".into()),
                hidden:true,
                deletion_hours:None,
                max_access_count:Some(3),
                new_password:None,
                disabled:false,
                hide_email:true,
            }).await.unwrap();
            assert_eq!(updated_send.name, "Rust V2 Send Edited");
            assert_eq!(updated_send.text, "updated-secret");
            s.delete_send(&created_send.id).await.unwrap();
            assert!(s.sends.iter().all(|x| x.id != created_send.id));
        }
        println!("PASS favorite, archive, unarchive, trash, restore, permanent delete, V2 Send CRUD, serverVersion and delete folder");
        println!("READY_FOR_WEB_ROUNDTRIP");
        assert!(*next()=="verified");
        let mut svc=vault.into_inner();
        svc.sync().await.unwrap();
        assert_eq!(svc.items.len(),ids.len()+1);
        for (id,label) in ids{
            let item=svc.items.iter().find(|i|i.id==id).unwrap();
            assert!(item.folder_id.is_none());
            if label!="definition"{assert!(item.notes==format!("web-{label}"));}
            match label.as_str(){
                "login"=>{
                    let l=item.login.as_ref().unwrap();
                    assert!(l.password==*secret && l.username=="aster-fixture" && l.uris[0]=="https://example.com/" && item.favorite);
                    assert!(item.fields.iter().map(|f|f.field_type).eq([0,1,2,3]));
                    assert!(item.fields[1].hidden && item.fields[1].value=="hidden" && item.fields[3].linked_id==Some(100));
                },
                "note"=>assert!(item.cipher_type==CipherType::SecureNote),
                "card"=>assert!(item.card.as_ref().is_some_and(|c|c.number=="4111111111111111" && c.code=="321")),
                "identity"=>assert!(item.identity.as_ref().is_some_and(|i|i.first_name=="Test" && i.email=="test@example.com")),
                "ssh"=>assert!(item.ssh_key.as_ref().is_some_and(|s|s.private_key==pair.private_key && s.public_key==pair.public_key && s.key_fingerprint==pair.key_fingerprint)),
                "definition"=>assert!(parse_template_definition(item).is_some_and(|d|d.name=="Web Example")),
                _=>assert!(resolve_template_id(item)==Some(label.as_str()) && item.fields[2].hidden && item.fields[2].value=="hidden")
            }
            println!("PASS roundtrip {label}");
        }
        assert_eq!(svc.sync_status().pending_count,0);
    }
}
