//! Personal V2 writes. Never accept a URL, ciphertext, key or account owner from IPC.
use super::*;
use bitwarden_crypto::PrimitiveEncryptable;
use reqwest::Method;
use serde_json::json;

#[derive(Deserialize)]
#[serde(tag="action",rename_all="snake_case",rename_all_fields="camelCase",deny_unknown_fields)]
pub enum ProjectChange {
    Save { item: Box<VaultItem> },
    Favorite {id:String, favorite:bool},
    Archive {id:String, archived:bool},
    Trash {id:String, deleted:bool},
    PermanentDelete {id:String},
    EmptyTrash,
    CreateFolder {name:String},
    RenameFolder {id:String, name:String},
    DeleteFolder {id:String},
}

impl ProjectChange {
    pub(crate) fn op_kind(&self) -> &'static str {
        match self {
            Self::Save { item } => {
                if item.id.is_empty() {
                    "create_item"
                } else {
                    "update_item"
                }
            }
            Self::Favorite { .. } => "favorite",
            Self::Archive { .. } => "archive",
            Self::Trash { deleted, .. } => {
                if *deleted {
                    "trash"
                } else {
                    "restore"
                }
            }
            Self::PermanentDelete { .. } => "permanent_delete",
            Self::EmptyTrash => "empty_trash",
            Self::CreateFolder { .. } => "create_folder",
            Self::RenameFolder { .. } => "rename_folder",
            Self::DeleteFolder { .. } => "delete_folder",
        }
    }

    pub(crate) fn target_id(&self) -> Option<String> {
        match self {
            Self::Save { item } => (!item.id.is_empty()).then(|| item.id.clone()),
            Self::Favorite { id, .. }
            | Self::Archive { id, .. }
            | Self::Trash { id, .. }
            | Self::PermanentDelete { id }
            | Self::RenameFolder { id, .. }
            | Self::DeleteFolder { id } => Some(id.clone()),
            Self::EmptyTrash | Self::CreateFolder { .. } => None,
        }
    }
}

enum Expect {
    Save,
    Favorite(bool),
    Archive(bool),
    Trash(bool),
    PermanentDeleted,
    EmptiedTrash(Vec<String>),
    Folder,
    DeletedFolder,
}

pub(crate) struct Plan {
    pub method: Method,
    pub path: String,
    pub body: Option<Value>,
    id: Option<String>,
    folder: Option<String>,
    expect: Expect,
}

fn conflict()->VaultError {VaultError::Custom("V2_CONFLICT".into())}
fn valid_id(id:&str)->Result<(),VaultError>{
    if uuid::Uuid::parse_str(id).is_err() {return Err(invalid());}
    Ok(())
}
fn cipher<'a>(sync:&'a SyncResponse,id:&str)->Option<&'a V2Cipher>{
    sync.v2.as_ref()?.ciphers.iter().find(|r|r.id==id)
}
fn folder<'a>(sync:&'a SyncResponse,id:&str)->Option<&'a RawFolder>{
    sync.folders.iter().find(|r|r.id==id)
}
impl Plan {
    pub fn preflight(&self,old:&SyncResponse,fresh:&SyncResponse)->Result<(),VaultError>{
        if let Expect::EmptiedTrash(ids) = &self.expect {
            for id in ids {
                if cipher(old, id) != cipher(fresh, id) {
                    return Err(conflict());
                }
            }
            return Ok(());
        }
        if let Some(id)=self.id.as_deref(){
            if self.path.starts_with("folders/") {
                if folder(old,id)!=folder(fresh,id){return Err(conflict());}
            } else if cipher(old,id)!=cipher(fresh,id){return Err(conflict());}
        }
        if let Some(id)=self.folder.as_deref(){
            if folder(fresh,id).is_none() || folder(old,id)!=folder(fresh,id){return Err(conflict());}
        }
        Ok(())
    }

    pub fn response_id(&self, response:Option<&str>, before:&SyncResponse)->Result<String,VaultError>{
        if let Expect::EmptiedTrash(ids) = &self.expect {
            return Ok(ids.len().to_string());
        }
        if let Some(id)=&self.id {return Ok(id.clone());}
        let id=response.ok_or_else(invalid)?;
        valid_id(id)?;
        if cipher(before,id).is_some()||folder(before,id).is_some(){return Err(invalid());}
        Ok(id.to_owned())
    }

    pub fn confirm(&self,id:&str,before:&SyncResponse,after:&SyncResponse)->Result<(),VaultError>{
        let body=self.body.as_ref().unwrap_or(&Value::Null);
        let ok=match &self.expect {
            Expect::Folder=>folder(after,id).is_some_and(|r|r.name==body["name"]),
            Expect::DeletedFolder=>folder(after,id).is_none() && after.v2.as_ref().is_some_and(|v|
                v.ciphers.iter().all(|c|c.folder_id.as_deref()!=Some(id))),
            Expect::PermanentDeleted=>cipher(after,id).is_none(),
            Expect::EmptiedTrash(ids)=>ids.iter().all(|cid| cipher(after, cid).is_none()),
            Expect::Save=>cipher(after,id).is_some_and(|r|r.data==body["data"] && r.key==body["key"]
                && body["type"]==r.cipher_type && body["reprompt"]==r.reprompt && body["favorite"]==r.favorite
                && r.folder_id==self.folder && r.deleted_date.is_none()
                && r.archived_date.is_some()==cipher(before,id).is_some_and(|old|old.archived_date.is_some())),
            _=>{
                let old=cipher(before,id).ok_or_else(invalid)?;
                let new=cipher(after,id).ok_or_else(invalid)?;
                old.key==new.key && old.data==new.data && old.folder_id==new.folder_id && match self.expect{
                    Expect::Favorite(flag)=>new.favorite==flag,
                    Expect::Archive(flag)=>new.archived_date.is_some()==flag,
                    Expect::Trash(flag)=>new.deleted_date.is_some()==flag,
                    _=>false,
                }
            }
        };
        if !ok {return Err(invalid());}
        Ok(())
    }
}

impl Session {
    pub(crate) fn plan(&self,change:ProjectChange,sync:&SyncResponse)->Result<Plan,VaultError>{
        let key_id=sync.v2.as_ref().and_then(|v|v.user_key_id.as_deref()).ok_or_else(invalid)?;
        if self.store.context().get_symmetric_key_id(Slot::User).ok_or_else(invalid)?.to_string()!=key_id{
            return Err(invalid());
        }
        use ProjectChange::*;
        let (id,action,expect,body)=match change {
            Save{mut item}=>{
                let result=self.save_plan(&item,sync,key_id);
                item.zeroize_secrets();
                return result;
            }
            Favorite{id,favorite}=>{
                let old=cipher(sync,&id).ok_or_else(conflict)?;
                let body=json!({"favorite":favorite,"folderId":old.folder_id});
                (id,"partial",Expect::Favorite(favorite),Some(body))
            }
            Archive{id,archived}=>(id,if archived{"archive"}else{"unarchive"},Expect::Archive(archived),None),
            Trash{id,deleted}=>(id,if deleted{"delete"}else{"restore"},Expect::Trash(deleted),None),
            PermanentDelete{id}=>{
                valid_id(&id)?;
                let old=cipher(sync,&id).ok_or_else(conflict)?;
                if !(1..=5).contains(&old.cipher_type) || old.deleted_date.is_none() {
                    return Err(conflict());
                }
                return Ok(Plan{
                    method:Method::DELETE,
                    path:format!("ciphers/{id}"),
                    body:None,
                    id:Some(id),
                    folder:None,
                    expect:Expect::PermanentDeleted,
                });
            }
            EmptyTrash=>{
                let ids:Vec<String>=sync.v2.as_ref().map(|v|{
                    v.ciphers.iter()
                        .filter(|c| c.deleted_date.is_some() && (1..=5).contains(&c.cipher_type))
                        .map(|c| c.id.clone())
                        .collect()
                }).unwrap_or_default();
                if ids.is_empty() {
                    return Err(conflict());
                }
                return Ok(Plan{
                    method:Method::DELETE,
                    path:"ciphers".into(),
                    body:Some(json!({"ids":ids})),
                    id:None,
                    folder:None,
                    expect:Expect::EmptiedTrash(ids),
                });
            }
            CreateFolder{name}=>return self.folder_plan(None,Some(name),sync,key_id),
            RenameFolder{id,name}=>return self.folder_plan(Some(id),Some(name),sync,key_id),
            DeleteFolder{id}=>return self.folder_plan(Some(id),None,sync,key_id),
        };
        valid_id(&id)?;
        let old=cipher(sync,&id).ok_or_else(conflict)?;
        if !(1..=5).contains(&old.cipher_type) || old.deleted_date.is_some()!=matches!(expect,Expect::Trash(false)){
            return Err(conflict());
        }
        Ok(Plan{method:Method::PUT,path:format!("ciphers/{id}/{action}"),body,id:Some(id),folder:None,expect})
    }

    fn folder_plan(&self,id:Option<String>,name:Option<String>,sync:&SyncResponse,key_id:&str)->Result<Plan,VaultError>{
        let (method,path)=if let Some(id)=id.as_deref(){
            valid_id(id)?;
            folder(sync,id).ok_or_else(conflict)?;
            (if name.is_some(){Method::PUT}else{Method::DELETE},format!("folders/{id}"))
        }else{(Method::POST,"folders".into())};
        let (body,expect)=if let Some(name)=name{
            let name=name.trim();
            if name.is_empty()||name.len()>500{return Err(invalid());}
            let encrypted:EncString=name.encrypt(&mut self.store.context(),Slot::User).checked()?;
            (Some(json!({"name":encrypted,"encryptedByKeyId":key_id})),Expect::Folder)
        }else{(None,Expect::DeletedFolder)};
        Ok(Plan{method,path,id,body,folder:None,expect})
    }

    fn save_plan(&self,item:&VaultItem,sync:&SyncResponse,key_id:&str)->Result<Plan,VaultError>{
        if item.name.trim().is_empty()||item.organization_id.is_some()||!item.collection_ids.is_empty()
            || !item.attachments.is_empty()||item.deleted_date.is_some(){return Err(invalid());}
        if let Some(id)=&item.folder_id {valid_id(id)?;folder(sync,id).ok_or_else(conflict)?;}
        let mut ctx=self.store.context();
        let (slot,wrapped,mut content,method,path,id)=if item.id.is_empty(){
            if item.revision_date.is_some()||item.archived_date.is_some(){return Err(invalid());}
            let slot=ctx.generate_symmetric_key();
            let key=ctx.wrap_symmetric_key(Slot::User,slot).checked()?;
            (slot,key,Content{name:String::new(),notes:None,type_data:json!({}),fields:vec![],extra:Default::default()},
                Method::POST,"ciphers".into(),None)
        }else{
            valid_id(&item.id)?;
            let old=cipher(sync,&item.id).ok_or_else(conflict)?;
            if old.deleted_date.is_some()||old.revision_date.is_none()||old.revision_date!=item.revision_date
                || old.cipher_type!=item.cipher_type as u8 || old.archived_date!=item.archived_date
                || old.reprompt!=u8::from(item.reprompt) {return Err(conflict());}
            if old.edit==Some(false)||old.attachments.as_ref().is_some_and(|v|!v.as_array().is_some_and(Vec::is_empty)){
                return Err(VaultError::Custom("V2_WEB_EDIT".into()));
            }
            let key=cose(&old.key)?;
            let slot=ctx.unwrap_symmetric_key(Slot::User,&key).checked()?;
            let content=open_content(old,slot,&mut ctx)?;
            (slot,key,content,Method::PUT,format!("ciphers/{}",item.id),Some(item.id.clone()))
        };
        content.merge(item)?;
        let (envelope,cek)=DataEnvelope::seal_with_wrapping_key(Blob::Content(content),&slot,&mut ctx).checked()?;
        let data=json!({"format_version":1,"wrapped_cek":cek,"envelope":envelope}).to_string();
        if data.len()>500_000{return Err(invalid());}
        let mut payload=json!({"encryptedFor":sync.profile.id,"encryptedByKeyId":key_id,
            "type":item.cipher_type as u8,"favorite":item.favorite,"reprompt":u8::from(item.reprompt),
            "key":wrapped,"data":data,"lastKnownRevisionDate":item.revision_date,"folderId":item.folder_id});
        if let Some(archived)=&item.archived_date{payload["archivedDate"]=json!(archived);}
        Ok(Plan{method,path,id,body:Some(payload),folder:item.folder_id.clone(),expect:Expect::Save})
    }
}

impl Content {
    fn merge(&mut self,item:&VaultItem)->Result<(),VaultError>{
        self.name=item.name.clone();
        if self.notes.as_deref().unwrap_or_default()!=item.notes{self.notes=Some(item.notes.clone());}
        // Keep unrepresented members, including passkeys, security options, history and
        // extensions. Reject ambiguous array edits rather than guessing element identity.
        let data=&mut self.type_data;
        let patch=match item.cipher_type {
            CipherType::Login=>{
                let login=item.login.as_ref().ok_or_else(invalid)?;
                let old=data["password"].as_str().unwrap_or_default();
                if old!=login.password && !item.id.is_empty(){
                    let now=chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,true);
                    if !old.is_empty(){
                        let history=self.extra.entry("passwordHistory").or_insert(json!([]));
                        let history=history.as_array_mut().ok_or_else(invalid)?;
                        history.insert(0,json!({"password":old,"lastUsedDate":now}));
                    }
                    data["passwordRevisionDate"]=json!(now);
                }
                let uris=if login.uri_items.is_empty(){
                    login.uris.iter().map(|u|json!({"uri":u,"match":null})).collect()
                }else{
                    login.uri_items.iter().map(|u|json!({"uri":u.uri,"match":u.match_type})).collect::<Vec<_>>()
                };
                if login.uri_items.iter().any(|u|u.match_type.is_some_and(|m|m>5)){return Err(invalid());}
                // The Web editor can emit an empty URI row with uri=null. Keep those
                // placeholders and any future metadata on unrelated edits.
                let existing=data["uris"].as_array().map(Vec::as_slice).unwrap_or_default();
                let projected:Vec<_>=existing.iter().filter(|u|u["uri"].as_str().is_some_and(|s| !s.trim().is_empty()))
                    .map(|u|json!({"uri":u["uri"],"match":u["match"]})).collect();
                let uris=if projected==uris {
                    existing.to_vec()
                }else{
                    if existing.iter().any(|u|!u.as_object().is_some_and(|o|o.keys().all(|k|matches!(k.as_str(),"uri"|"match")))){
                        return Err(VaultError::Custom("V2_WEB_EDIT".into()));
                    }
                    uris
                };
                let existing_fido2_len = data["fido2Credentials"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                if !login.fido2_credentials.is_empty()
                    && login.fido2_credentials.len() > existing_fido2_len
                {
                    data["fido2Credentials"] =
                        serde_json::to_value(&login.fido2_credentials).checked()?;
                }
                json!({"type":"login","username":login.username,"password":login.password,"totp":login.totp,"uris":uris})
            }
            CipherType::SecureNote=>json!({"type":"secureNote","secureNoteType":0}),
            CipherType::Card=>{
                let mut v=serde_json::to_value(item.card.as_ref().ok_or_else(invalid)?).checked()?;
                v["type"]=json!("card");v
            }
            CipherType::Identity=>{
                let mut v=serde_json::to_value(item.identity.as_ref().ok_or_else(invalid)?).checked()?;
                v["type"]=json!("identity");v
            }
            CipherType::SshKey=>{
                let ssh=item.ssh_key.as_ref().ok_or_else(invalid)?;
                json!({"type":"sshKey","privateKey":ssh.private_key,"publicKey":ssh.public_key,"fingerprint":ssh.key_fingerprint})
            }
        };
        if data.get("type").is_some() && data["type"]!=patch["type"]{return Err(conflict());}
        for (k,v) in patch.as_object().ok_or_else(invalid)?{
            if v.as_str()==Some("") && data[k].is_null() && item.cipher_type!=CipherType::SshKey {continue;}
            data[k]=v.clone();
        }
        if self.fields.iter().any(|f|f.as_object().is_some_and(|v|v.keys().any(|k|!matches!(k.as_str(),"name"|"value"|"type"|"linkedId")))){
            return Err(VaultError::Custom("V2_WEB_EDIT".into()));
        }
        self.fields=item.fields.iter().map(|f|{
            if f.field_type>3 || (f.field_type==3 && !matches!(f.linked_id,Some(100..=101|300..=305|400..=418))) {return Err(invalid());}
            Ok(json!({"type":f.field_type,"name":f.name,"value":f.value,"linkedId":f.linked_id}))
        }).collect::<Result<_,VaultError>>()?;
        Ok(())
    }
}
