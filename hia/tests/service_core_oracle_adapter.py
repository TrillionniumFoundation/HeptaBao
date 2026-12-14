"""Transport and read-only observation for the full original Rust ServiceCore."""
OPERATOR_OBSERVER = r'''

// Test-only observer appended after the complete original operator lib.rs.
pub fn __hia_oracle_records(store: &ReconciliationStore) -> Vec<(Id, OutcomeRecord)> {
    store.records.iter().map(|(key, record)| (key.clone(), record.clone())).collect()
}
'''

ADAPTER = r'''

// Test-only JSON transport appended after complete original ServiceCore lib.rs.
use serde_json::{json, Value as OracleJson};

#[derive(Debug)]
enum OracleHook {
    Noop(NoopPostCommitHook),
    Once(FailOncePostCommitHook),
    AlwaysFail,
}
impl PostCommitHook for OracleHook {
    fn after_commit(&mut self, request_id: &Id) -> Result<(), PostCommitError> {
        match self {
            Self::Noop(hook) => hook.after_commit(request_id),
            Self::Once(hook) => hook.after_commit(request_id),
            Self::AlwaysFail => Err(PostCommitError),
        }
    }
}
fn oracle_hook(code: u64) -> OracleHook {
    match code {
        0 => OracleHook::Noop(NoopPostCommitHook),
        1 => OracleHook::Once(FailOncePostCommitHook::default()),
        2 => OracleHook::AlwaysFail,
        _ => panic!("unknown explicit hook input"),
    }
}
fn oracle_namespace_error(error: NamespaceError) -> u32 {
    match error {
        NamespaceError::RootAlreadyExists => 0x4001,
        NamespaceError::DuplicateNamespace => 0x4002,
        NamespaceError::DuplicatePath => 0x4003,
        NamespaceError::MissingNamespace => 0x4004,
        NamespaceError::MissingParent => 0x4005,
        NamespaceError::ParentDisabled => 0x4006,
        NamespaceError::NamespaceDisabled => 0x4007,
        NamespaceError::CannotDisableRoot => 0x4008,
        NamespaceError::AlreadyDisabled => 0x4009,
        NamespaceError::InvalidResourcePath => 0x400a,
        NamespaceError::Domain(error) => 0x1000 | (error as u32 + 1),
    }
}
fn oracle_error(error: ServiceError) -> u32 {
    match error {
        ServiceError::DuplicateRequest => 1,
        ServiceError::RequestBindingMismatch => 2,
        ServiceError::RequestRegistrySaturated => 3,
        ServiceError::RequestRegistryInvariant => 4,
        ServiceError::InvalidRequestRegistryCapacity => 5,
        ServiceError::MissingRecoveryReference => 6,
        ServiceError::RecoveryReferenceOverflow => 7,
        ServiceError::Unauthorized => 8,
        ServiceError::UnsupportedBackend => 9,
        ServiceError::Domain(error) => 0x1000 | (error as u32 + 1),
        ServiceError::Identity(error) => 0x2000 | (error as u32 + 1),
        ServiceError::Token(error) => 0x3000 | (error as u32 + 1),
        ServiceError::Namespace(error) => oracle_namespace_error(error),
        ServiceError::Mount(error) => 0x5000 | (error as u32 + 1),
        ServiceError::Kv(error) => 0x6000 | (error as u32 + 1),
        ServiceError::Telemetry(error) => 0x7000 | (error as u32 + 1),
        ServiceError::Operator(error) => 0x8000 | (error as u32 + 1),
    }
}
fn oracle_text<'a>(value: &'a OracleJson, key: &str) -> &'a str {
    value.get(key).unwrap().as_str().unwrap()
}
fn oracle_text_or<'a>(value: &'a OracleJson, key: &str, fallback: &'a str) -> &'a str {
    value.get(key).map_or(fallback, |value| value.as_str().unwrap())
}
fn oracle_number(value: &OracleJson, key: &str, fallback: u64) -> u64 {
    value.get(key).map_or(fallback, |value| value.as_u64().unwrap())
}
fn oracle_bool(value: &OracleJson, key: &str, fallback: bool) -> bool {
    value.get(key).map_or(fallback, |value| value.as_bool().unwrap())
}
fn oracle_id(text: &str) -> Result<Id,u32> {
    Id::parse(text).map_err(|error| 0x1000 | (error as u32 + 1))
}
fn oracle_path(text: &str) -> Result<CanonicalPath,u32> {
    CanonicalPath::parse(text).map_err(|error| 0x1000 | (error as u32 + 1))
}
fn oracle_ids(value: &OracleJson, key: &str) -> Result<BTreeSet<Id>,u32> {
    match value.get(key) {
        None => Ok(BTreeSet::new()),
        Some(values) => values.as_array().unwrap().iter()
            .map(|value| oracle_id(value.as_str().unwrap())).collect(),
    }
}
fn oracle_unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0);
    (0..text.len()).step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index+2],16).unwrap()).collect()
}
fn oracle_hex(raw: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(raw.len()*2);
    for byte in raw { write!(&mut result,"{byte:02x}").unwrap(); }
    result
}
fn oracle_resolution(code: u64) -> Resolution {
    match code {
        1 => Resolution::ConfirmedCommitted,
        2 => Resolution::ConfirmedNotCommitted,
        3 => Resolution::Compensated,
        _ => panic!("unknown typed resolution"),
    }
}

fn oracle_metadata(metadata: &KvMetadata) -> OracleJson {
    json!({"version":metadata.version,"created_at":metadata.created_at.as_u64(),
           "deleted":metadata.deleted,"destroyed":metadata.destroyed})
}
fn oracle_response(response: ServiceResponse) -> OracleJson {
    match response {
        ServiceResponse::Completed(ServiceOutput::Read {metadata,value}) =>
            json!({"kind":"read","metadata":oracle_metadata(&metadata),
                   "value_hex":oracle_hex(value.expose())}),
        ServiceResponse::Completed(ServiceOutput::Written(metadata)) =>
            json!({"kind":"written","metadata":oracle_metadata(&metadata)}),
        ServiceResponse::Completed(ServiceOutput::Deleted(metadata)) =>
            json!({"kind":"deleted","metadata":oracle_metadata(&metadata)}),
        ServiceResponse::Completed(ServiceOutput::Listed(paths)) =>
            json!({"kind":"listed","paths":paths.iter().map(|p|p.as_str()).collect::<Vec<_>>()}),
        ServiceResponse::OutcomeUnknownAfterEntry {recovery_reference} =>
            json!({"kind":"unknown","recovery_reference":recovery_reference.as_str()}),
    }
}
fn oracle_observe(service: &ServiceCore<OracleHook>, result: Result<OracleJson,u32>) -> OracleJson {
    let (status,output) = match result {
        Ok(value) => (0,value),
        Err(code) => (code,OracleJson::Null),
    };
    let counts = service.request_registry_counts();
    let telemetry: Vec<_> = service.telemetry().events().iter().map(|event| {
        let labels: BTreeMap<_,_> = event.labels().iter()
            .map(|(key,value)|(key.as_str(),value.as_str())).collect();
        json!({"name":event.name().as_str(),"labels":labels})
    }).collect();
    let records: Vec<_> = heptabao_operator_api::__hia_oracle_records(service.reconciliation())
        .iter().map(|(key,record)|json!({
            "key":key.as_str(),"request_id":record.request_id.as_str(),
            "recovery_reference":record.recovery_reference.as_ref().map(|id|id.as_str()),
            "phase":record.phase as u8,"commit_state":record.commit_state as u8,
            "resolution":record.resolution.map(|value|value as u8+1),
            "action":record.action() as u8,
        })).collect();
    let recoveries: Vec<_> = service.recovery_requests.iter().map(|(reference,key)|json!({
        "reference":reference.as_str(),"principal_id":key.principal_id.as_str(),
        "namespace_id":key.namespace_id.as_str(),"request_id":key.request_id.as_str(),
    })).collect();
    json!({
        "status":status,"output":output,
        "next_sequence":service.next_recovery_sequence,
        "registry":{"capacity":counts.capacity,"pending":counts.pending,
                    "unresolved":counts.unresolved,"resolved":counts.resolved,
                    "total":counts.total()},
        "telemetry":telemetry,"operator_records":records,"recoveries":recoveries,
    })
}
fn oracle_action(service: &mut ServiceCore<OracleHook>, action: &OracleJson) -> Result<OracleJson,u32> {
    let op = oracle_text(action,"op");
    if op == "snapshot" { return Ok(json!({"kind":"unit"})); }
    if op == "resolve" {
        let reference = oracle_id(oracle_text(action,"reference"))?;
        service.resolve_unknown(&reference,oracle_resolution(oracle_number(action,"resolution",1)))
            .map_err(oracle_error)?;
        return Ok(json!({"kind":"unit"}));
    }
    if !matches!(op,"read"|"write"|"delete"|"list") {
        oracle_setup(service,action)?;
        return Ok(json!({"kind":"unit"}));
    }
    let operation = match op {
        "read" => ServiceOperation::KvRead { version:action.get("version").and_then(|v|v.as_u64()) },
        "write" => ServiceOperation::KvWrite {
            value:SecretValue::new(oracle_unhex(oracle_text(action,"value_hex")))
                .map_err(|error|0x1000 | (error as u32+1))?,
            cas:action.get("cas").and_then(|v|v.as_u64()),
        },
        "delete" => ServiceOperation::KvDelete,
        "list" => ServiceOperation::KvList,
        _ => unreachable!(),
    };
    let request = ServiceRequest {
        request_id:oracle_id(oracle_text(action,"request_id"))?,
        token_id:TokenId::parse(oracle_text_or(action,"token_id","token_alice"))
            .map_err(|error|0x1000 | (error as u32+1))?,
        namespace_id:oracle_id(oracle_text_or(action,"namespace_id","root"))?,
        path:oracle_path(oracle_text_or(action,"path","/secret/app"))?,
        operation,
    };
    service.handle(request,Tick::new(oracle_number(action,"now",0)))
        .map(oracle_response).map_err(oracle_error)
}

fn oracle_capability(code: u64) -> Capability {
    match code {
        0 => Capability::Create, 1 => Capability::Read, 2 => Capability::Update,
        3 => Capability::Delete, 4 => Capability::List, 5 => Capability::Sudo,
        _ => panic!("unknown typed policy capability"),
    }
}
fn oracle_token(text: &str) -> Result<TokenId,u32> {
    TokenId::parse(text).map_err(|error|0x1000 | (error as u32+1))
}
fn oracle_setup(service: &mut ServiceCore<OracleHook>, input: &OracleJson) -> Result<(),u32> {
    match oracle_text(input,"op") {
        "identity.create_entity" => service.identities_mut()
            .create_entity(oracle_id(oracle_text(input,"id"))?)
            .map_err(|error|0x2000 | (error as u32+1)),
        "identity.create_group" => service.identities_mut()
            .create_group(oracle_id(oracle_text(input,"id"))?,oracle_ids(input,"policies")?)
            .map_err(|error|0x2000 | (error as u32+1)),
        "identity.add_alias" => service.identities_mut()
            .add_alias(&oracle_id(oracle_text(input,"entity"))?,oracle_id(oracle_text(input,"alias"))?)
            .map_err(|error|0x2000 | (error as u32+1)),
        "identity.attach_policy" => service.identities_mut()
            .attach_policy(&oracle_id(oracle_text(input,"entity"))?,oracle_id(oracle_text(input,"policy"))?)
            .map_err(|error|0x2000 | (error as u32+1)),
        "identity.add_entity_to_group" => service.identities_mut()
            .add_entity_to_group(&oracle_id(oracle_text(input,"entity"))?,&oracle_id(oracle_text(input,"group"))?)
            .map_err(|error|0x2000 | (error as u32+1)),
        "identity.set_disabled" => service.identities_mut()
            .set_disabled(&oracle_id(oracle_text(input,"entity"))?,oracle_bool(input,"disabled",true))
            .map_err(|error|0x2000 | (error as u32+1)),
        "policy.insert" => {
            let policy_id = oracle_id(oracle_text(input,"id"))?;
            let mut rules = Vec::new();
            for rule in input.get("rules").unwrap().as_array().unwrap() {
                let path = oracle_path(oracle_text(rule,"path"))?;
                let capabilities = rule.get("capabilities").unwrap().as_array().unwrap()
                    .iter().map(|value|oracle_capability(value.as_u64().unwrap())).collect();
                rules.push(heptabao_policy::PolicyRule::new(path,capabilities)
                    .map_err(|error|0x9000 | (error as u32+1))?);
            }
            let policy = heptabao_policy::Policy::new(policy_id,rules)
                .map_err(|error|0x9000 | (error as u32+1))?;
            service.policies_mut().insert(policy).map_err(|error|0x9000 | (error as u32+1))
        },
        "policy.remove" => service.policies_mut()
            .remove(&oracle_id(oracle_text(input,"id"))?).map(|_|())
            .map_err(|error|0x9000 | (error as u32+1)),

        "namespace.bootstrap_root" => service.namespaces_mut()
            .bootstrap_root(oracle_id(oracle_text(input,"id"))?).map_err(oracle_namespace_error),
        "namespace.create" => service.namespaces_mut()
            .create(oracle_id(oracle_text(input,"id"))?,&oracle_id(oracle_text(input,"parent"))?)
            .map(|_|()).map_err(oracle_namespace_error),
        "namespace.disable" => service.namespaces_mut()
            .disable(&oracle_id(oracle_text(input,"id"))?).map_err(oracle_namespace_error),
        "namespace.seal_subtree" => service.namespaces_mut()
            .seal_subtree(&oracle_id(oracle_text(input,"id"))?).map(|_|()).map_err(oracle_namespace_error),
        "mount.mount" => {
            let backend = match oracle_text_or(input,"backend","kv") {
                "kv" => Backend::Kv,
                "plugin" => Backend::Plugin(oracle_id(oracle_text(input,"plugin_id"))?),
                _ => panic!("unknown typed backend"),
            };
            service.mounts_mut().mount(oracle_id(oracle_text(input,"id"))?,
                oracle_id(oracle_text_or(input,"namespace_id","root"))?,
                oracle_path(oracle_text(input,"path"))?,backend).map(|_|())
                .map_err(|error|0x5000 | (error as u32+1))
        },
        "mount.set_enabled" => service.mounts_mut()
            .set_enabled(&oracle_id(oracle_text(input,"id"))?,oracle_bool(input,"enabled",true))
            .map_err(|error|0x5000 | (error as u32+1)),
        "mount.unmount" => service.mounts_mut()
            .unmount(&oracle_id(oracle_text(input,"id"))?).map(|_|())
            .map_err(|error|0x5000 | (error as u32+1)),
        "token.issue" => service.tokens_mut().issue(
            oracle_token(oracle_text(input,"id"))?,oracle_id(oracle_text(input,"entity"))?,
            oracle_ids(input,"policies")?,Tick::new(oracle_number(input,"issued_at",0)),
            oracle_number(input,"ttl",1000),oracle_bool(input,"renewable",true))
            .map(|_|()).map_err(|error|0x3000 | (error as u32+1)),
        "token.renew" => service.tokens_mut()
            .renew(&oracle_token(oracle_text(input,"id"))?,Tick::new(oracle_number(input,"now",0)),
                   oracle_number(input,"ttl",1000))
            .map(|_|()).map_err(|error|0x3000 | (error as u32+1)),
        "token.revoke" => service.tokens_mut()
            .revoke(&oracle_token(oracle_text(input,"id"))?,Tick::new(oracle_number(input,"now",0)))
            .map_err(|error|0x3000 | (error as u32+1)),
        "token.revoke_entity" => {
            service.tokens_mut().revoke_entity(&oracle_id(oracle_text(input,"entity"))?,
                                              Tick::new(oracle_number(input,"now",0)));
            Ok(())
        },
        _ => panic!("unknown original public setup operation"),
    }
}

fn oracle_case(config: &OracleJson) -> OracleJson {
    let mut service = match ServiceCore::new_with_request_capacity(
        oracle_number(config,"max_versions",4) as usize,
        oracle_number(config,"capacity",256) as usize,
        oracle_hook(oracle_number(config,"hook",0))) {
        Ok(service) => service,
        Err(error) => return json!({"init_status":oracle_error(error),
            "fixture_statuses":[],"initial":null,"setup":[],"observations":[]}),
    };
    service.next_recovery_sequence = oracle_number(config,"sequence",0);
    let mut fixture_statuses = Vec::new();
    if oracle_bool(config,"fixture",true) {
        let fixture = [
            json!({"op":"namespace.bootstrap_root","id":"root"}),
            json!({"op":"mount.mount","id":"root_secret","namespace_id":"root",
                   "path":"/secret","backend":"kv"}),
            json!({"op":"identity.create_entity","id":"alice"}),
            json!({"op":"policy.insert","id":"app_rw","rules":[
                   {"path":"/secret","capabilities":[1,2,3,4]}]}),
            json!({"op":"identity.attach_policy","entity":"alice","policy":"app_rw"}),
            json!({"op":"token.issue","id":"token_alice","entity":"alice","policies":[],
                   "issued_at":0,"ttl":1000,"renewable":true}),
        ];
        for item in fixture {
            fixture_statuses.push(oracle_setup(&mut service,&item).err().unwrap_or(0));
        }
    }
    let initial = oracle_observe(&service,Ok(json!({"kind":"unit"})));
    let mut setup = Vec::new();
    if let Some(items) = config.get("setup") {
        for item in items.as_array().unwrap() {
            let result = oracle_setup(&mut service,item).map(|()|json!({"kind":"unit"}));
            setup.push(oracle_observe(&service,result));
        }
    }
    let mut observations = Vec::new();
    for action in config.get("actions").unwrap().as_array().unwrap() {
        let result = oracle_action(&mut service,action);
        observations.push(oracle_observe(&service,result));
    }
    json!({"init_status":0,"fixture_statuses":fixture_statuses,
           "initial":initial,"setup":setup,"observations":observations})
}
pub fn oracle_main() {
    use std::io::{self,BufRead,Write};
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let config: OracleJson = serde_json::from_str(&line).unwrap();
        let observed = oracle_case(&config);
        writeln!(&mut stdout,"{}",serde_json::to_string(&observed).unwrap()).unwrap();
    }
}
'''
