//! Durable authentication and a deliberately bounded, fail-closed ACL dialect.
//!
//! Every public service request owns one affine principal and durably commits any
//! finite-use decrement before dispatch. Raw authorization remains crate-internal.
#[cfg(any(feature = "native-v6-storage", feature = "native-v6-ha"))]
#[path = "auth_native_snapshot_clocks.rs"]
mod native_snapshot_clocks;
#[path = "auth_rate_limit_quotas.rs"]
pub(crate) mod rate_limit_quotas;
use crate::federated_auth::{
    JwtAlgorithm, JwtVerifier, NativeJwtBoundClaims, NativeJwtBoundClaimsType, NativeJwtTimePolicy,
    TrustPolicy, VerificationKey,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest, hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::BufReader,
    num::NonZeroU32,
};
use x509_parser::{
    asn1_rs::{Any, FromDer},
    extensions::{GeneralName, ParsedExtension},
    parse_x509_certificate,
    utils::format_serial,
};
use zeroize::{Zeroize, Zeroizing};

#[path = "auth_sdk.rs"]
pub(crate) mod sdk;
#[path = "auth_sdk_credential.rs"]
pub(crate) mod sdk_credential;
#[path = "auth_sdk_namespace_custody.rs"]
pub(crate) mod sdk_namespace_custody;
#[path = "auth_sdk_retirement.rs"]
pub(crate) mod sdk_retirement;

#[path = "auth_namespace_assets.rs"]
pub(crate) mod namespace_assets;
#[path = "auth_namespace_factory.rs"]
pub(crate) mod namespace_factory;

#[path = "auth_recovery_ceremony.rs"]
mod recovery_ceremony;
#[path = "auth_recovery_keys.rs"]
mod recovery_keys;
pub(crate) use recovery_ceremony::{
    Error as RecoveryCeremonyError, RecoveryAttempt, RecoveryCommitIntent, RecoveryDelivery,
};
pub(crate) use recovery_keys::{RecoveryCredential, RecoveryPublic};

#[path = "auth_oidc.rs"]
mod oidc;

#[path = "auth_kubernetes.rs"]
mod kubernetes;

#[path = "auth_kerberos.rs"]
mod kerberos;

pub(crate) use kerberos::{KerberosLoginObservation, KerberosLoginPlan};
pub(crate) use kubernetes::{KubernetesLoginObservation, KubernetesLoginPlan};
pub(crate) use oidc::{
    OidcBeginObservation, OidcBeginPlan, OidcConfigObservation, OidcConfigPlan, OidcConsumption,
    OidcExchange, OidcLoginObservation, OidcMissingSessionDenial,
};

#[path = "auth_remote.rs"]
mod remote;
use remote::RemoteJwtSource;
pub(crate) use remote::{RemoteJwtConfigPlan, RemoteJwtLoginObservation, RemoteJwtLoginPlan};

#[path = "auth_acl.rs"]
mod acl;
#[path = "auth_acl_template.rs"]
mod acl_template;
#[path = "auth_acl_wrapping.rs"]
mod acl_wrapping;
#[path = "auth_control_groups.rs"]
pub(crate) mod control_groups;
#[path = "auth_default_policy.rs"]
mod default_policy;
#[path = "auth_mfa.rs"]
pub(crate) mod mfa;
#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_controlgroups_draft.rs"]
pub(crate) mod native_controlgroups_draft;
#[path = "auth_policy_expiration.rs"]
pub(crate) mod policy_expiration;
#[path = "auth_policy_retirement.rs"]
pub(crate) mod policy_retirement;
#[path = "auth_policy_startup.rs"]
pub(crate) mod policy_startup;
#[path = "auth_security_contract.rs"]
pub(crate) mod security_contract;
#[path = "auth_ui_acl.rs"]
mod ui_acl;
pub(crate) use acl_template::parse_selector as parse_identity_selector;
pub(crate) use acl_template::{IdentitySelector, IdentityTemplateValues, TemplateField};
#[path = "auth_approle_lookup.rs"]
pub(crate) mod approle_lookup;
#[path = "auth_approle_no_default.rs"]
pub(crate) mod approle_no_default;
#[cfg(test)]
#[path = "auth_approle_no_default_tests.rs"]
mod approle_no_default_tests;
#[path = "auth_approle_renewal.rs"]
mod approle_renewal;
#[path = "auth_approle_tidy.rs"]
pub(crate) mod approle_tidy;
#[path = "auth_capabilities.rs"]
mod capabilities;
#[path = "auth_cert_batch.rs"]
mod cert_batch;
#[path = "auth_cert_metadata.rs"]
mod cert_metadata;
#[path = "auth_cert_ttl.rs"]
mod cert_ttl;
#[path = "auth_cert_validity.rs"]
mod cert_validity;
#[path = "auth_cubbyhole.rs"]
mod cubbyhole;
#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_cubbyhole.rs"]
mod native_cubbyhole;
#[cfg(feature = "native-v6-storage")]
pub(crate) use native_cubbyhole::NativeCubbyholeOwner;
#[path = "auth_token_go_print.rs"]
pub(crate) mod go_print;
#[path = "auth_identity.rs"]
mod identity;
#[path = "auth_jwt_batch.rs"]
mod jwt_batch;
#[path = "auth_jwt_login.rs"]
mod jwt_login;
#[path = "auth_jwt_pem.rs"]
mod jwt_pem;
#[path = "auth_jwt_policies.rs"]
pub(crate) mod jwt_policies;
#[path = "auth_jwt_renewal.rs"]
mod jwt_renewal;
#[path = "auth_ldap_native.rs"]
mod ldap_native;
#[path = "auth_ldap_renewal.rs"]
mod ldap_renewal;
#[path = "auth_mount_options.rs"]
mod mount_options;
#[path = "auth_mount_visibility.rs"]
mod mount_visibility;
#[path = "auth_token_policies.rs"]
mod token_policies;
#[path = "auth_token_roles.rs"]
mod token_roles;

pub(crate) fn ssh_identity_template_duration(raw: &str) -> Result<i64, AuthError> {
    token_duration::parse_duration(raw).map_err(|_| bad("invalid SSH identity time duration"))
}

pub(crate) fn framework_signed_integer(raw: &str) -> Result<i64, &'static str> {
    token_duration::signed_int(raw, true)
}

pub(crate) fn transit_rotation_duration(raw: &str) -> Result<i64, &'static str> {
    token_duration::parse_duration(raw).map_err(|_| "invalid transit rotation duration")
}

/// Parse signed configuration data without granting a token or lease lifetime.
pub(crate) fn kv_mount_configuration_duration(raw: &str) -> Result<i64, &'static str> {
    token_duration::parse_duration(raw).map_err(|_| "invalid KV mount lease duration")
}

pub(crate) fn framework_duration_seconds(body: &Value, field: &str) -> Result<u64, AuthError> {
    token_roles::framework_duration_seconds(body, field)
}
use ldap_native::{LdapNativeConfig, LdapNativeUser};
#[path = "auth_native_token.rs"]
mod native_token;
use native_token::{NativeOnlineToken, NativeTokenLimits};
#[path = "auth_provider_renewal.rs"]
mod provider_renewal;
#[path = "auth_radius.rs"]
mod radius;
#[path = "auth_radius_native.rs"]
mod radius_native;
use radius_native::RadiusNativeConfig;
#[cfg(all(test, feature = "native-v6-storage"))]
#[path = "auth_actor_lifetime_diagnostic.rs"]
pub(crate) mod actor_lifetime_diagnostic;
#[path = "auth_token_cidrs.rs"]
mod token_cidrs;
#[path = "auth_token_creation_ttl.rs"]
mod token_creation_ttl;
#[path = "auth_token_duration.rs"]
mod token_duration;
#[path = "auth_token_precise_issuance.rs"]
mod token_precise_issuance;
#[path = "auth_token_precise_ttl.rs"]
mod token_precise_ttl;
#[path = "auth_token_precision.rs"]
mod token_precision;
#[path = "auth_token_ttl.rs"]
mod token_ttl;
#[path = "auth_userpass_creation_ttl.rs"]
pub(crate) mod userpass_creation_ttl;
pub(crate) use token_precision::{AuthorityTime, RequestClock, Timestamp};
#[path = "auth_userpass_cidrs.rs"]
mod userpass_cidrs;
#[path = "auth_userpass_names.rs"]
mod userpass_names;
#[path = "auth_userpass_no_default.rs"]
mod userpass_no_default;
#[path = "auth_userpass_renewal.rs"]
mod userpass_renewal;
#[path = "auth_wrapping.rs"]
mod wrapping;
pub(crate) use capabilities::{InspectionObservation, InspectionTarget};
use identity::LoginIdentity;
pub(crate) use ldap_renewal::{LdapRenewalObservation, LdapRenewalPlan};
use provider_renewal::ProviderCredential;
pub(crate) use provider_renewal::{ProviderRenewalObservation, ProviderRenewalPlan};
pub(crate) use radius::{RadiusRenewalObservation, RadiusRenewalPlan};
pub(crate) use wrapping::validate_sdk_wrap_ttl;
pub(crate) use wrapping::{
    IngressReplyContext, IngressReplyScope, LexicalJson, StaticKv1LeaseProjection,
    StoredWrappedReply, UnwrappedJson, current_ingress, encode_http_envelope, logical_envelope,
};
#[cfg(feature = "native-v6-storage")]
pub(crate) use wrapping::{
    NativeResponseWrappingOwner, NativeSshPublicReplyOwner, NativeWrappingObservation,
    NativeWrappingOwner,
};

const LEGACY_DEFAULT_TTL: u64 = 3600;
const MAX_TTL: u64 = 32 * 24 * 3600;
const PASSWORD_ROUNDS: u32 = 600_000;
const MFA_SEED_BYTES: usize = 32;
const MFA_PERIOD_SECONDS: u64 = 30;
const MFA_DIGITS: usize = 6;
const MFA_DRIFT_STEPS: u64 = 1;
const USERPASS_LOCKOUT_THRESHOLD: u32 = 5;
const USERPASS_LOCKOUT_DURATION: u64 = 15 * 60;
const USERPASS_LOCKOUT_COUNTER_RESET: u64 = 15 * 60;
const MAX_USERPASS_LOCKOUT_THRESHOLD: u32 = 1000;
const CAPABILITIES: &[&str] = &[
    "create", "read", "update", "delete", "list", "scan", "patch", "sudo", "deny",
];
const MAX_CERT_ROLE_MATCH_VALUES: usize = 32;
const MAX_CERT_ROLE_MATCH_VALUE_BYTES: usize = 256;
const MAX_CERT_EXTENSION_VALUE_BYTES: usize = 4096;

fn default_bind_secret_id() -> bool {
    true
}

fn default_userpass_lockout_threshold() -> u32 {
    USERPASS_LOCKOUT_THRESHOLD
}

fn default_userpass_lockout_duration() -> u64 {
    USERPASS_LOCKOUT_DURATION
}

fn default_userpass_lockout_counter_reset() -> u64 {
    USERPASS_LOCKOUT_COUNTER_RESET
}

fn default_userpass_lockout_disable() -> bool {
    true
}

fn is_default_userpass_lockout_threshold(value: &u32) -> bool {
    *value == USERPASS_LOCKOUT_THRESHOLD
}

fn is_default_userpass_lockout_duration(value: &u64) -> bool {
    *value == USERPASS_LOCKOUT_DURATION
}

fn is_default_userpass_lockout_counter_reset(value: &u64) -> bool {
    *value == USERPASS_LOCKOUT_COUNTER_RESET
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rate_limit_quotas: Option<rate_limit_quotas::Registry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_mfa: Option<mfa::Registry>,
    #[serde(default, skip_serializing_if = "control_groups::Registry::is_absent")]
    control_groups: control_groups::Registry,
    /// RAM-only catalog history for non-recoverable accepted native move tasks.
    #[serde(skip)]
    native_remount_epochs: BTreeMap<(String, String), u64>,
    /// Tidy backend incarnation excludes mutable tune/revision metadata.
    #[serde(skip)]
    approle_tidy_epochs: BTreeMap<(String, String), u64>,
    /// Any decode or reconstructed Auth owner invalidates earlier RAM tasks.
    #[serde(skip)]
    native_remount_control: std::sync::Arc<()>,
    /// Native origin retirement cannot erase its owner floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin_floor: Option<public_origin::Floor>,
    /// Immutable native Userpass issuance grants survive token retirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    userpass_issuance_floor: Option<userpass_creation_ttl::Floor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_auth_catalog: Option<crate::engines::sdk::Catalog>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_auth_clock: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_advanced_format: Option<sdk::advanced::Format>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_credential_leases: Option<sdk_credential::Registry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_auth_retirements: Option<sdk_retirement::Registry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_namespace_custody: Option<sdk_namespace_custody::Registry>,
    /// Root-owned independent recovery verifier; absent old states stay byte compatible.
    /// The encrypted auth owner is the sole credential authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_credential: Option<recovery_keys::RecoveryCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_attempt: Option<RecoveryAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_intent: Option<RecoveryCommitIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovery_delivery: Option<RecoveryDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_authority: Option<batch::BatchKeyAuthority>,
    /// Global lifecycle evidence stays with the actual root auth owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespace_batch_registry: Option<batch_namespace::Registry>,
    /// Global deletion taint remains with the root authentication owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespace_deletions: Option<namespace_deletion::Ledger>,
    /// None preserves the historical one-hour inherited default. Fresh state
    /// records native defaults so every namespace and HA peer uses the same policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system_lease_defaults: Option<token_ttl::SystemLeaseDefaults>,
    #[serde(default, skip_serializing_if = "is_zero")]
    wrapping_clock: u64,
    /// Sticky original-envelope custody, retained after final consume.
    #[serde(
        default,
        skip_serializing_if = "wrapping::RawReplyReaderFloor::is_absent"
    )]
    raw_wrapped_reply_floor: wrapping::RawReplyReaderFloor,
    tokens: BTreeMap<String, Token>,
    policies: BTreeMap<String, BTreeMap<String, Policy>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    token_roles: BTreeMap<String, BTreeMap<String, token_roles::Role>>,
    /// Sticky reader floor for authenticated Token API batch policy grammar.
    /// False and absent historical states keep the original serialized bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    token_api_batch_policy_state: bool,
    /// Sticky precision ownership; stateless issued batch tokens outlive records.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    token_api_precision_state: bool,
    /// Trusted private observation floor, retained after the final token retires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_api_observed_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    password_policies: BTreeMap<String, BTreeMap<String, password_policy::PasswordPolicy>>,
    users: BTreeMap<String, BTreeMap<String, User>>,
    roles: BTreeMap<String, BTreeMap<String, Role>>,
    // The original fixed mounts retain their exact persisted representation.
    // Custom mounts add a structural dimension; namespace strings are never
    // concatenated with mount names to manufacture storage keys.
    #[serde(default)]
    mounted_users: BTreeMap<String, BTreeMap<String, BTreeMap<String, User>>>,
    #[serde(default)]
    mounted_roles: BTreeMap<String, BTreeMap<String, BTreeMap<String, Role>>>,
    #[serde(default)]
    auth_mounts: BTreeMap<String, BTreeMap<String, AuthMount>>,
    #[serde(default)]
    jwt_mounts: BTreeMap<String, BTreeMap<String, JwtMountState>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    kubernetes_mounts: BTreeMap<String, BTreeMap<String, kubernetes::KubernetesMount>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    oidc_mounts: BTreeMap<String, BTreeMap<String, oidc::OidcMount>>,
    /// Bounded LDAP directory profile. Password verification and optional group
    /// membership are observed from the enrolled directory; local user/group
    /// records retain the policy, TTL and MFA authority issued by this server.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ldap_mounts: BTreeMap<String, BTreeMap<String, LdapMount>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ldap_groups: BTreeMap<String, BTreeMap<String, BTreeMap<String, BTreeSet<String>>>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ldap_native_users: BTreeMap<String, BTreeMap<String, BTreeMap<String, LdapNativeUser>>>,
    /// Bounded RADIUS PAP authentication. The endpoint and shared secret are
    /// process-enrolled; this durable map retains only route and token policy.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    radius_mounts: BTreeMap<String, BTreeMap<String, RadiusMount>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    radius_native_users: BTreeMap<String, BTreeMap<String, BTreeMap<String, BTreeSet<String>>>>,
    /// Bounded HTTP Negotiate Kerberos login. The provider owns keytab and
    /// ticket validation; durable state keeps only mount policy and replay
    /// digests, never a password, ticket, session key, or credential cache.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    kerberos_mounts: BTreeMap<String, BTreeMap<String, kerberos::KerberosMount>>,
    /// Deployment-enrolled authentication plugins never choose token authority.
    /// This durable map binds a mount to one admitted plugin id and server-owned
    /// policy/TTL limits. The plugin returns only an authentication decision and
    /// a bounded external alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    plugin_auth_mounts: BTreeMap<String, BTreeMap<String, PluginAuthMount>>,
    /// Certificate-auth roles are bound to an exact leaf digest and may carry
    /// bounded subject/SAN selectors. Certificate bytes never enter durable
    /// application state; TLS owns chain, EKU and CRL validation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    cert_roles: BTreeMap<String, BTreeMap<String, BTreeMap<String, CertRole>>>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct CertRole {
    certificate_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_common_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_dns_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_email_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_uri_sans: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_organizational_units: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_metadata_extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<batch_issuance::UserTokenType>,
    policies: BTreeSet<String>,
    token_ttl: u64,
    token_max_ttl: u64,
    token_num_uses: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_period: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_explicit_max_ttl: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    legacy_ttl: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    legacy_max_ttl: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    legacy_period: u64,
}

#[derive(Debug)]
struct PresentedCertificate {
    sha256: String,
}

#[derive(Default)]
struct CertificateAttributes {
    common_names: Vec<String>,
    dns_sans: Vec<String>,
    email_sans: Vec<String>,
    uri_sans: Vec<String>,
    organizational_units: Vec<String>,
    extensions: BTreeMap<String, String>,
    /// OpenBao exposes these stable certificate identity fields as login
    /// metadata. Keep them derived from the presented leaf and never persist
    /// the certificate bytes in application state.
    serial_number: String,
    subject_key_id: Option<String>,
    authority_key_id: Option<String>,
}

impl CertRole {
    fn has_certificate_constraints(&self) -> bool {
        !self.allowed_names.is_empty()
            || !self.allowed_common_names.is_empty()
            || !self.allowed_dns_sans.is_empty()
            || !self.allowed_email_sans.is_empty()
            || !self.allowed_uri_sans.is_empty()
            || !self.allowed_organizational_units.is_empty()
            || !self.required_extensions.is_empty()
            || !self.allowed_metadata_extensions.is_empty()
    }
}

fn certificate_sha256(der: &[u8]) -> String {
    digest::digest(&digest::SHA256, der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn normalized_certificate_sha256(value: &str) -> Option<String> {
    let normalized = value.trim().to_ascii_lowercase();
    (normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(normalized)
}

fn parse_presented_certificate(
    chain: &[Vec<u8>],
    time: AuthorityTime,
) -> Result<PresentedCertificate, AuthError> {
    if chain.is_empty()
        || chain.len() > 8
        || chain
            .iter()
            .any(|cert| cert.is_empty() || cert.len() > 64 * 1024)
    {
        return Err(denied());
    }
    let leaf = chain.first().ok_or_else(denied)?;
    cert_validity::validate(leaf, time)?;
    Ok(PresentedCertificate {
        sha256: certificate_sha256(leaf),
    })
}

fn parse_certificate_attributes(der: &[u8]) -> Option<CertificateAttributes> {
    let (remaining, certificate) = parse_x509_certificate(der).ok()?;
    if !remaining.is_empty() {
        return None;
    }

    let mut attributes = CertificateAttributes {
        serial_number: certificate.tbs_certificate.serial.to_str_radix(10),
        ..CertificateAttributes::default()
    };
    let mut seen_extension_oids = BTreeSet::new();
    for value in certificate
        .subject()
        .iter_common_name()
        .filter_map(|value| value.as_str().ok())
    {
        if value.len() <= MAX_CERT_ROLE_MATCH_VALUE_BYTES {
            attributes.common_names.push(value.to_owned());
        }
    }
    for value in certificate
        .subject()
        .iter_organizational_unit()
        .filter_map(|value| value.as_str().ok())
    {
        if value.len() <= MAX_CERT_ROLE_MATCH_VALUE_BYTES {
            attributes.organizational_units.push(value.to_owned());
        }
    }
    // x509-parser rejects malformed or duplicate SAN extensions through this
    // accessor. A constrained role must fail closed when SAN parsing is not
    // unambiguous.
    let subject_alt_names = certificate.subject_alternative_name().ok()?;
    if let Some(subject_alt_names) = subject_alt_names {
        for name in &subject_alt_names.value.general_names {
            let (target, value) = match name {
                GeneralName::DNSName(value) => (&mut attributes.dns_sans, *value),
                GeneralName::RFC822Name(value) => (&mut attributes.email_sans, *value),
                GeneralName::URI(value) => (&mut attributes.uri_sans, *value),
                GeneralName::Invalid(_, _) => return None,
                _ => continue,
            };
            if value.is_empty() || value.len() > MAX_CERT_ROLE_MATCH_VALUE_BYTES {
                return None;
            }
            target.push(value.to_owned());
        }
    }
    for extension in certificate.extensions() {
        if extension.parsed_extension().error().is_some() {
            return None;
        }
        let oid = extension.oid.to_id_string();
        if !seen_extension_oids.insert(oid.clone()) {
            return None;
        }
        if extension.value.len() <= MAX_CERT_EXTENSION_VALUE_BYTES
            && let Some(value) = der_extension_value(extension.value)
            && attributes.extensions.insert(oid, value).is_some()
        {
            return None;
        }
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(key_id) => {
                attributes.subject_key_id = Some(format_serial(key_id.0));
            }
            ParsedExtension::AuthorityKeyIdentifier(key_id) => {
                attributes.authority_key_id = key_id
                    .key_identifier
                    .as_ref()
                    .map(|value| format_serial(value.0));
            }
            _ => {}
        }
    }
    Some(attributes)
}

fn der_extension_value(value: &[u8]) -> Option<String> {
    let (remaining, value) = Any::from_der(value).ok()?;
    if !remaining.is_empty() {
        return None;
    }
    let bytes = value.data;
    match value.tag().0 {
        // OpenBao's cert backend unmarshals ASN.1 string extensions into a Go
        // string. Keep the same bounded string family and reject binary values.
        0x0c | 0x12 | 0x13 | 0x14 | 0x16 | 0x1a => {
            let text = std::str::from_utf8(bytes).ok()?;
            (!text.is_empty() && text.len() <= MAX_CERT_EXTENSION_VALUE_BYTES)
                .then_some(text.to_owned())
        }
        0x1e if bytes.len() % 2 == 0 => {
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
            let text = String::from_utf16(units.collect::<Vec<_>>().as_slice()).ok()?;
            (!text.is_empty() && text.len() <= MAX_CERT_EXTENSION_VALUE_BYTES).then_some(text)
        }
        _ => None,
    }
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut pattern_index, mut value_index) = (0_usize, 0_usize);
    let (mut star_index, mut star_value_index) = (None, 0_usize);
    while value_index < value.len() {
        if pattern_index < pattern.len() && pattern[pattern_index] == value[value_index] {
            pattern_index += 1;
            value_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_value_index = value_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_value_index += 1;
            value_index = star_value_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn matches_any(values: &[String], patterns: &[String]) -> bool {
    patterns.is_empty()
        || patterns
            .iter()
            .any(|pattern| values.iter().any(|value| wildcard_match(pattern, value)))
}

fn matches_cert_role(
    presented: &PresentedCertificate,
    attributes: Option<&CertificateAttributes>,
    role: &CertRole,
) -> bool {
    if role.certificate_sha256 != presented.sha256 {
        return false;
    }
    if !role.has_certificate_constraints() {
        return true;
    }
    let Some(attributes) = attributes else {
        return false;
    };
    let mut names = attributes.common_names.clone();
    names.extend(attributes.dns_sans.iter().cloned());
    names.extend(attributes.email_sans.iter().cloned());
    if !matches_any(&names, &role.allowed_names)
        || !matches_any(&attributes.common_names, &role.allowed_common_names)
        || !matches_any(&attributes.dns_sans, &role.allowed_dns_sans)
        || !matches_any(&attributes.email_sans, &role.allowed_email_sans)
        || !matches_any(&attributes.uri_sans, &role.allowed_uri_sans)
        || !matches_any(
            &attributes.organizational_units,
            &role.allowed_organizational_units,
        )
    {
        return false;
    }
    role.required_extensions.iter().all(|requirement| {
        let Some((oid, pattern)) = requirement.split_once(':') else {
            return false;
        };
        attributes
            .extensions
            .get(oid)
            .is_some_and(|value| wildcard_match(pattern, value))
    })
}

fn certificate_metadata(
    attributes: Option<&CertificateAttributes>,
    role_name: &str,
    role: &CertRole,
) -> BTreeMap<String, String> {
    let Some(attributes) = attributes else {
        return BTreeMap::new();
    };
    let mut metadata = BTreeMap::from([
        ("cert_name".into(), role_name.into()),
        (
            "common_name".into(),
            attributes.common_names.first().cloned().unwrap_or_default(),
        ),
        ("serial_number".into(), attributes.serial_number.clone()),
        (
            "subject_key_id".into(),
            attributes.subject_key_id.clone().unwrap_or_default(),
        ),
        (
            "authority_key_id".into(),
            attributes.authority_key_id.clone().unwrap_or_default(),
        ),
    ]);
    for oid in &role.allowed_metadata_extensions {
        if let Some(value) = attributes.extensions.get(oid) {
            metadata.insert(oid.replace('.', "-"), value.clone());
        }
    }
    metadata
}

fn certificate_identity_alias(
    attributes: Option<&CertificateAttributes>,
    role_name: &str,
) -> String {
    attributes
        .and_then(|value| value.common_names.first())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && !value.starts_with('.')
                && !value.ends_with('.')
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'@')
                })
        })
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| role_name.to_owned())
}

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
struct LdapMount {
    url: String,
    bind_dn: String,
    user_dn_template: String,
    #[serde(default)]
    starttls: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    group_dn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    group_attr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    group_name_attr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<Box<LdapNativeConfig>>,
}

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
struct RadiusMount {
    url: String,
    policies: BTreeSet<String>,
    token_ttl: u64,
    token_max_ttl: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_period: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_explicit_max_ttl: u64,
    token_num_uses: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<Box<RadiusNativeConfig>>,
}

impl LdapMount {
    fn group_attr(&self) -> &str {
        if self.group_attr.is_empty() {
            "member"
        } else {
            &self.group_attr
        }
    }
    fn group_name_attr(&self) -> &str {
        if self.group_name_attr.is_empty() {
            "cn"
        } else {
            &self.group_name_attr
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct PluginAuthMount {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk: Option<sdk::Mount>,
    plugin_id: String,
    policies: BTreeSet<String>,
    token_ttl: u64,
    token_max_ttl: u64,
    token_num_uses: u64,
}
impl PluginAuthMount {
    fn same_binding(&self, other: &Self) -> bool {
        self.plugin_id == other.plugin_id
            && self.policies == other.policies
            && self.token_ttl == other.token_ttl
            && self.token_max_ttl == other.token_max_ttl
            && self.token_num_uses == other.token_num_uses
            && match (&self.sdk, &other.sdk) {
                (None, None) => true,
                (Some(left), Some(right)) => left.same_binding(right),
                _ => false,
            }
    }
}

#[derive(Clone)]
pub(crate) struct PluginAuthLoginPlan {
    namespace: String,
    mount: String,
    mount_revision: AuthMount,
    config: PluginAuthMount,
    now: u64,
    started: std::time::Instant,
}

impl PluginAuthLoginPlan {
    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }
    pub(crate) fn mount(&self) -> &str {
        &self.mount
    }
    pub(crate) fn plugin_id(&self) -> &str {
        &self.config.plugin_id
    }
    pub(crate) fn now(&self) -> u64 {
        std::time::Duration::from_secs(self.now)
            .saturating_add(self.started.elapsed())
            .as_secs()
    }
    pub(crate) fn with_admission_started(mut self, started: std::time::Instant) -> Self {
        self.started = started;
        self
    }
}

fn valid_ldap_attribute_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    !value.is_empty()
        && value.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

pub(crate) struct LdapLoginPlan {
    origin_peer: Option<std::net::IpAddr>,
    namespace: String,
    mount: String,
    mount_revision: AuthMount,
    name: String,
    dn: String,
    config: LdapMount,
    password: Zeroizing<String>,
    totp_code: Option<Zeroizing<String>>,
    native_revision: Option<[u8; 32]>,
    now: u64,
    started: std::time::Instant,
}

pub(crate) struct LdapLoginObservation {
    groups: BTreeSet<String>,
    alias: Option<String>,
}

#[cfg(test)]
impl LdapLoginObservation {
    #[cfg(target_os = "linux")]
    pub(crate) fn observed(groups: BTreeSet<String>) -> Self {
        Self {
            groups,
            alias: None,
        }
    }
    pub(crate) fn native(alias: &str, groups: BTreeSet<String>) -> Self {
        Self {
            groups,
            alias: Some(alias.to_owned()),
        }
    }
}

pub(crate) struct RadiusLoginPlan {
    origin_peer: Option<std::net::IpAddr>,
    namespace: String,
    mount: String,
    mount_revision: AuthMount,
    username: String,
    password: Zeroizing<String>,
    config: RadiusMount,
    native_revision: Option<[u8; 32]>,
    now: u64,
    started: std::time::Instant,
}

pub(crate) struct RadiusLoginObservation;

impl RadiusLoginPlan {
    #[cfg(test)]
    pub(crate) fn set_started_for_test(&mut self, started: std::time::Instant) {
        self.started = started;
    }

    pub(crate) fn observed_now(&self) -> u64 {
        let elapsed = self.started.elapsed();
        self.now.saturating_add(
            elapsed
                .as_secs()
                .saturating_add(u64::from(elapsed.subsec_nanos() > 0)),
        )
    }

    pub(crate) fn execute(
        &self,
        outbound: &crate::outbound::Outbound,
    ) -> Result<RadiusLoginObservation, AuthError> {
        if let Some(config) = &self.config.native {
            return match outbound.radius_authenticate_native(
                &self.config.url,
                &config.options(),
                config.api_transport(),
                &self.username,
                &self.password,
            ) {
                Ok(true) => Ok(RadiusLoginObservation),
                Ok(false) | Err(_) => Err(bad("RADIUS login failed")),
            };
        }
        match outbound.radius_authenticate(&self.config.url, &self.username, &self.password) {
            Ok(true) => Ok(RadiusLoginObservation),
            Ok(false) => Err(denied()),
            Err(_) => Err(err(503, "RADIUS provider unavailable or response invalid")),
        }
    }
}

impl LdapLoginPlan {
    pub(crate) fn observed_now(&self) -> u64 {
        let elapsed = self.started.elapsed();
        self.now.saturating_add(
            elapsed
                .as_secs()
                .saturating_add(u64::from(elapsed.subsec_nanos() > 0)),
        )
    }

    pub(crate) fn execute(
        &self,
        outbound: &crate::outbound::Outbound,
    ) -> Result<LdapLoginObservation, AuthError> {
        if let Some(config) = &self.config.native {
            return match outbound.ldap_authenticate_native(
                &self.config.url,
                &config.options(),
                config.transport.as_ref(),
                &self.name,
                &self.password,
            ) {
                Ok(Some(observation)) => Ok(LdapLoginObservation {
                    groups: observation.groups,
                    alias: Some(observation.alias),
                }),
                Ok(None) | Err(_) => Err(bad("LDAP login failed")),
            };
        }
        match outbound.ldap_bind_and_search_groups(
            &self.config.url,
            &self.dn,
            self.password.as_str(),
            &self.config.group_dn,
            self.config.group_attr(),
            self.config.group_name_attr(),
        ) {
            Ok(Some(groups)) => Ok(LdapLoginObservation {
                groups,
                alias: None,
            }),
            Ok(None) => Err(denied()),
            Err(_) => Err(err(503, "LDAP provider bind or group search unavailable")),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct JwtKeyRecord {
    algorithm: String,
    bytes: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct JwtConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwt_validation_pubkeys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote: Option<RemoteJwtSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwt_supported_algs: Option<BTreeSet<String>>,
    issuer: String,
    audiences: BTreeSet<String>,
    required_namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_skew_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maximum_token_lifetime_seconds: Option<u64>,
    keys: BTreeMap<String, JwtKeyRecord>,
}

fn valid_jwt_kid(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= 1024 && !kid.chars().any(char::is_control)
}

fn insert_jwt_key(
    keys: &mut BTreeMap<String, JwtKeyRecord>,
    kid: &str,
    algorithm: &str,
    bytes: Vec<u8>,
) -> Result<(), AuthError> {
    if !valid_jwt_kid(kid) || keys.contains_key(kid) {
        return Err(bad("invalid or duplicate JWT key id"));
    }
    if !matches!(algorithm, "EdDSA" | "ES256" | "RS256") {
        return Err(bad("unsupported JWT algorithm"));
    }
    if bytes.is_empty() || bytes.len() > 16 * 1024 {
        return Err(bad("JWT key is outside bounds"));
    }
    keys.insert(
        kid.into(),
        JwtKeyRecord {
            algorithm: algorithm.into(),
            bytes,
        },
    );
    Ok(())
}

fn parse_legacy_jwt_keys(values: &[Value]) -> Result<BTreeMap<String, JwtKeyRecord>, AuthError> {
    if values.is_empty() || values.len() > 64 {
        return Err(bad("JWT key count is outside bounds"));
    }
    let mut keys = BTreeMap::new();
    for value in values {
        reject_unknown(value, &["kid", "algorithm", "key_base64"])?;
        let kid = string_field(value, "kid")?;
        let algorithm = string_field(value, "algorithm")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(string_field(value, "key_base64")?)
            .map_err(|_| bad("invalid JWT key encoding"))?;
        insert_jwt_key(&mut keys, kid, algorithm, bytes)?;
    }
    Ok(keys)
}

/// Parse the public-key subset of RFC 7517 needed by the bounded JWT verifier.
/// Only explicit signature keys are admitted; symmetric keys, private material,
/// unknown curves and duplicate key IDs are rejected before state mutation.
fn parse_jwks(jwks: &Value) -> Result<BTreeMap<String, JwtKeyRecord>, AuthError> {
    reject_unknown(jwks, &["keys"])?;
    let values = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("jwks.keys must be an array"))?;
    if values.is_empty() || values.len() > 64 {
        return Err(bad("JWT key count is outside bounds"));
    }
    let mut keys = BTreeMap::new();
    for value in values {
        let object = value
            .as_object()
            .ok_or_else(|| bad("JWK must be an object"))?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "kid" | "kty" | "crv" | "x" | "y" | "n" | "e" | "alg" | "use" | "key_ops"
            )
        }) {
            return Err(bad("unsupported JWK member"));
        }
        let kid = string_field(value, "kid")?;
        if object.get("use").is_some_and(|v| v.as_str() != Some("sig")) {
            return Err(bad("JWK use must be sig when present"));
        }
        if let Some(ops) = object.get("key_ops") {
            let ops = ops
                .as_array()
                .ok_or_else(|| bad("JWK key_ops must be an array"))?;
            if ops.is_empty() || ops.len() > 8 || ops.iter().any(|op| op.as_str() != Some("verify"))
            {
                return Err(bad("JWK key_ops must contain only verify"));
            }
        }
        let kty = string_field(value, "kty")?;
        let alg = string_field(value, "alg")?;
        if kty == "RSA" {
            if alg != "RS256" || ["crv", "x", "y"].iter().any(|k| object.contains_key(*k)) {
                return Err(bad("unsupported RSA JWK profile"));
            }
            let n = URL_SAFE_NO_PAD
                .decode(string_field(value, "n")?)
                .map_err(|_| bad("invalid RSA modulus"))?;
            let e = URL_SAFE_NO_PAD
                .decode(string_field(value, "e")?)
                .map_err(|_| bad("invalid RSA exponent"))?;
            if !(256..=512).contains(&n.len())
                || n.first().is_none_or(|v| *v < 0x80)
                || e != [1, 0, 1]
            {
                return Err(bad("RSA key must use 2048..4096 bits and exponent 65537"));
            }
            let mut bytes = Vec::with_capacity(n.len() + 5);
            bytes.extend_from_slice(&(n.len() as u16).to_be_bytes());
            bytes.extend(n);
            bytes.extend(e);
            insert_jwt_key(&mut keys, kid, alg, bytes)?;
            continue;
        }
        if object.contains_key("n") || object.contains_key("e") {
            return Err(bad("RSA fields on non-RSA key"));
        }
        let crv = string_field(value, "crv")?;
        let x = URL_SAFE_NO_PAD
            .decode(string_field(value, "x")?)
            .map_err(|_| bad("invalid JWK x coordinate"))?;
        let bytes = match (kty, crv, alg) {
            ("OKP", "Ed25519", "EdDSA") if x.len() == 32 && !object.contains_key("y") => x,
            ("EC", "P-256", "ES256") if x.len() == 32 => {
                let y = URL_SAFE_NO_PAD
                    .decode(string_field(value, "y")?)
                    .map_err(|_| bad("invalid JWK y coordinate"))?;
                if y.len() != 32 {
                    return Err(bad("invalid P-256 JWK coordinate size"));
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                point
            }
            _ => return Err(bad("unsupported JWK key type, curve or algorithm")),
        };
        insert_jwt_key(&mut keys, kid, alg, bytes)?;
    }
    Ok(keys)
}

impl JwtConfig {
    fn verifier(&self) -> Result<JwtVerifier, AuthError> {
        let policy = TrustPolicy::new(
            self.issuer.clone(),
            self.audiences.clone(),
            self.required_namespace
                .clone()
                .filter(|value| !value.is_empty()),
            self.clock_skew_seconds.unwrap_or(30),
            self.maximum_token_lifetime_seconds.unwrap_or(86400),
        )
        .map_err(|_| bad("invalid JWT trust policy"))?;
        let mut keys = Vec::with_capacity(self.keys.len());
        for (key_id, record) in &self.keys {
            if self
                .jwt_supported_algs
                .as_ref()
                .is_some_and(|algs| !algs.contains(&record.algorithm))
            {
                continue;
            }
            let algorithm = match record.algorithm.as_str() {
                "EdDSA" => JwtAlgorithm::Ed25519,
                "ES256" => JwtAlgorithm::Es256,
                "RS256" => JwtAlgorithm::Rs256,
                _ => return Err(bad("unsupported JWT algorithm")),
            };
            keys.push(
                VerificationKey::new(key_id.clone(), algorithm, record.bytes.clone())
                    .map_err(|_| bad("invalid JWT verification key"))?,
            );
        }
        if self.jwt_validation_pubkeys.is_some() {
            JwtVerifier::new_pem_keyset(policy, keys)
        } else {
            JwtVerifier::new(policy, keys)
        }
        .map_err(|_| bad("invalid JWT verifier configuration"))
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct JwtRole {
    // None retains the exact legacy/default-sub encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<batch_issuance::UserTokenType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_claims: Option<NativeJwtBoundClaims>,
    bound_groups: BTreeSet<String>,
    #[serde(default)]
    bound_subject: Option<String>,
    #[serde(default)]
    bound_audiences: BTreeSet<String>,
    policies: BTreeSet<String>,
    // None preserves historical normalized policies without guessing whether
    // their default was explicit. Some(false) also requires the new reader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_no_default_policy: Option<bool>,
    token_ttl: u64,
    token_max_ttl: u64,
    token_num_uses: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_period: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_explicit_max_ttl: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_skew_leeway: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expiration_leeway: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_before_leeway: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct ExternalIdentity {
    issuer: String,
    subject: String,
    namespace: String,
    groups: BTreeSet<String>,
    last_seen: u64,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct JwtMountState {
    config: Option<JwtConfig>,
    roles: BTreeMap<String, JwtRole>,
    identities: BTreeMap<String, ExternalIdentity>,
    replay: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    native_claims: bool,
    // Once expired replay records are pruned, a clock rollback must not revive
    // them. This watermark commits atomically with replay and issued tokens.
    last_admission_time: u64,
}

impl Drop for JwtMountState {
    fn drop(&mut self) {
        for (mut fingerprint, _) in std::mem::take(&mut self.replay) {
            fingerprint.zeroize();
        }
    }
}

/// Private native remount owner; never a Principal or serialized grant.
pub(crate) struct NativeRemountOwner {
    digest: [u8; 32],
    control: std::sync::Arc<()>,
}
impl PartialEq for NativeRemountOwner {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest && std::sync::Arc::ptr_eq(&self.control, &other.control)
    }
}
impl Eq for NativeRemountOwner {}

#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
struct AuthMount {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    listing_visibility: Option<crate::mount_listing_visibility::ListingVisibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    options: Option<mount_options::Options>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<batch_issuance::MountTokenType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    userpass_name_mode: Option<userpass_names::UserpassNameMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accessor: Option<String>,
    #[serde(default = "auth_mount_revision_one")]
    revision: u64,
    kind: String,
    description: String,
    #[serde(default)]
    default_lease_ttl: u64,
    #[serde(default)]
    max_lease_ttl: u64,
    #[serde(
        default = "default_userpass_lockout_disable",
        skip_serializing_if = "is_true"
    )]
    user_lockout_disable: bool,
    #[serde(
        default = "default_userpass_lockout_threshold",
        skip_serializing_if = "is_default_userpass_lockout_threshold"
    )]
    user_lockout_threshold: u32,
    #[serde(
        default = "default_userpass_lockout_duration",
        skip_serializing_if = "is_default_userpass_lockout_duration"
    )]
    user_lockout_duration: u64,
    #[serde(
        default = "default_userpass_lockout_counter_reset",
        skip_serializing_if = "is_default_userpass_lockout_counter_reset"
    )]
    user_lockout_counter_reset_duration: u64,
}

#[derive(Clone, Copy)]
struct AuthScope<'a> {
    namespace: &'a str,
    mount: &'a str,
}

const fn auth_mount_revision_one() -> u64 {
    1
}

impl AuthMount {
    fn new(kind: &str, description: &str) -> Self {
        Self {
            listing_visibility: None,
            options: None,
            token_type: None,
            userpass_name_mode: None,
            accessor: None,
            revision: 1,
            kind: kind.into(),
            description: description.into(),
            default_lease_ttl: 0,
            max_lease_ttl: 0,
            user_lockout_disable: true,
            user_lockout_threshold: USERPASS_LOCKOUT_THRESHOLD,
            user_lockout_duration: USERPASS_LOCKOUT_DURATION,
            user_lockout_counter_reset_duration: USERPASS_LOCKOUT_COUNTER_RESET,
        }
    }

    fn descriptor(&self) -> Value {
        let mut descriptor = json!({
            "type": self.kind,
            "accessor": self.accessor.as_deref().unwrap_or(""),
            "revision": self.revision,
            "description": self.description,
            "local": false,
            "seal_wrap": false,
            "options": self.options.as_ref().map_or_else(|| json!({}), mount_options::Options::descriptor),
            "config": {
                "default_lease_ttl": self.default_lease_ttl,
                "max_lease_ttl": self.max_lease_ttl,
                "force_no_cache": false
            }
        });
        if let Some(visibility) = self.listing_visibility {
            descriptor["config"]["listing_visibility"] = json!(visibility.name());
        }
        descriptor
    }
}

fn legacy_auth_mounts() -> BTreeMap<String, AuthMount> {
    BTreeMap::from([
        (
            "token".into(),
            AuthMount::new("token", "token based credentials"),
        ),
        (
            "userpass".into(),
            AuthMount::new("userpass", "username and password credentials"),
        ),
        (
            "approle".into(),
            AuthMount::new("approle", "machine role credentials"),
        ),
    ])
}

impl Drop for AuthState {
    fn drop(&mut self) {
        for (mut verifier, _) in std::mem::take(&mut self.tokens) {
            verifier.zeroize();
        }
        // Nested User and Role destructors clear their owned verifier buffers.
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Token {
    /// Private issuer-owned lease metadata; absent on all historical tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_api_precision: Option<token_precision::ServicePrecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin: Option<public_origin::TokenApiOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issue_stamp: Option<public_origin::CreationStamp>,
    /// The prior granted lease, used by native Token API renewal when no
    /// increment is requested. None preserves historical one-hour renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_api_lease_ttl: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_role: Option<token_roles::IssuedRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bound_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wrapping: Option<wrapping::WrappedResponse>,
    /// Private durable original-reply token owner; persists through consume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_wrapped_reply_custody: Option<wrapping::RawReplyTokenCustody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entity_id: Option<String>,
    #[serde(default)]
    cubbyhole: cubbyhole::TokenCubbyhole,
    accessor: String,
    namespace: String,
    policies: BTreeSet<String>,
    root: bool,
    parent: Option<String>,
    created_at: u64,
    expires_at: Option<u64>,
    max_expires_at: Option<u64>,
    period: u64,
    renewable: bool,
    uses_remaining: Option<u64>,
    display_name: String,
    /// Authentication mount provenance, inherited by derived tokens. Old
    /// snapshots lack it and require conservative revocation on legacy unmount.
    #[serde(default)]
    auth_mount: Option<String>,
    #[serde(default)]
    auth_origin_known: bool,
    /// Certificate login provenance is retained as a digest and role name so
    /// renewal can fail closed when the role or its policies are removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_cert_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_cert_sha256: Option<String>,
    /// Direct issuer authority is not inherited by token-API children. A
    /// distinct token-API marker disambiguates new orphan children from old
    /// provider login tokens which lack renewable provider credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_provenance: Option<TokenAuthProvenance>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum TokenAuthProvenance {
    Sdk {
        origin: Box<sdk::TokenOrigin>,
    },
    Cert {
        issued_metadata: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_creation_ttl: Option<u64>,
    },
    Userpass {
        username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_creation_ttl: Option<u64>,
    },
    AppRole {
        role_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_metadata: Option<BTreeMap<String, String>>,
    },
    Radius {
        username: String,
        credential: ProviderCredential,
    },
    RadiusNative {
        username: String,
        credential: ProviderCredential,
        policy_metadata: String,
    },
    Ldap {
        username: String,
        credential: ProviderCredential,
    },
    LdapNative {
        username: String,
        alias: String,
        credential: ProviderCredential,
    },
    Jwt {
        role_name: String,
    },
    Kubernetes {
        role_name: String,
        /// Sealed original JWT and login identity; missing on old tokens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        renewal_custody: Option<kubernetes::KubernetesRenewalCustody>,
    },
    Oidc {
        role_name: String,
    },
    Kerberos {
        provider: String,
        service_account: String,
        realm: String,
        service: String,
        mount_revision: u64,
        config_revision: String,
    },
    TokenApi {
        /// The initial granted TTL is immutable across renewal. Historical
        /// markers omit it rather than guessing from a later expiry or grant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_creation_ttl: Option<u64>,
    },
}

impl Drop for Token {
    fn drop(&mut self) {
        if let Some(TokenAuthProvenance::AppRole {
            issued_metadata: Some(metadata),
            ..
        }) = &mut self.auth_provenance
        {
            approle_metadata::erase(metadata);
        }
        if let Some(TokenAuthProvenance::Cert {
            issued_metadata, ..
        }) = &mut self.auth_provenance
        {
            approle_metadata::erase(issued_metadata);
        }
        if let Some(parent) = &mut self.parent {
            parent.zeroize();
        }
    }
}

/// An affine capability owned by exactly one service dispatcher invocation.
/// It is non-cloneable, non-serializable and never crosses the public API.
enum PrincipalAdmission {
    Operation { finite_use_consumed: bool },
    MountMetadata,
}

#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_empty_namespace.rs"]
mod native_empty_namespace;

pub(super) struct Principal {
    admission: PrincipalAdmission,
    // Affine request authority retains the original trusted Service clock.
    // This field is never serialized into a token or durable owner.
    request_clock: Option<RequestClock>,
    admission_time: AuthorityTime,
    origin_peer: Option<std::net::IpAddr>,
    identity_policies: BTreeSet<String>,
    identity_templates: IdentityTemplateValues,
    wrap_ttl_seconds: Option<u64>,
    identity_checked: bool,
    digest: String,
    credential: batch_principal::VerifiedCredential,
    #[cfg(test)]
    request_time: u64,
}

impl Drop for Principal {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl Principal {
    pub(super) fn bind_request_clock(
        &mut self,
        clock: Option<RequestClock>,
    ) -> Result<(), AuthError> {
        if self.request_clock.is_some() {
            return Err(err(503, "request authority clock is already bound"));
        }
        if let Some(clock) = clock {
            clock
                .observed_at()
                .map_err(|_| err(503, "trusted request authority clock is unavailable"))?;
            self.request_clock = Some(clock);
        }
        Ok(())
    }

    pub(super) fn original_request_clock(&self) -> Option<RequestClock> {
        self.request_clock
    }

    pub(super) fn request_authority_time(
        &self,
        time: AuthorityTime,
    ) -> Result<AuthorityTime, AuthError> {
        let Some(clock) = self.request_clock else {
            // Explicit historical callers do not acquire precision from a
            // rounded token projection or a caller-supplied integer.
            return Ok(time);
        };
        let clock = clock
            .with_seconds_floor(time.seconds())
            .map_err(|_| err(503, "trusted request authority clock is unavailable"))?;
        let clock = match time {
            AuthorityTime::Precise(at) => clock.with_timestamp_floor(at),
            AuthorityTime::Coarse(_) => clock,
        };
        clock
            .observed_at()
            .map(AuthorityTime::Precise)
            .map_err(|_| err(503, "trusted request authority clock is unavailable"))
    }

    pub(super) fn namespace(&self) -> &str {
        match &self.credential {
            batch_principal::VerifiedCredential::Service(token) => &token.namespace,
            batch_principal::VerifiedCredential::Batch(claims) => claims.namespace(),
        }
    }

    pub(super) fn is_root(&self) -> bool {
        self.service_token().is_some_and(|token| token.root)
    }
    fn policies(&self) -> &BTreeSet<String> {
        self.credential.policies()
    }
    pub(super) fn consumed_use(&self) -> bool {
        matches!(
            self.admission,
            PrincipalAdmission::Operation {
                finite_use_consumed: true
            }
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespace_factory: Option<namespace_factory::Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    security: Option<security_contract::PolicyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expiration: Option<policy_expiration::Deadline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path_compiled_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "is_false")]
    expired_default: bool,
    source: String,
    rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    control_groups: BTreeMap<String, Vec<control_groups::StanzaControl>>,
}

const MAX_POLICY_HCL_VALUE_DEPTH: usize = 32;
const MAX_POLICY_PARAMETER_KEYS: usize = 128;
const MAX_POLICY_PARAMETER_VALUES: usize = 128;
const MAX_POLICY_PARAMETER_VALUE_BYTES: usize = 16 * 1024;

fn lossless_parameter_map<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<acl::ParameterMap, D::Error> {
    let mut parsed = StrictJson(heptabao_domain::json::deserialize(deserializer)?);
    if parsed
        .0
        .as_object()
        .is_none_or(|object| object.values().any(|value| !value.is_array()))
    {
        return Err(serde::de::Error::custom(
            "policy parameters must be an object of arrays",
        ));
    }
    let object = parsed
        .0
        .as_object_mut()
        .ok_or_else(|| serde::de::Error::custom("invalid policy parameter map"))?;
    std::mem::take(object)
        .into_iter()
        .map(|(key, value)| match value {
            Value::Array(values) => Ok((key, values)),
            _ => Err(serde::de::Error::custom("invalid policy parameter values")),
        })
        .collect()
}

#[derive(Clone, Serialize, Deserialize)]
struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expiration: Option<policy_expiration::Deadline>,
    path: String,
    capabilities: BTreeSet<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "lossless_parameter_map"
    )]
    allowed_parameters: acl::ParameterMap,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "lossless_parameter_map"
    )]
    denied_parameters: acl::ParameterMap,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    required_parameters: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "acl_wrapping::is_zero")]
    min_wrapping_ttl: u64,
    #[serde(default, skip_serializing_if = "acl_wrapping::is_zero")]
    max_wrapping_ttl: u64,
}

/// Input comparison semantics only; both variants still use the stored strong
/// PBKDF2 verifier. Absence preserves historical exact-byte credentials.
#[derive(Clone, Copy, Serialize, Deserialize)]
enum PasswordSemantics {
    #[serde(rename = "bcrypt_72")]
    Bcrypt72,
}

#[derive(Clone, Serialize, Deserialize)]
struct User {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<batch_issuance::UserTokenType>,
    salt: Vec<u8>,
    verifier: Vec<u8>,
    rounds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_semantics: Option<PasswordSemantics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imported_bcrypt: Option<userpass_bcrypt::ImportedBcrypt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    token_bound_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bound_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    token_no_default_policy: bool,
    // None preserves historical normalized policy lists; never infer nil.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_policies_configured: Option<bool>,
    policies: BTreeSet<String>,
    token_ttl: u64,
    token_max_ttl: u64,
    token_num_uses: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_period: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_explicit_max_ttl: u64,
    #[serde(default)]
    mfa: Option<TotpEnrollment>,
    /// Failed userpass authentication is durable so a restart cannot reset a
    /// configured lockout window. These fields are omitted for old records.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    failed_login_count: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    failed_login_last_at: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    locked_until: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpEnrollment {
    secret: Vec<u8>,
    period_seconds: u64,
    digits: u8,
    last_accepted_counter: Option<u64>,
}

impl Drop for TotpEnrollment {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Drop for User {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.verifier.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Role {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    security: Option<security_contract::RoleOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_id_bound_cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_bound_cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_type: Option<batch_issuance::UserTokenType>,
    role_id: String,
    #[serde(default = "default_bind_secret_id")]
    bind_secret_id: bool,
    /// None preserves legacy normalized policies; Some(false) is a raw-list owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_no_default_policy: Option<bool>,
    policies: BTreeSet<String>,
    token_ttl: u64,
    token_max_ttl: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    token_period: u64,
    /// A hard lifetime cap captured at token issue. Zero leaves only the live
    /// role and mount ordinary maximum; historical issued caps stay intact.
    #[serde(default, skip_serializing_if = "is_zero")]
    token_explicit_max_ttl: u64,
    token_num_uses: u64,
    secret_id_ttl: u64,
    secret_id_num_uses: u64,
    secret_ids: BTreeMap<String, SecretId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_secret_ids: Option<approle_local::Partition>,
}

impl Drop for Role {
    fn drop(&mut self) {
        for (mut verifier, _) in std::mem::take(&mut self.secret_ids) {
            verifier.zeroize();
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
struct SecretId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cidr_list: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_bound_cidrs: Option<Vec<String>>,
    /// Native issuance facts are absent from legacy records and cannot be
    /// reconstructed from a mutable role or an absolute expiration timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuance: Option<approle_renewal::SecretIdIssuance>,
    accessor: String,
    expires_at: Option<u64>,
    uses_remaining: Option<u64>,
}

pub struct AuthResponse {
    pub(crate) unwrapped_json: Option<UnwrappedJson>,
    pub(super) approle_secret_consumption: Option<Box<approle_batch::AppRoleSecretIdConsumption>>,
    pub(super) pending_batch: Option<batch_issuance::PendingBatchGrant>,
    pub(super) pending_service: Option<mfa::PendingServiceGrant>,
    pub(super) login_identity: Option<LoginIdentity>,
    pub(super) external_groups: Option<identity::ExternalGroups>,
    pub status: u16,
    pub body: Value,
    pub mutated: bool,
}

#[derive(Clone, Debug)]
pub struct AuthError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for AuthError {}

fn err(status: u16, message: &str) -> AuthError {
    AuthError {
        status,
        message: message.into(),
    }
}
fn bad(message: &str) -> AuthError {
    err(400, message)
}
fn denied() -> AuthError {
    err(403, "permission denied")
}
fn acl_denied() -> AuthError {
    // Core wraps a policy decision in its permission-denied multierror. Keep
    // credential, identity and admission failures on their distinct paths.
    err(403, "1 error occurred:\n\t* permission denied\n\n")
}
// Lookup-accessor reports an unavailable target as the native backend's
// invalid-accessor response. Actor admission, ACL, and clock failures are
// checked separately and must never be projected as a target input error.
fn lookup_accessor_target_error(error: AuthError) -> AuthError {
    if error.status == 403 {
        bad("1 error occurred:\n\t* invalid accessor\n\n")
    } else {
        error
    }
}
fn response(data: Value, mutated: bool) -> AuthResponse {
    AuthResponse {
        unwrapped_json: None,
        approle_secret_consumption: None,
        pending_batch: None,
        pending_service: None,
        login_identity: None,
        external_groups: None,
        status: 200,
        body: json!({"data": data}),
        mutated,
    }
}
fn empty(mutated: bool) -> AuthResponse {
    AuthResponse {
        unwrapped_json: None,
        approle_secret_consumption: None,
        pending_batch: None,
        pending_service: None,
        login_identity: None,
        external_groups: None,
        status: 204,
        body: Value::Null,
        mutated,
    }
}
fn random_bytes(len: usize) -> Result<Vec<u8>, AuthError> {
    let mut bytes = vec![0; len];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| err(500, "secure randomness unavailable"))?;
    Ok(bytes)
}
fn random_id(prefix: &str) -> Result<String, AuthError> {
    let bytes = Zeroizing::new(random_bytes(32)?);
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
    Ok(format!("{prefix}{}", encoded.as_str()))
}
fn hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, value.as_bytes()).as_ref())
}
fn checked_expiry(now: u64, ttl: u64) -> Result<u64, AuthError> {
    now.checked_add(ttl)
        .ok_or_else(|| bad("TTL overflows timestamp"))
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}
fn is_false(value: &bool) -> bool {
    !*value
}
fn is_true(value: &bool) -> bool {
    *value
}

fn unlimited_zero(value: u64) -> Option<u64> {
    if value == 0 { None } else { Some(value) }
}

fn validate_namespace(namespace: &str) -> Result<(), AuthError> {
    if namespace.is_empty() {
        return Ok(());
    }
    if namespace.len() > 512 || namespace.split('/').any(|s| !valid_name(s)) {
        return Err(bad("invalid namespace"));
    }
    Ok(())
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
fn validate_path(path: &str, pattern: bool) -> Result<(), AuthError> {
    if path.is_empty()
        || path.len() > 2048
        || path.starts_with('/')
        || path.contains("//")
        || path
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b == b'\\' || b == b'%')
        || path.split('/').any(|s| s == "." || s == "..")
    {
        return Err(bad("invalid ACL path"));
    }
    if pattern
        && (path.contains("{{")
            || path.contains("${")
            || path.matches('*').count() > 1
            || path.contains('*') && !path.ends_with('*')
            || path.split('/').any(|s| s.contains('+') && s != "+"))
    {
        return Err(bad(
            "only whole-segment + and terminal * ACL wildcards are supported",
        ));
    }
    Ok(())
}

fn string_field<'a>(body: &'a Value, field: &str) -> Result<&'a str, AuthError> {
    body.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| bad("required string field missing or invalid"))
}
fn number(body: &Value, field: &str, default: u64) -> Result<u64, AuthError> {
    match body.get(field) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| bad("expected nonnegative integer")),
    }
}
fn boolean(body: &Value, field: &str, default: bool) -> Result<bool, AuthError> {
    match body.get(field) {
        None => Ok(default),
        Some(value) => value.as_bool().ok_or_else(|| bad("expected boolean")),
    }
}

fn optional_u64(body: &Value, field: &str) -> Result<Option<u64>, AuthError> {
    body.get(field)
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| bad(&format!("{field} must be a nonnegative integer")))
        })
        .transpose()
}
fn optional_auth_revision(body: &Value) -> Result<Option<u64>, AuthError> {
    body.get("cas_revision")
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| bad("cas_revision must be a nonnegative integer"))
        })
        .transpose()
}
fn require_auth_revision(expected: Option<u64>, current: u64) -> Result<(), AuthError> {
    if expected.is_some_and(|value| value != current) {
        return Err(err(409, "stale auth mount revision; no state was changed"));
    }
    Ok(())
}
fn require_absent_auth_revision(expected: Option<u64>) -> Result<(), AuthError> {
    if expected.is_some_and(|value| value != 0) {
        return Err(err(
            409,
            "auth mount is absent; cas_revision must be zero for creation",
        ));
    }
    Ok(())
}
fn next_auth_revision(current: u64) -> Result<u64, AuthError> {
    current
        .max(1)
        .checked_add(1)
        .ok_or_else(|| err(507, "auth mount revision exhausted"))
}
fn duration(body: &Value, field: &str, default: u64) -> Result<u64, AuthError> {
    match body.get(field) {
        None => Ok(default),
        Some(value) if value.is_u64() => value.as_u64().ok_or_else(|| bad("invalid duration")),
        Some(Value::String(value)) => {
            if let Ok(seconds) = value.parse::<u64>() {
                return Ok(seconds);
            }
            let (digits, multiplier) = match value.as_bytes().last() {
                Some(b's') => (&value[..value.len() - 1], 1),
                Some(b'm') => (&value[..value.len() - 1], 60),
                Some(b'h') => (&value[..value.len() - 1], 3600),
                Some(b'd') => (&value[..value.len() - 1], 86400),
                _ => return Err(bad("duration must be whole seconds or integer s/m/h/d")),
            };
            digits
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(multiplier))
                .ok_or_else(|| bad("invalid duration"))
        }
        _ => Err(bad("invalid duration")),
    }
}
fn reject_unknown(body: &Value, allowed: &[&str]) -> Result<(), AuthError> {
    let object = body
        .as_object()
        .ok_or_else(|| bad("request body must be an object"))?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(bad("unsupported request field"));
    }
    Ok(())
}
fn policies(
    body: &Value,
    field: &str,
    default: &BTreeSet<String>,
    add_default: bool,
) -> Result<BTreeSet<String>, AuthError> {
    let mut result = match body.get(field) {
        None => default.clone(),
        Some(Value::String(value)) => value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(values)) => values
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| bad("policies must contain strings"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(bad("policies must be an array or comma-separated string")),
    };
    if result.iter().any(|name| !valid_name(name)) {
        return Err(bad("invalid policy name"));
    }
    if add_default && !result.contains("root") {
        result.insert("default".into());
    }
    Ok(result)
}

fn claim_values(body: &Value, name: &str) -> Result<BTreeSet<String>, AuthError> {
    let values: Vec<&str> = match body.get(name) {
        None => Vec::new(),
        Some(Value::String(value)) => value.split(',').map(str::trim).collect(),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| bad("claim bindings must be strings"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(bad("claim bindings must be a string or array")),
    };
    if values.len() > 64
        || values.iter().any(|value| {
            value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control)
        })
    {
        return Err(bad(
            "claim bindings exceed bounds or contain invalid strings",
        ));
    }
    Ok(values.into_iter().map(str::to_owned).collect())
}

fn bounded_string_list(
    body: &Value,
    field: &str,
    max_values: usize,
    max_bytes: usize,
) -> Result<Vec<String>, AuthError> {
    let Some(value) = body.get(field) else {
        return Ok(Vec::new());
    };
    let values: Vec<&str> = match value {
        Value::String(value) => vec![value.as_str()],
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| bad("certificate role selector values must be strings"))
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(bad("certificate role selectors must be a string or array")),
    };
    if values.len() > max_values
        || values.iter().any(|value| {
            value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control)
        })
    {
        return Err(bad("certificate role selectors exceed their bounds"));
    }
    Ok(values.into_iter().map(str::to_owned).collect())
}

fn valid_oid(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let first_arc = match first {
        "0" => 0_u8,
        "1" => 1,
        "2" => 2,
        _ => return false,
    };
    !value.is_empty()
        && value.len() <= 64
        && !second.is_empty()
        && second.len() <= 8
        && second.bytes().all(|byte| byte.is_ascii_digit())
        && (second == "0" || !second.starts_with('0'))
        && (first_arc == 2 || second.parse::<u16>().is_ok_and(|arc| arc <= 39))
        && parts.all(|part| {
            !part.is_empty()
                && part.len() <= 8
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'))
        })
}

fn certificate_extension_requirements(body: &Value, field: &str) -> Result<Vec<String>, AuthError> {
    let values = bounded_string_list(body, field, MAX_CERT_ROLE_MATCH_VALUES, 320)?;
    for value in &values {
        let Some((oid, pattern)) = value.split_once(':') else {
            return Err(bad(
                "certificate extension requirements must be oid:pattern",
            ));
        };
        if !valid_oid(oid) || pattern.is_empty() || pattern.len() > MAX_CERT_ROLE_MATCH_VALUE_BYTES
        {
            return Err(bad("invalid certificate extension requirement"));
        }
    }
    Ok(values)
}

fn certificate_metadata_extensions(body: &Value, field: &str) -> Result<Vec<String>, AuthError> {
    let values = bounded_string_list(body, field, MAX_CERT_ROLE_MATCH_VALUES, 64)?;
    if values.iter().any(|value| !valid_oid(value)) {
        return Err(bad("invalid certificate metadata extension OID"));
    }
    Ok(values)
}

impl AuthState {
    // Test-only direct RAM custody observation. It never grants an actor.
    #[cfg(test)]
    pub(crate) fn erased_wrapper_fixture_token_present(&self, raw: &str) -> bool {
        self.tokens.contains_key(&hash(raw))
    }

    #[cfg(test)]
    pub(crate) fn erased_wrapper_fixture_runtime(&self) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let remount = self.native_remount_epochs.iter().collect::<Vec<_>>();
        let tidy = self.approle_tidy_epochs.iter().collect::<Vec<_>>();
        serde_json::to_vec(&(
            remount,
            tidy,
            std::sync::Arc::as_ptr(&self.native_remount_control) as usize,
        ))
        .map(Zeroizing::new)
        .map_err(|_| bad("test custody snapshot could not be encoded"))
    }
    #[cfg(test)]
    pub(crate) fn has_recovery_credential(&self) -> bool {
        self.recovery_credential.is_some()
    }

    pub(crate) fn has_indexed_recovery_wire(&self) -> bool {
        self.recovery_credential
            .as_ref()
            .is_some_and(recovery_keys::RecoveryCredential::uses_indexed_wire)
            || self
                .recovery_attempt
                .as_ref()
                .is_some_and(RecoveryAttempt::uses_indexed_wire)
    }
    pub(crate) fn has_recovery_state(&self) -> bool {
        self.recovery_credential.is_some()
            || self.recovery_attempt.is_some()
            || self.recovery_intent.is_some()
            || self.recovery_delivery.is_some()
    }

    pub(crate) fn validate_recovery_credential(&self, cluster_id: &str) -> Result<(), AuthError> {
        if self.has_recovery_state() && cluster_id.is_empty() {
            return Err(bad("recovery state requires a cluster identity"));
        }
        let binding = crate::crypto::digest(cluster_id.as_bytes());
        if let Some(credential) = &self.recovery_credential {
            credential
                .validate_binding(binding)
                .map_err(|_| bad("invalid protected recovery credential"))?;
        }
        if let Some(attempt) = &self.recovery_attempt {
            attempt
                .validate(binding, self.recovery_credential.as_ref())
                .map_err(|_| bad("invalid recovery ceremony"))?;
        }
        if let Some(intent) = &self.recovery_intent {
            if self.recovery_attempt.is_some() {
                return Err(bad("committed recovery intent cannot retain an attempt"));
            }
            intent
                .validate(
                    binding,
                    self.recovery_credential
                        .as_ref()
                        .ok_or_else(|| bad("recovery intent lacks committed credential"))?,
                )
                .map_err(|_| bad("invalid recovery commit intent"))?;
        }
        if let Some(delivery) = &self.recovery_delivery {
            let target = self
                .recovery_attempt
                .as_ref()
                .and_then(|attempt| attempt.candidate.as_ref())
                .or(self.recovery_credential.as_ref())
                .ok_or_else(|| bad("recovery delivery lacks candidate or committed credential"))?;
            delivery
                .validate(binding, target)
                .map_err(|_| bad("invalid private recovery delivery"))?;
            if let Some(attempt) = &self.recovery_attempt {
                delivery
                    .validate_attempt(attempt)
                    .map_err(|_| bad("private recovery delivery challenge differs"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn same_recovery_control(&self, other: &Self) -> bool {
        self.recovery_credential == other.recovery_credential
            && self.recovery_attempt == other.recovery_attempt
            && self.recovery_intent == other.recovery_intent
            && self.recovery_delivery == other.recovery_delivery
    }

    pub(crate) fn validate_recovery_publication(
        &self,
        previous: &Self,
        cluster_id: &str,
    ) -> Result<(), AuthError> {
        self.validate_recovery_credential(cluster_id)?;
        if self.recovery_credential != previous.recovery_credential {
            let intent = self
                .recovery_intent
                .as_ref()
                .ok_or_else(|| bad("recovery authority switch requires a commit intent"))?;
            if intent.source_credential != previous.recovery_credential {
                return Err(bad("recovery source credential changed"));
            }
        }
        Ok(())
    }

    /// Candidate staging only. This never publishes state or enables an endpoint.
    /// Service must publish the whole candidate at its writer_schema floor under the existing lock.
    pub(crate) fn initialize_recovery_credential(
        &mut self,
        cluster_id: &str,
        shares: u8,
        threshold: u8,
    ) -> Result<Vec<crate::crypto::SecretShare>, AuthError> {
        if self.recovery_credential.is_some() || cluster_id.is_empty() {
            return Err(bad(
                "recovery initialization requires a fresh cluster credential",
            ));
        }
        let (credential, fragments) = recovery_keys::RecoveryCredential::generate(
            crate::crypto::digest(cluster_id.as_bytes()),
            1,
            shares,
            threshold,
        )
        .map_err(|failure| match failure {
            recovery_keys::Error::InvalidConfiguration => {
                bad("invalid recovery share configuration")
            }
            _ => err(503, "recovery randomness unavailable"),
        })?;
        self.recovery_credential = Some(credential);
        Ok(fragments)
    }

    pub(crate) fn has_acl_parameter_state(&self) -> bool {
        self.policies.values().any(|entries| {
            entries.values().any(|policy| {
                policy.rules.iter().any(|rule| {
                    !rule.allowed_parameters.is_empty()
                        || !rule.denied_parameters.is_empty()
                        || !rule.required_parameters.is_empty()
                })
            })
        })
    }

    pub(crate) fn validate_acl_parameter_state(&self) -> Result<(), AuthError> {
        for entries in self.policies.values() {
            for policy in entries.values() {
                for rule in &policy.rules {
                    validate_parameter_map(&rule.allowed_parameters)?;
                    validate_parameter_map(&rule.denied_parameters)?;
                    if rule.required_parameters.len() > MAX_POLICY_PARAMETER_KEYS
                        || rule.required_parameters.iter().any(|name| {
                            normalize_parameter_name(name).is_err()
                                || normalize_parameter_name(name).ok().as_deref() != Some(name)
                        })
                    {
                        return Err(bad("invalid persisted required ACL parameter"));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn has_approle_token_provenance(&self) -> bool {
        self.tokens.values().any(|token| {
            matches!(
                token.auth_provenance.as_ref(),
                Some(TokenAuthProvenance::AppRole { .. })
            )
        })
    }

    pub(super) fn known_namespaces(&self) -> BTreeSet<String> {
        let mut namespaces = BTreeSet::new();
        namespaces.extend(self.mfa_known_namespaces());
        namespaces.extend(self.quota_known_namespaces());
        for token in self.tokens.values() {
            if !token.namespace.is_empty() {
                namespaces.insert(token.namespace.clone());
            }
        }
        namespaces.extend(
            self.policies
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.password_policies
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(self.users.keys().filter(|value| !value.is_empty()).cloned());
        namespaces.extend(
            self.token_roles
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(self.roles.keys().filter(|value| !value.is_empty()).cloned());
        namespaces.extend(
            self.mounted_users
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.mounted_roles
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.auth_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.jwt_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.kubernetes_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.oidc_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.ldap_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.ldap_groups
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.ldap_native_users
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.radius_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.radius_native_users
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.kerberos_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.plugin_auth_mounts
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces.extend(
            self.cert_roles
                .keys()
                .filter(|value| !value.is_empty())
                .cloned(),
        );
        namespaces
    }

    pub(super) fn namespace_is_empty(&self, namespace: &str) -> bool {
        !self.control_group_namespace_has_requests(namespace)
            && self.quota_namespace_is_empty(namespace)
            && !self.mfa_namespace_has_assets(namespace)
            && !self.sdk_credential_namespace_pending(namespace)
            && !self.sdk_auth_retirement_namespace_pending(namespace)
            && !self
                .tokens
                .values()
                .any(|token| token.namespace == namespace)
            && self
                .policies
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .token_roles
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .password_policies
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .users
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .roles
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .mounted_users
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .mounted_roles
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self.auth_mounts.get(namespace).is_none_or(|entries| {
                entries.is_empty() || userpass_names::is_untouched_namespace_auth_defaults(entries)
            })
            && self
                .jwt_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .kubernetes_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .oidc_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .ldap_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .ldap_groups
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .ldap_native_users
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .radius_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .radius_native_users
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .kerberos_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .plugin_auth_mounts
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
            && self
                .cert_roles
                .get(namespace)
                .is_none_or(|entries| entries.is_empty())
    }

    pub(super) fn bootstrap(now: u64) -> Result<(Self, String), AuthError> {
        let mut state = Self {
            control_groups: control_groups::Registry::default(),
            identity_mfa: None,
            rate_limit_quotas: None,
            native_remount_epochs: BTreeMap::new(),
            approle_tidy_epochs: BTreeMap::new(),
            native_remount_control: std::sync::Arc::new(()),
            recovery_credential: None,
            recovery_attempt: None,
            recovery_intent: None,
            recovery_delivery: None,
            batch_authority: Some(
                batch::BatchKeyAuthority::new(now)
                    .map_err(|_| err(503, "batch authority unavailable"))?,
            ),
            public_origin_floor: None,
            userpass_issuance_floor: None,
            sdk_auth_catalog: None,
            sdk_auth_clock: None,
            sdk_advanced_format: None,
            sdk_credential_leases: None,
            sdk_auth_retirements: None,
            sdk_namespace_custody: None,
            namespace_batch_registry: None,
            namespace_deletions: None,
            system_lease_defaults: Some(token_ttl::SystemLeaseDefaults::native()),
            wrapping_clock: 0,
            raw_wrapped_reply_floor: wrapping::RawReplyReaderFloor::default(),
            tokens: BTreeMap::new(),
            policies: BTreeMap::new(),
            token_roles: BTreeMap::new(),
            token_api_batch_policy_state: false,
            token_api_precision_state: false,
            token_api_observed_at: None,
            password_policies: BTreeMap::new(),
            users: BTreeMap::new(),
            roles: BTreeMap::new(),
            mounted_users: BTreeMap::new(),
            mounted_roles: BTreeMap::new(),
            auth_mounts: BTreeMap::new(),
            jwt_mounts: BTreeMap::new(),
            kubernetes_mounts: BTreeMap::new(),
            oidc_mounts: BTreeMap::new(),
            ldap_mounts: BTreeMap::new(),
            ldap_groups: BTreeMap::new(),
            ldap_native_users: BTreeMap::new(),
            radius_mounts: BTreeMap::new(),
            radius_native_users: BTreeMap::new(),
            kerberos_mounts: BTreeMap::new(),
            plugin_auth_mounts: BTreeMap::new(),
            cert_roles: BTreeMap::new(),
        };
        state.initialize_fresh_namespace_auth("")?;
        let token = Token {
            token_api_precision: None,
            public_origin: None,
            issue_stamp: None,
            token_api_lease_ttl: None,
            token_role: None,
            bound_cidrs: Vec::new(),
            wrapping: None,
            raw_wrapped_reply_custody: None,
            entity_id: None,
            cubbyhole: cubbyhole::TokenCubbyhole::default(),
            accessor: random_id("a.")?,
            namespace: String::new(),
            policies: BTreeSet::from(["root".into()]),
            root: true,
            parent: None,
            created_at: now,
            expires_at: None,
            max_expires_at: None,
            period: 0,
            renewable: false,
            uses_remaining: None,
            display_name: "root".into(),
            auth_mount: None,
            auth_origin_known: true,
            auth_cert_role: None,
            auth_cert_sha256: None,
            auth_provenance: None,
        };
        let raw = random_id("hvs.")?;
        state.tokens.insert(hash(&raw), token);
        Ok((state, raw))
    }

    /// Validate only the original metadata admission, without a data ACL or
    /// bearer authentication. Its already-consumed finite use remains owned.
    pub(crate) fn validate_help_actor_observed(
        &self,
        actor: &Principal,
        namespace: &str,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        if time.exact().is_none() && self.has_token_api_precision_state() {
            return Err(err(503, "trusted precise metadata clock is unavailable"));
        }
        self.check_principal_observed(actor, namespace, self.token_api_observed_time(time))
            .map(|_| ())
    }

    pub(crate) fn validate_token_api_delivery_target(
        &self,
        actor: &Principal,
        namespace: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        let time = self.principal_token_api_time(actor, time)?;
        let operation = path
            .strip_prefix("auth/token/")
            .ok_or_else(|| bad("invalid token delivery path"))?;
        self.check_principal_observed(actor, namespace, time)?;
        match operation {
            "lookup-self" | "renew-self" => {
                if operation == "renew-self" {
                    actor.require_service("batch tokens cannot be renewed")?;
                }
                // The original affine admission owns a consumed final use;
                // late delivery never authenticates or decrements it again.
                self.check_principal_observed(actor, namespace, time)?;
            }
            "lookup" | "renew" => {
                let implicit_self = operation == "lookup"
                    && body
                        .get("token")
                        .is_none_or(|value| value.is_null() || value.as_str() == Some(""));
                if implicit_self {
                    self.check_principal_observed(actor, namespace, time)?;
                } else if hash(string_field(body, "token")?) == actor.digest {
                    let target = self.check_principal_observed(actor, namespace, time)?;
                    if target.namespace() != namespace {
                        return Err(denied());
                    }
                } else if operation == "lookup" {
                    let raw = string_field(body, "token")?;
                    self.inspect_raw_target_observed(raw, namespace, time)?
                        .view_observed(self, time)?;
                } else {
                    let id = self.target_token_observed(namespace, body, false, time)?;
                    self.active_token_observed(&id, time, false)?;
                }
            }
            "lookup-accessor" | "renew-accessor" => {
                let accessor = string_field(body, "accessor")?;
                // Match backend target errors without projecting actor admission
                // failures as invalid input. Renewal retains its own errors.
                let target_error = |error| {
                    if operation == "lookup-accessor" {
                        lookup_accessor_target_error(error)
                    } else {
                        error
                    }
                };
                if actor
                    .service_token()
                    .is_some_and(|token| token.accessor == accessor)
                {
                    let target = self.check_principal_observed(actor, namespace, time)?;
                    if target.namespace() != namespace {
                        return Err(target_error(denied()));
                    }
                } else {
                    let id = self
                        .target_token_observed(namespace, body, true, time)
                        .map_err(target_error)?;
                    self.active_token_observed(&id, time, operation == "lookup-accessor")
                        .map_err(target_error)?;
                }
            }
            "accessors" | "tidy" => {
                self.authorize_request_observed(actor, namespace, path, "sudo", time)?;
            }
            "create" | "create-orphan" => {}
            operation
                if operation.starts_with("create/")
                    || operation == "roles"
                    || operation.starts_with("roles/") => {}
            _ => return Err(bad("unsupported token delivery target")),
        }
        Ok(())
    }

    fn principal_token_api_time(
        &self,
        actor: &Principal,
        time: AuthorityTime,
    ) -> Result<AuthorityTime, AuthError> {
        let time = self.token_api_observed_time(time);
        actor
            .request_authority_time(time)
            .map(|time| self.token_api_observed_time(time))
    }

    fn active_token(&self, id: &str, now: u64, consume_check: bool) -> Result<&Token, AuthError> {
        self.active_token_observed(id, AuthorityTime::Coarse(now), consume_check)
    }

    fn active_token_observed(
        &self,
        id: &str,
        time: AuthorityTime,
        consume_check: bool,
    ) -> Result<&Token, AuthError> {
        let token = self.tokens.get(id).ok_or_else(denied)?;
        self.require_active_namespace(&token.namespace)?;
        let time = self.control_group_authority_time(self.token_api_observed_time(time))?;
        self.validate_sdk_auth_token_live(token, time)?;
        let time = if token.wrapping.is_some() {
            AuthorityTime::Coarse(time.seconds().max(self.wrapping_clock))
        } else {
            time
        };
        #[cfg(all(test, feature = "native-v6-storage"))]
        actor_lifetime_diagnostic::observe_active_token(token, time, consume_check);
        if !time.service_live(token.token_api_precision.as_ref(), token.expires_at)
            || consume_check && token.uses_remaining == Some(0)
        {
            return Err(denied());
        }
        let mut seen = BTreeSet::new();
        seen.insert(id.to_owned());
        let mut parent = token.parent.as_deref();
        while let Some(parent_id) = parent {
            if !seen.insert(parent_id.to_owned()) {
                return Err(denied());
            }
            let ancestor = self.tokens.get(parent_id).ok_or_else(denied)?;
            self.require_active_namespace(&ancestor.namespace)?;
            self.validate_sdk_auth_token_live(ancestor, time)?;
            if !time.service_live(ancestor.token_api_precision.as_ref(), ancestor.expires_at)
                || ancestor.uses_remaining == Some(0)
            {
                return Err(denied());
            }
            parent = ancestor.parent.as_deref();
        }
        Ok(token)
    }

    /// A read-only capability is available only for an unlimited ordinary token.
    /// Finite-use and wrapping tokens must enter the durable admission path.
    #[cfg(test)]
    pub(super) fn authenticate_read_only(
        &self,
        raw: &str,
        now: u64,
    ) -> Result<Option<Principal>, AuthError> {
        self.authenticate_read_only_from(raw, now, None)
    }

    #[cfg(test)]
    pub(super) fn authenticate_read_only_from(
        &self,
        raw: &str,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Option<Principal>, AuthError> {
        self.authenticate_read_only_from_observed(raw, AuthorityTime::Coarse(now), origin_peer)
    }

    // Structural routing eligibility only. This does not authenticate, create
    // a Principal, consume a use or release a response.
    pub(super) fn legacy_immutable_token_is_non_consuming(&self, raw: &str) -> bool {
        if raw.len() > 256 || !raw.starts_with("hvs.") {
            return false;
        }
        self.tokens.get(&hash(raw)).is_some_and(|token| {
            token.uses_remaining.is_none()
                && token.wrapping.is_none()
                && token.token_api_precision.is_none()
                && token.auth_mount.is_none()
                && token.entity_id.is_none()
                && match token.auth_provenance.as_ref() {
                    Some(TokenAuthProvenance::TokenApi { .. }) => true,
                    None => token.root && token.parent.is_none(),
                    _ => false,
                }
        })
    }

    pub(super) fn authenticate_read_only_from_observed(
        &self,
        raw: &str,
        time: AuthorityTime,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Option<Principal>, AuthError> {
        if raw.starts_with("hvb.") {
            return self
                .batch_principal_observed(raw, time, origin_peer)
                .map(Some);
        }
        if raw.len() > 256 || !raw.starts_with("hvs.") {
            return Err(denied());
        }
        let id = hash(raw);
        let token = self.active_token_observed(&id, time, true)?;
        token_cidrs::check(&token.bound_cidrs, origin_peer)?;
        if token.uses_remaining.is_some() || token.wrapping.is_some() {
            return Ok(None);
        }
        Ok(Some(Self::request_principal_observed(
            id,
            token.clone(),
            time,
            origin_peer,
            PrincipalAdmission::Operation {
                finite_use_consumed: false,
            },
        )))
    }

    #[cfg(test)]
    fn request_principal(
        id: String,
        token: Token,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
        admission: PrincipalAdmission,
    ) -> Principal {
        Self::request_principal_observed(
            id,
            token,
            AuthorityTime::Coarse(now),
            origin_peer,
            admission,
        )
    }

    fn request_principal_observed(
        id: String,
        token: Token,
        time: AuthorityTime,
        origin_peer: Option<std::net::IpAddr>,
        admission: PrincipalAdmission,
    ) -> Principal {
        Principal {
            admission,
            request_clock: None,
            admission_time: time,
            origin_peer,
            identity_policies: BTreeSet::new(),
            identity_templates: IdentityTemplateValues::default(),
            wrap_ttl_seconds: None,
            identity_checked: false,
            digest: id,
            credential: batch_principal::VerifiedCredential::Service(Box::new(token)),
            #[cfg(test)]
            request_time: time.seconds(),
        }
    }

    #[cfg(test)]
    pub(super) fn authenticate(&mut self, raw: &str, now: u64) -> Result<Principal, AuthError> {
        self.authenticate_from(raw, now, None)
    }

    #[cfg(test)]
    pub(super) fn authenticate_from(
        &mut self,
        raw: &str,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Principal, AuthError> {
        self.authenticate_from_observed(raw, AuthorityTime::Coarse(now), origin_peer)
    }

    pub(super) fn authenticate_from_observed(
        &mut self,
        raw: &str,
        time: AuthorityTime,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Principal, AuthError> {
        let time = self.control_group_authority_time(self.token_api_observed_time(time))?;
        if raw.starts_with("hvb.") {
            return self.batch_principal_observed(raw, time, origin_peer);
        }
        if raw.len() > 256 || !raw.starts_with("hvs.") {
            return Err(denied());
        }
        let id = hash(raw);
        let current = self.active_token_observed(&id, time, true)?;
        token_cidrs::check(&current.bound_cidrs, origin_peer)?;
        let token = self.tokens.get_mut(&id).ok_or_else(denied)?;
        if let Some(remaining) = &mut token.uses_remaining {
            *remaining -= 1;
        }
        // Retain the last-use view only in this affine request capability.
        // Durable admission destroys its stored cubbyhole before any secret
        // can leave the service. A failed response cannot make it reusable.
        let request_token = token.clone();
        if token.uses_remaining == Some(0) {
            token.cubbyhole = cubbyhole::TokenCubbyhole::default();
            token.wrapping = None;
            if let Some(custody) = &mut token.raw_wrapped_reply_custody {
                custody.consume();
            }
        }
        let finite_use_consumed = request_token.uses_remaining.is_some();
        Ok(Self::request_principal_observed(
            id,
            request_token,
            time,
            origin_peer,
            PrincipalAdmission::Operation {
                finite_use_consumed,
            },
        ))
    }

    fn check_principal<'a>(
        &'a self,
        principal: &'a Principal,
        namespace: &str,
        now: u64,
    ) -> Result<batch_principal::CheckedCredential<'a>, AuthError> {
        self.check_principal_observed(principal, namespace, AuthorityTime::Coarse(now))
    }

    fn check_principal_observed<'a>(
        &'a self,
        principal: &'a Principal,
        namespace: &str,
        time: AuthorityTime,
    ) -> Result<batch_principal::CheckedCredential<'a>, AuthError> {
        validate_namespace(namespace)?;
        self.require_active_namespace(namespace)?;
        let time = self.control_group_authority_time(principal.request_authority_time(time)?)?;
        let view = match &principal.credential {
            batch_principal::VerifiedCredential::Service(snapshot) => {
                let token = self.active_token_observed(&principal.digest, time, false)?;
                token_cidrs::check(&token.bound_cidrs, principal.origin_peer)?;
                if token.accessor != snapshot.accessor || token.entity_id != snapshot.entity_id {
                    return Err(denied());
                }
                batch_principal::CheckedCredential::Service(token)
            }
            batch_principal::VerifiedCredential::Batch(claims) => {
                self.check_batch_claims_observed(claims, namespace, time)?;
                token_cidrs::check(claims.bound_cidrs(), principal.origin_peer)?;
                batch_principal::CheckedCredential::Batch(claims)
            }
        };
        if view.entity_id().is_some() && !principal.identity_checked
            || !view.is_root() && view.namespace() != namespace
        {
            return Err(denied());
        }
        self.capture_forward_actor(principal, namespace);
        Ok(view)
    }

    pub(super) fn authorize_request(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
        now: u64,
    ) -> Result<(), AuthError> {
        self.authorize_request_observed(
            principal,
            namespace,
            path,
            capability,
            AuthorityTime::Coarse(now),
        )
    }

    pub(super) fn authorize_request_observed(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        self.authorize_request_observation(principal, namespace, path, capability, time)
            .map(|_| ())
    }

    pub(super) fn authorize_request_observation(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
        time: AuthorityTime,
    ) -> Result<AuthorityTime, AuthError> {
        let time = principal.request_authority_time(time)?;
        if matches!(principal.admission, PrincipalAdmission::MountMetadata) {
            return Err(denied());
        }
        validate_path(path, false)?;
        if !CAPABILITIES.contains(&capability) || capability == "deny" {
            return Err(denied());
        }
        let token = self.check_principal_observed(principal, namespace, time)?;
        if principal
            .service_token()
            .is_some_and(|token| token.wrapping.is_some())
        {
            return if wrapping::allows_token_operation(path, capability) {
                Ok(time)
            } else {
                Err(denied())
            };
        }
        if self.control_groups_token_permission(principal, path, capability) {
            return Ok(time);
        }
        if token.is_root() {
            return Ok(time);
        }
        if self.policy_allows_observed(
            namespace,
            path,
            capability,
            token.policies(),
            &principal.identity_policies,
            &principal.identity_templates,
            time,
        )? && self.wrapping_policy_allows(principal, namespace, path, token.policies(), time)?
        {
            Ok(time)
        } else {
            Err(acl_denied())
        }
    }

    pub(super) fn authorize_sudo_request(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
        now: u64,
    ) -> Result<(), AuthError> {
        self.authorize_sudo_request_observed(
            principal,
            namespace,
            path,
            capability,
            AuthorityTime::Coarse(now),
        )
    }

    pub(super) fn authorize_sudo_request_observed(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        self.authorize_request_observed(principal, namespace, path, capability, time)?;
        self.authorize_request_observed(principal, namespace, path, "sudo", time)
    }

    #[cfg(test)]
    pub(super) fn authorize_request_parameters(
        &self,
        principal: &Principal,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<(), AuthError> {
        self.authorize_request_parameters_observed(
            principal,
            namespace,
            method,
            path,
            body,
            AuthorityTime::Coarse(now),
        )
    }

    pub(super) fn authorize_request_parameters_observed(
        &self,
        principal: &Principal,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        let time = principal.request_authority_time(time)?;
        // OpenBao applies generic allowed/denied/required request parameters
        // only to logical read/create/update/patch operations. Delete, list,
        // scan, renew, revoke and rollback have separate admission semantics.
        validate_path(path, false)?;
        let token = self.check_principal_observed(principal, namespace, time)?;
        if principal
            .service_token()
            .is_some_and(|token| token.wrapping.is_some())
            || token.is_root()
        {
            return Ok(());
        }
        if !self.wrapping_policy_allows(principal, namespace, path, token.policies(), time)? {
            return Err(acl_denied());
        }
        if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH") {
            return Ok(());
        }
        let mut decision = acl::Decision::default();
        for policy_name in token.policies().iter().chain(&principal.identity_policies) {
            if let Some(policy) = self
                .policies
                .get(namespace)
                .and_then(|entries| entries.get(policy_name))
            {
                if !policy.live(time)? {
                    continue;
                }
                for rule in &policy.rules {
                    if !rule.live(time)? {
                        continue;
                    }
                    let Some(rendered) =
                        policy.render(&rule.path, &principal.identity_templates)?
                    else {
                        continue;
                    };
                    decision.consider_parameters(
                        &rendered,
                        &rule.allowed_parameters,
                        &rule.denied_parameters,
                        &rule.required_parameters,
                        path,
                    );
                }
            } else if policy_name == "default" {
                for rule in &default_policy::compiled()?.rules {
                    let Some(rendered) =
                        acl_template::render(&rule.path, &principal.identity_templates)?
                    else {
                        continue;
                    };
                    decision.consider_parameters(
                        &rendered,
                        &rule.allowed_parameters,
                        &rule.denied_parameters,
                        &rule.required_parameters,
                        path,
                    );
                }
            }
        }
        if decision.parameters_allowed(body) {
            Ok(())
        } else {
            Err(acl_denied())
        }
    }

    #[cfg(test)]
    fn policy_allows(
        &self,
        namespace: &str,
        path: &str,
        capability: &str,
        policies: &BTreeSet<String>,
        identity_policies: &BTreeSet<String>,
        identity_templates: &IdentityTemplateValues,
    ) -> Result<bool, AuthError> {
        self.policy_allows_observed(
            namespace,
            path,
            capability,
            policies,
            identity_policies,
            identity_templates,
            AuthorityTime::Coarse(0),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn policy_allows_observed(
        &self,
        namespace: &str,
        path: &str,
        capability: &str,
        policies: &BTreeSet<String>,
        identity_policies: &BTreeSet<String>,
        identity_templates: &IdentityTemplateValues,
        time: AuthorityTime,
    ) -> Result<bool, AuthError> {
        let mut decision = acl::Decision::default();
        for policy_name in policies.iter().chain(identity_policies) {
            let explicit = self
                .policies
                .get(namespace)
                .and_then(|entries| entries.get(policy_name));
            if let Some(policy) = explicit {
                if !policy.live(time)? {
                    continue;
                }
                for rule in &policy.rules {
                    if !rule.live(time)? {
                        continue;
                    }
                    let Some(rendered) = policy.render(&rule.path, identity_templates)? else {
                        continue;
                    };
                    decision.consider(
                        &rendered,
                        rule.capabilities.iter().map(String::as_str),
                        path,
                        capability,
                    );
                }
            } else if policy_name == "default" {
                for rule in &default_policy::compiled()?.rules {
                    let Some(rendered) = acl_template::render(&rule.path, identity_templates)?
                    else {
                        continue;
                    };
                    decision.consider(
                        &rendered,
                        rule.capabilities.iter().map(String::as_str),
                        path,
                        capability,
                    );
                }
            }
        }
        Ok(decision.allowed())
    }

    #[cfg(test)]
    fn authorize_for_unit_test(
        &self,
        principal: &Principal,
        namespace: &str,
        path: &str,
        capability: &str,
    ) -> Result<(), AuthError> {
        self.authorize_request(
            principal,
            namespace,
            path,
            capability,
            principal.request_time,
        )
    }

    fn permission<'principal>(
        &self,
        principal: Option<&'principal Principal>,
        namespace: &str,
        path: &str,
        cap: &str,
        now: u64,
    ) -> Result<&'principal Principal, AuthError> {
        self.permission_observed(principal, namespace, path, cap, AuthorityTime::Coarse(now))
    }

    fn permission_observed<'principal>(
        &self,
        principal: Option<&'principal Principal>,
        namespace: &str,
        path: &str,
        cap: &str,
        time: AuthorityTime,
    ) -> Result<&'principal Principal, AuthError> {
        let principal = principal.ok_or_else(denied)?;
        self.authorize_request_observed(principal, namespace, path, cap, time)?;
        Ok(principal)
    }

    fn prepare_issue(
        mut token: Token,
        now: u64,
    ) -> Result<(String, Token, AuthResponse), AuthError> {
        token.issue_stamp = public_origin::CreationStamp::capture(token.created_at)?;
        Self::prepare_issue_with_stamp(token, now)
    }
    fn prepare_issue_captured(
        mut token: Token,
        now: u64,
        at: Timestamp,
    ) -> Result<(String, Token, AuthResponse), AuthError> {
        if token.created_at != at.seconds() {
            return Err(denied());
        }
        token.issue_stamp = Some(public_origin::CreationStamp::local_epoch(
            at.seconds(),
            at.duration_since_epoch().subsec_nanos(),
        )?);
        Self::prepare_issue_with_stamp(token, now)
    }
    fn prepare_issue_with_stamp(
        mut token: Token,
        now: u64,
    ) -> Result<(String, Token, AuthResponse), AuthError> {
        // Capture only the final genuine native grant, after MFA reanchoring.
        token.capture_userpass_creation_ttl()?;
        token.validate_public_origin()?;
        let raw = Zeroizing::new(random_id("hvs.")?);
        let token_id = hash(&raw);
        let result = AuthResponse {
            unwrapped_json: None,
            approle_secret_consumption: None,
            pending_batch: None,
            pending_service: None,
            login_identity: None,
            external_groups: None,
            status: 200,
            mutated: true,
            body: json!({"auth": {
                "client_token": raw.as_str(), "accessor": token.accessor, "policies": token.policies,
                "token_policies": token.policies, "entity_id": token.entity_id.as_deref().unwrap_or(""), "metadata": token.public_origin.as_ref().map_or_else(|| json!({}), public_origin::TokenApiOrigin::issued_json), "lease_duration": token.expires_at.map(|expiry| expiry.saturating_sub(now)).unwrap_or(0),
                "renewable": token.renewable, "token_type": "service", "orphan": token.parent.is_none(), "num_uses": token.uses_remaining.unwrap_or(0)
            }}),
        };
        Ok((token_id, token, result))
    }

    fn issue(&mut self, token: Token, now: u64) -> Result<AuthResponse, AuthError> {
        let (token_id, token, result) = Self::prepare_issue(token, now)?;
        self.store_token(token_id, token);
        Ok(result)
    }

    fn revoke(&mut self, id: &str) {
        let mut removed = BTreeSet::from([id.to_owned()]);
        loop {
            let children: Vec<String> = self
                .tokens
                .iter()
                .filter(|(_, token)| token.parent.as_ref().is_some_and(|p| removed.contains(p)))
                .map(|(id, _)| id.clone())
                .collect();
            let old_len = removed.len();
            removed.extend(children);
            if removed.len() == old_len {
                break;
            }
        }
        for mut id in removed {
            if let Some((mut stored_id, _)) = self.tokens.remove_entry(&id) {
                stored_id.zeroize();
            }
            id.zeroize();
        }
    }

    /// Revoke exactly this stored service token and detach its direct children.
    /// The Service owner publishes the edge changes and removal in one durable
    /// state transition. Signed batch children are not rewritten or reissued.
    fn revoke_orphan(&mut self, id: &str) -> Result<(), AuthError> {
        if !self.tokens.contains_key(id) {
            return Err(bad("token to revoke not found"));
        }
        for token in self.tokens.values_mut() {
            if token.parent.as_deref() == Some(id)
                && let Some(mut parent) = token.parent.take()
            {
                parent.zeroize();
            }
        }
        if let Some((mut stored_id, _)) = self.tokens.remove_entry(id) {
            stored_id.zeroize();
        }
        Ok(())
    }

    fn effective_auth_mounts(&self, namespace: &str) -> BTreeMap<String, AuthMount> {
        let mut entries = self
            .auth_mounts
            .get(namespace)
            .cloned()
            .unwrap_or_else(legacy_auth_mounts);
        for (name, entry) in &mut entries {
            if entry.accessor.is_none() {
                // Preserve legacy mount identity without a read-side mutation.
                // Re-enabled mounts receive random new incarnation accessors.
                entry.accessor = Some(format!(
                    "auth_legacy_{}",
                    hash(&format!(
                        "heptabao-legacy-auth-mount-v1\0{namespace}\0{name}\0{}",
                        entry.kind
                    ))
                ));
            }
        }
        entries
    }

    fn users_at(&self, scope: AuthScope<'_>) -> Option<&BTreeMap<String, User>> {
        if scope.mount == "userpass" {
            self.users.get(scope.namespace)
        } else {
            self.mounted_users.get(scope.namespace)?.get(scope.mount)
        }
    }

    fn users_at_mut(&mut self, scope: AuthScope<'_>) -> &mut BTreeMap<String, User> {
        if scope.mount == "userpass" {
            self.users.entry(scope.namespace.into()).or_default()
        } else {
            self.mounted_users
                .entry(scope.namespace.into())
                .or_default()
                .entry(scope.mount.into())
                .or_default()
        }
    }

    fn roles_at(&self, scope: AuthScope<'_>) -> Option<&BTreeMap<String, Role>> {
        if scope.mount == "approle" {
            self.roles.get(scope.namespace)
        } else {
            self.mounted_roles.get(scope.namespace)?.get(scope.mount)
        }
    }

    fn roles_at_mut(&mut self, scope: AuthScope<'_>) -> &mut BTreeMap<String, Role> {
        if scope.mount == "approle" {
            self.roles.entry(scope.namespace.into()).or_default()
        } else {
            self.mounted_roles
                .entry(scope.namespace.into())
                .or_default()
                .entry(scope.mount.into())
                .or_default()
        }
    }

    fn ldap_groups_at(&self, scope: AuthScope<'_>) -> Option<&BTreeMap<String, BTreeSet<String>>> {
        self.ldap_groups.get(scope.namespace)?.get(scope.mount)
    }

    fn ldap_groups_at_mut(
        &mut self,
        scope: AuthScope<'_>,
    ) -> &mut BTreeMap<String, BTreeSet<String>> {
        self.ldap_groups
            .entry(scope.namespace.into())
            .or_default()
            .entry(scope.mount.into())
            .or_default()
    }

    fn disable_auth_mount(&mut self, scope: AuthScope<'_>) {
        self.prune_rate_limit_quotas_mount(scope.namespace, &format!("auth/{}/", scope.mount));
        if let Some(mounts) = self.oidc_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.kubernetes_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        self.users_at_mut(scope).clear();
        self.roles_at_mut(scope).clear();
        if let Some(mounts) = self.jwt_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.ldap_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.ldap_groups.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.ldap_native_users.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.radius_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.radius_native_users.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.kerberos_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.plugin_auth_mounts.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        if let Some(mounts) = self.cert_roles.get_mut(scope.namespace) {
            mounts.remove(scope.mount);
        }
        let revoke: Vec<String> = self
            .tokens
            .iter()
            .filter(|(_, token)| {
                token.namespace == scope.namespace
                    && !token.root
                    // Orphan tokens issued by the token API are independent
                    // of the parent's login mount. Recognize older snapshots
                    // that incorrectly inherited that mount as well.
                    && !(token.parent.is_none()
                        && matches!(token.auth_provenance, Some(TokenAuthProvenance::TokenApi { .. })))
                    && (token.auth_mount.as_deref() == Some(scope.mount)
                        || (!token.auth_origin_known
                            && matches!(scope.mount, "userpass" | "approle")))
            })
            .map(|(digest, _)| digest.clone())
            .collect();
        for digest in revoke {
            self.revoke(&digest);
        }
    }

    fn jwt_at(&self, scope: AuthScope<'_>) -> Option<&JwtMountState> {
        self.jwt_mounts.get(scope.namespace)?.get(scope.mount)
    }

    fn jwt_at_mut(&mut self, scope: AuthScope<'_>) -> &mut JwtMountState {
        self.jwt_mounts
            .entry(scope.namespace.into())
            .or_default()
            .entry(scope.mount.into())
            .or_default()
    }

    #[cfg(test)]
    fn auth_mount_enabled(&self, namespace: &str, mount: &str, kind: &str) -> bool {
        self.auth_mounts.get(namespace).map_or_else(
            || {
                legacy_auth_mounts()
                    .get(mount)
                    .is_some_and(|entry| entry.kind == kind)
            },
            |entries| entries.get(mount).is_some_and(|entry| entry.kind == kind),
        )
    }

    /// Body codec selection never determines the authentication engine.
    /// Resolve the current exact mount in the synchronized namespace.
    pub(crate) fn is_approle_login_route(&self, namespace: &str, method: &str, path: &str) -> bool {
        let Some(mount) = path
            .strip_prefix("auth/")
            .and_then(|path| path.strip_suffix("/login"))
        else {
            return false;
        };
        matches!(method, "POST" | "PUT")
            && self
                .effective_auth_mounts(namespace)
                .get(mount)
                .is_some_and(|entry| entry.kind == "approle")
    }

    /// A native catalog owner, independent of mutable users, tokens and ACLs.
    pub(crate) fn native_remount_owner(
        &self,
        namespace: &str,
        mount: &str,
        destination: &str,
    ) -> Result<Option<NativeRemountOwner>, AuthError> {
        let Some(entry) = self.effective_auth_mounts(namespace).remove(mount) else {
            return Ok(None);
        };
        if !matches!(
            entry.kind.as_str(),
            "userpass"
                | "approle"
                | "cert"
                | "jwt"
                | "oidc"
                | "ldap"
                | "radius"
                | "kerberos"
                | "kubernetes"
        ) {
            return Ok(None);
        }
        let bytes = Zeroizing::new(
            crate::secret_serde::to_vec(
                &(
                    &entry,
                    self.native_remount_destination(namespace, mount, destination),
                ),
                512 * 1024,
            )
            .map_err(|_| err(503, "native auth remount owner unavailable"))?,
        );
        Ok(Some(NativeRemountOwner {
            digest: crate::crypto::digest(&bytes),
            control: std::sync::Arc::clone(&self.native_remount_control),
        }))
    }
    fn native_remount_destination(
        &self,
        namespace: &str,
        source: &str,
        destination: &str,
    ) -> (BTreeMap<String, AuthMount>, BTreeMap<String, u64>) {
        let relevant = |path: &str| {
            path == destination
                || path.starts_with(&format!("{destination}/"))
                || destination.starts_with(&format!("{path}/"))
        };
        let catalog = self
            .effective_auth_mounts(namespace)
            .into_iter()
            .filter(|(path, _)| path != source && relevant(path))
            .collect();
        let epochs = self
            .native_remount_epochs
            .iter()
            .filter(|((ns, path), _)| ns == namespace && relevant(path))
            .map(|((_, path), epoch)| (path.clone(), *epoch))
            .collect();
        (catalog, epochs)
    }
    fn advance_native_remount_epochs(
        &mut self,
        namespace: &str,
        mounts: &[&str],
    ) -> Result<(), AuthError> {
        let mut changes = Vec::with_capacity(mounts.len());
        for mount in mounts {
            let key = (namespace.to_owned(), (*mount).to_owned());
            let next = self
                .native_remount_epochs
                .get(&key)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| err(507, "native remount catalog epoch exhausted"))?;
            changes.push((key, next));
        }
        self.native_remount_epochs.extend(changes);
        Ok(())
    }
    pub(crate) fn remount_source_absent(&self, namespace: &str, mount: &str) -> bool {
        !self.effective_auth_mounts(namespace).contains_key(mount)
    }
    pub(crate) fn remount_native_accepted(
        &mut self,
        namespace: &str,
        from: &str,
        to: &str,
        cas: Option<u64>,
        owner: &NativeRemountOwner,
    ) -> Result<AuthResponse, AuthError> {
        if self.native_remount_owner(namespace, from, to)?.as_ref() != Some(owner) {
            return Err(err(503, "native auth remount original owner changed"));
        }
        // Revoke original-origin service tokens and their normal descendant tree.
        // Do this on the same COW candidate as the real mount move.
        let mut ids: Vec<String> = self
            .tokens
            .iter()
            .filter(|(_, token)| {
                token.namespace == namespace && token.auth_mount.as_deref() == Some(from)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            self.revoke(id);
        }
        ids.zeroize();
        self.remount_mount(namespace, from, to, cas)
    }

    pub(super) fn remount_mount(
        &mut self,
        namespace: &str,
        from: &str,
        to: &str,
        cas_revision: Option<u64>,
    ) -> Result<AuthResponse, AuthError> {
        if from.is_empty()
            || to.is_empty()
            || from == to
            || from.len() > 256
            || to.len() > 256
            || !from.split('/').all(valid_name)
            || !to.split('/').all(valid_name)
        {
            return Err(bad(
                "auth remount paths must be distinct canonical segments",
            ));
        }
        if from == "token" || to == "token" {
            return Err(bad("the built-in token auth method cannot be remounted"));
        }
        let mut entries = self.effective_auth_mounts(namespace);
        let mut moved = entries
            .get(from)
            .cloned()
            .ok_or_else(|| err(404, "auth mount not found"))?;
        require_auth_revision(cas_revision, moved.revision)?;
        if entries.keys().any(|name| {
            name != from
                && (name == to
                    || name.starts_with(&format!("{to}/"))
                    || to.starts_with(&format!("{name}/")))
        }) {
            return Err(bad(
                "auth remount destination conflicts with an existing mount",
            ));
        }
        let moved_quotas = self.relocated_rate_limit_quotas(
            namespace,
            &format!("auth/{from}/"),
            &format!("auth/{to}/"),
        )?;
        self.advance_native_remount_epochs(namespace, &[from, to])?;
        self.advance_approle_tidy_epochs(namespace, &[from, to])?;
        entries.remove(from);
        moved.revision = next_auth_revision(moved.revision)?;
        let revision = moved.revision;
        let accessor = moved.accessor.clone().unwrap_or_default();
        entries.insert(to.into(), moved);
        self.auth_mounts.insert(namespace.into(), entries);

        if from == "userpass" {
            if let Some(users) = self.users.remove(namespace) {
                self.mounted_users
                    .entry(namespace.into())
                    .or_default()
                    .insert(to.into(), users);
            }
        } else if let Some(users) = self
            .mounted_users
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.mounted_users
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), users);
        }
        if from == "approle" {
            if let Some(roles) = self.roles.remove(namespace) {
                self.mounted_roles
                    .entry(namespace.into())
                    .or_default()
                    .insert(to.into(), roles);
            }
        } else if let Some(roles) = self
            .mounted_roles
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.mounted_roles
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), roles);
        }
        if let Some(value) = self
            .jwt_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.jwt_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .kubernetes_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.kubernetes_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .oidc_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.oidc_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .ldap_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.ldap_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .ldap_groups
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.ldap_groups
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .ldap_native_users
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.ldap_native_users
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .radius_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.radius_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .radius_native_users
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.radius_native_users
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .kerberos_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.kerberos_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .plugin_auth_mounts
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.plugin_auth_mounts
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        if let Some(value) = self
            .cert_roles
            .get_mut(namespace)
            .and_then(|mounts| mounts.remove(from))
        {
            self.cert_roles
                .entry(namespace.into())
                .or_default()
                .insert(to.into(), value);
        }
        for token in self.tokens.values_mut() {
            if token.namespace == namespace && token.auth_mount.as_deref() == Some(from) {
                token.auth_mount = Some(to.into());
            }
        }
        self.rate_limit_quotas = moved_quotas;
        Ok(response(
            json!({"from":format!("auth/{from}/"),"to":format!("auth/{to}/"),
                "revision":revision,"accessor":accessor}),
            true,
        ))
    }

    fn auth_mount_route(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let suffix = path
            .strip_prefix("sys/auth")
            .ok_or_else(|| bad("invalid auth mount path"))?;
        if suffix.is_empty() || suffix == "/" {
            if !matches!(method, "GET" | "LIST") {
                return Err(err(405, "method not allowed"));
            }
            self.permission(principal, namespace, "sys/auth", "read", now)?;
            reject_unknown(body, &[])?;
            let entries = self
                .effective_auth_mounts(namespace)
                .into_iter()
                .map(|(name, mount)| (format!("{name}/"), mount.descriptor()))
                .collect();
            return Ok(response(Value::Object(entries), false));
        }
        let (mount, tune, route) = control_groups::auth_mount_route(path)?;
        if tune {
            return match method {
                "GET" => {
                    let actor = self.permission(principal, namespace, &route, "read", now)?;
                    self.authorize_request(actor, namespace, &route, "sudo", now)?;
                    reject_unknown(body, &[])?;
                    let entry = self
                        .effective_auth_mounts(namespace)
                        .get(mount)
                        .cloned()
                        .ok_or_else(|| err(404, "auth mount not found"))?;
                    let (default_ttl, max_ttl) =
                        self.auth_mount_lease_defaults(AuthScope { namespace, mount })?;
                    let mut data = json!({
                        "default_lease_ttl":default_ttl,
                        "description":entry.description,
                        "force_no_cache":false,
                        "max_lease_ttl":max_ttl,
                        "token_type":entry.token_type.unwrap_or_default().name(),
                        "revision":entry.revision,
                        "accessor":entry.accessor.as_deref().unwrap_or("")
                    });
                    if let Some(visibility) = entry.listing_visibility {
                        data["listing_visibility"] = json!(visibility.name());
                    }
                    if entry.kind == "userpass" {
                        data["user_lockout_disable"] = json!(entry.user_lockout_disable);
                        data["user_lockout_threshold"] = json!(entry.user_lockout_threshold);
                        data["user_lockout_duration"] = json!(entry.user_lockout_duration);
                        data["user_lockout_counter_reset_duration"] =
                            json!(entry.user_lockout_counter_reset_duration);
                    }
                    Ok(response(data, false))
                }
                "POST" | "PUT" => {
                    let actor = self.permission(principal, namespace, &route, "update", now)?;
                    self.authorize_request(actor, namespace, &route, "sudo", now)?;
                    reject_unknown(
                        body,
                        &[
                            "description",
                            "default_lease_ttl",
                            "max_lease_ttl",
                            "cas_revision",
                            "token_type",
                            "listing_visibility",
                            "user_lockout_disable",
                            "user_lockout_threshold",
                            "user_lockout_duration",
                            "user_lockout_counter_reset_duration",
                        ],
                    )?;
                    let mut entries = self.effective_auth_mounts(namespace);
                    let mut entry = entries
                        .get(mount)
                        .cloned()
                        .ok_or_else(|| err(404, "auth mount not found"))?;
                    require_auth_revision(optional_auth_revision(body)?, entry.revision)?;
                    let mut changed = false;
                    if let Some(value) = body.get("listing_visibility") {
                        let visibility =
                            crate::mount_listing_visibility::ListingVisibility::parse(value)
                                .map_err(bad)?;
                        changed |= entry.listing_visibility != visibility;
                        entry.listing_visibility = visibility;
                    }
                    if let Some(value) = body.get("token_type") {
                        if !matches!(entry.kind.as_str(), "userpass" | "approle" | "jwt" | "cert") {
                            return Err(bad(
                                "token_type tune requires a native userpass, AppRole, JWT or cert mount",
                            ));
                        }
                        let token_type = batch_issuance::MountTokenType::parse(value)?;
                        changed |= entry.token_type != Some(token_type);
                        entry.token_type = Some(token_type);
                    }
                    if let Some(description) = body.get("description") {
                        let description = description
                            .as_str()
                            .ok_or_else(|| bad("description must be a string"))?;
                        if description.len() > 512 || description.chars().any(char::is_control) {
                            return Err(bad("invalid auth mount description"));
                        }
                        if entry.description != description {
                            entry.description = description.into();
                            changed = true;
                        }
                    }
                    let default_lease_ttl =
                        duration(body, "default_lease_ttl", entry.default_lease_ttl)?;
                    let max_lease_ttl = duration(body, "max_lease_ttl", entry.max_lease_ttl)?;
                    if default_lease_ttl > MAX_TTL
                        || max_lease_ttl > MAX_TTL
                        || default_lease_ttl > 0
                            && max_lease_ttl > 0
                            && default_lease_ttl > max_lease_ttl
                    {
                        return Err(bad("invalid auth mount TTL limits"));
                    }
                    if entry.default_lease_ttl != default_lease_ttl {
                        entry.default_lease_ttl = default_lease_ttl;
                        changed = true;
                    }
                    if entry.max_lease_ttl != max_lease_ttl {
                        entry.max_lease_ttl = max_lease_ttl;
                        changed = true;
                    }
                    let has_lockout_fields = body.get("user_lockout_disable").is_some()
                        || body.get("user_lockout_threshold").is_some()
                        || body.get("user_lockout_duration").is_some()
                        || body.get("user_lockout_counter_reset_duration").is_some();
                    if has_lockout_fields && entry.kind != "userpass" {
                        return Err(bad("user lockout settings require a userpass auth mount"));
                    }
                    if entry.kind == "userpass" {
                        let disable =
                            boolean(body, "user_lockout_disable", entry.user_lockout_disable)?;
                        let threshold = optional_u64(body, "user_lockout_threshold")?
                            .map(|value| {
                                u32::try_from(value)
                                    .map_err(|_| bad("user lockout threshold is too large"))
                            })
                            .transpose()?
                            .unwrap_or(entry.user_lockout_threshold);
                        let lockout_duration =
                            duration(body, "user_lockout_duration", entry.user_lockout_duration)?;
                        let counter_reset = duration(
                            body,
                            "user_lockout_counter_reset_duration",
                            entry.user_lockout_counter_reset_duration,
                        )?;
                        if !(1..=MAX_USERPASS_LOCKOUT_THRESHOLD).contains(&threshold)
                            || lockout_duration == 0
                            || lockout_duration > MAX_TTL
                            || counter_reset == 0
                            || counter_reset > MAX_TTL
                        {
                            return Err(bad("invalid user lockout settings"));
                        }
                        if entry.user_lockout_disable != disable {
                            entry.user_lockout_disable = disable;
                            changed = true;
                        }
                        if entry.user_lockout_threshold != threshold {
                            entry.user_lockout_threshold = threshold;
                            changed = true;
                        }
                        if entry.user_lockout_duration != lockout_duration {
                            entry.user_lockout_duration = lockout_duration;
                            changed = true;
                        }
                        if entry.user_lockout_counter_reset_duration != counter_reset {
                            entry.user_lockout_counter_reset_duration = counter_reset;
                            changed = true;
                        }
                    }
                    if changed {
                        self.advance_native_remount_epochs(namespace, &[mount])?;
                        entry.revision = next_auth_revision(entry.revision)?;
                        entries.insert(mount.into(), entry);
                        self.auth_mounts.insert(namespace.into(), entries);
                    }
                    Ok(empty(changed))
                }
                _ => Err(err(405, "method not allowed")),
            };
        }
        match method {
            "GET" => {
                self.permission(principal, namespace, &route, "read", now)?;
                reject_unknown(body, &[])?;
                let entry = self
                    .effective_auth_mounts(namespace)
                    .get(mount)
                    .cloned()
                    .ok_or_else(|| err(404, "auth mount not found"))?;
                Ok(response(entry.descriptor(), false))
            }
            "POST" | "PUT" => {
                let actor = self.permission(principal, namespace, &route, "update", now)?;
                self.authorize_request(actor, namespace, &route, "sudo", now)?;
                reject_unknown(
                    body,
                    &["type", "description", "options", "config", "cas_revision"],
                )?;
                let visibility = if let Some(config) = body.get("config") {
                    reject_unknown(config, &["listing_visibility"])?;
                    config
                        .get("listing_visibility")
                        .map(crate::mount_listing_visibility::ListingVisibility::parse)
                        .transpose()
                        .map_err(bad)?
                } else {
                    None
                };
                let kind = body
                    .get("type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("auth mount type is required"))?;
                if !matches!(
                    kind,
                    "userpass"
                        | "approle"
                        | "jwt"
                        | "kubernetes"
                        | "oidc"
                        | "ldap"
                        | "radius"
                        | "kerberos"
                        | "plugin"
                        | "cert"
                ) {
                    return Err(err(501, "auth method type is not implemented"));
                }
                let description = body
                    .get("description")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| bad("description must be a string"))
                    })
                    .transpose()?
                    .unwrap_or("");
                if description.len() > 512 || description.chars().any(char::is_control) {
                    return Err(bad("invalid auth mount description"));
                }
                let options = mount_options::Options::parse(body)?;
                if options
                    .as_ref()
                    .is_some_and(mount_options::Options::has_version)
                {
                    return Err(bad(&format!(
                        "auth method \"{kind}\" does not allow setting a version"
                    )));
                }
                let mut entries = self.effective_auth_mounts(namespace);
                let existing = entries.get(mount).cloned();
                if mount == "token" || existing.as_ref().is_some_and(|old| old.kind != kind) {
                    return Err(bad("auth mount is already in use by another method"));
                }
                if entries.keys().any(|name| {
                    name != mount
                        && (name.starts_with(&format!("{mount}/"))
                            || mount.starts_with(&format!("{name}/")))
                }) {
                    return Err(bad("auth mount paths cannot overlap"));
                }
                match existing.as_ref() {
                    Some(old) => {
                        require_auth_revision(optional_auth_revision(body)?, old.revision)?
                    }
                    None => require_absent_auth_revision(optional_auth_revision(body)?)?,
                }
                let mut next = AuthMount::new(kind, description);
                next.options = options;
                next.listing_visibility = visibility.flatten();
                if let Some(old) = existing.as_ref() {
                    if visibility.is_none() {
                        next.listing_visibility = old.listing_visibility;
                    }
                    next.token_type = old.token_type;
                    next.userpass_name_mode = old.userpass_name_mode;
                    next.accessor = old.accessor.clone();
                    next.revision = old.revision;
                    next.user_lockout_disable = old.user_lockout_disable;
                    next.user_lockout_threshold = old.user_lockout_threshold;
                    next.user_lockout_duration = old.user_lockout_duration;
                    next.user_lockout_counter_reset_duration =
                        old.user_lockout_counter_reset_duration;
                    if body.get("options").is_none() {
                        next.options = old.options.clone();
                    }
                    if old.description != description
                        || old.options != next.options
                        || old.listing_visibility != next.listing_visibility
                    {
                        next.revision = next_auth_revision(old.revision)?;
                    }
                } else {
                    next.accessor = Some(random_id("auth_")?);
                    if kind == "userpass" {
                        next.userpass_name_mode =
                            Some(userpass_names::UserpassNameMode::AsciiLowerV1);
                    }
                }
                let mutated = existing.as_ref() != Some(&next);
                if existing.is_none() {
                    self.advance_approle_tidy_epochs(namespace, &[mount])?;
                }
                if mutated {
                    self.advance_native_remount_epochs(namespace, &[mount])?;
                }
                entries.insert(mount.into(), next);
                self.auth_mounts.insert(namespace.into(), entries);
                Ok(empty(mutated))
            }
            "DELETE" => {
                let actor = self.permission(principal, namespace, &route, "update", now)?;
                self.authorize_request(actor, namespace, &route, "sudo", now)?;
                reject_unknown(body, &["cas_revision"])?;
                if mount == "token" {
                    return Err(bad("the built-in token auth method cannot be disabled"));
                }
                let entries = self.effective_auth_mounts(namespace);
                let current = entries
                    .get(mount)
                    .cloned()
                    .ok_or_else(|| err(404, "auth mount not found"))?;
                require_auth_revision(optional_auth_revision(body)?, current.revision)?;
                if self.sdk_credential_mount_name_pending(namespace, mount) {
                    return Err(err(
                        409,
                        "SDK credential cleanup is required before auth mount retirement",
                    ));
                }
                self.remove_auth_mount_current(namespace, mount)?;
                Ok(empty(true))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    // The public route checks Principal, sudo, body, revision and pending
    // credentials first. The only cleanup caller supplies a selected durable
    // SDK job and verifies its terminal resources and exact SDK mount Binding.
    fn remove_auth_mount_current(&mut self, namespace: &str, mount: &str) -> Result<(), AuthError> {
        let mut entries = self.effective_auth_mounts(namespace);
        if !entries.contains_key(mount) || mount == "token" {
            return Err(err(503, "auth mount removal owner absent"));
        }
        self.advance_native_remount_epochs(namespace, &[mount])?;
        self.advance_approle_tidy_epochs(namespace, &[mount])?;
        entries.remove(mount);
        self.auth_mounts.insert(namespace.into(), entries);
        self.disable_auth_mount(AuthScope { namespace, mount });
        Ok(())
    }

    /// Login credentials, not an unrelated bearer header, authenticate these
    /// exact mounted endpoints. Never classify a route by an arbitrary `/login`
    /// suffix: mount kind, namespace, operation and suffix all bind this decision.
    pub(super) fn is_public_login(&self, namespace: &str, method: &str, path: &str) -> bool {
        if matches!(
            method,
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "LIST" | "SCAN"
        ) && let Some(public) = self.sdk_public_path(namespace, method, path)
        {
            return public;
        }
        if !matches!(method, "POST" | "PUT") {
            return false;
        }
        let Some(auth_path) = path.strip_prefix("auth/") else {
            return false;
        };
        self.effective_auth_mounts(namespace)
            .iter()
            .any(|(mount, entry)| {
                let Some(suffix) = auth_path.strip_prefix(&format!("{mount}/")) else {
                    return false;
                };
                match entry.kind.as_str() {
                    "userpass" | "ldap" => suffix.strip_prefix("login/").is_some_and(valid_name),
                    "approle" | "jwt" | "kubernetes" | "kerberos" => suffix == "login",
                    "radius" => {
                        suffix == "login" || suffix.strip_prefix("login/").is_some_and(valid_name)
                    }
                    "oidc" => matches!(suffix, "oidc/auth_url" | "oidc/callback"),
                    "cert" => suffix == "login",
                    "plugin" => suffix == "login",
                    _ => false,
                }
            })
    }

    /// Native workflow admission uses actual mounted public-login ownership.
    pub(crate) fn is_native_workflow_login(
        &self,
        namespace: &str,
        method: &str,
        path: &str,
    ) -> bool {
        if !self.is_public_login(namespace, method, path) {
            return false;
        }
        let Some(auth_path) = path.strip_prefix("auth/") else {
            return false;
        };
        self.effective_auth_mounts(namespace)
            .iter()
            .any(|(mount, entry)| {
                let Some(suffix) = auth_path.strip_prefix(&format!("{mount}/")) else {
                    return false;
                };
                match entry.kind.as_str() {
                    "userpass" => suffix.strip_prefix("login/").is_some_and(valid_name),
                    "approle" | "cert" => suffix == "login",
                    _ => false,
                }
            })
    }

    /// Returns None only for routes owned by another service subsystem.
    pub(super) fn handle(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_client_certificates(principal, namespace, method, path, body, now, None)
    }

    // The request fields stay separate here to keep the anonymous-login and
    // TLS peer boundary explicit; each is independently validated below.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_client_certificates(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_connection(
            principal,
            namespace,
            method,
            path,
            body,
            now,
            peer_certificates,
            None,
        )
    }

    // A trusted listener or authenticated HA frame supplies this IP. Anonymous
    // login must not infer it from a bearer principal or a client header.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_connection(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
        peer_certificates: Option<&[Vec<u8>]>,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_connection_observed(
            principal,
            namespace,
            method,
            path,
            body,
            AuthorityTime::Coarse(now),
            peer_certificates,
            origin_peer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_connection_observed(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        peer_certificates: Option<&[Vec<u8>]>,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_connection_clock(
            principal,
            namespace,
            method,
            path,
            body,
            time,
            None,
            peer_certificates,
            origin_peer,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_connection_clock(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        clock: Option<RequestClock>,
        peer_certificates: Option<&[Vec<u8>]>,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_connection_clock_for_cluster(
            principal,
            namespace,
            method,
            path,
            body,
            time,
            clock,
            peer_certificates,
            origin_peer,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_connection_clock_for_cluster(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        clock: Option<RequestClock>,
        peer_certificates: Option<&[Vec<u8>]>,
        origin_peer: Option<std::net::IpAddr>,
        cluster_id: Option<&str>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        self.handle_with_connection_clock_and_native_jwt_lifetime_for_cluster(
            principal,
            namespace,
            method,
            path,
            body,
            time,
            clock,
            peer_certificates,
            origin_peer,
            cluster_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_with_connection_clock_and_native_jwt_lifetime_for_cluster(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        clock: Option<RequestClock>,
        peer_certificates: Option<&[Vec<u8>]>,
        origin_peer: Option<std::net::IpAddr>,
        cluster_id: Option<&str>,
        native_jwt_lifetime: Option<&mut Option<crate::federated_auth::NativeJwtLifetime>>,
    ) -> Result<Option<AuthResponse>, AuthError> {
        if native_jwt_lifetime.as_deref().is_some_and(Option::is_some) {
            return Err(err(503, "native JWT output slot is not fresh"));
        }
        let time = self.token_api_observed_time(time);
        let clock = clock.map(|clock| self.token_api_request_clock(clock));
        let now = time.seconds();
        validate_namespace(namespace)?;
        validate_path(path, false)?;
        if path == "sys/quotas/config"
            || path == "sys/quotas/rate-limit"
            || path.starts_with("sys/quotas/rate-limit/")
        {
            return self
                .rate_limit_quota_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        if path == "sys/internal/ui/resultant-acl" {
            return self
                .ui_resultant_acl(principal, namespace, method, path, body, time)
                .map(Some);
        }
        if path.starts_with("sys/wrapping/") {
            return self
                .wrapping_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        if path == "cubbyhole" || path.starts_with("cubbyhole/") {
            return self
                .cubbyhole_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        if path == "sys/auth" || path.starts_with("sys/auth/") {
            return self
                .auth_mount_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        if let Some(auth_path) = path.strip_prefix("auth/") {
            let mounts = self.effective_auth_mounts(namespace);
            let (mount, entry, suffix) = mounts
                .iter()
                .find_map(|(mount, entry)| {
                    auth_path
                        .strip_prefix(&format!("{mount}/"))
                        .map(|suffix| (mount, entry, suffix))
                })
                .ok_or_else(|| err(404, "auth mount not found"))?;
            let scope = AuthScope { namespace, mount };
            let result = match entry.kind.as_str() {
                "token" if mount == "token" => self.token_route_with_clock(
                    principal,
                    namespace,
                    method,
                    path,
                    body,
                    time,
                    clock,
                    peer_certificates,
                ),
                "userpass" if suffix.starts_with("login/") => {
                    self.login_userpass(scope, method, &suffix[6..], body, time, origin_peer)
                }
                "ldap" if suffix.starts_with("login/") => {
                    self.login_ldap(scope, method, &suffix[6..], body, now)
                }
                "ldap"
                    if self.ldap_native_at(scope).is_some()
                        && (suffix == "users" || suffix.starts_with("users/")) =>
                {
                    self.ldap_native_user_route(principal, scope, method, path, body, now)
                }
                "userpass" | "ldap" if suffix == "users" || suffix.starts_with("users/") => {
                    self.user_route(principal, scope, method, path, body, now)
                }
                "ldap" if suffix == "groups" || suffix.starts_with("groups/") => {
                    self.ldap_group_route(principal, scope, method, path, body, now)
                }
                "approle" if suffix == "login" => {
                    self.login_approle(scope, method, body, now, origin_peer)
                }
                "approle" if suffix == "tidy/secret-id" => {
                    self.tidy_secret_ids(principal, scope, method, path, body, now)
                }
                "approle" if suffix == "role" || suffix.starts_with("role/") => {
                    self.role_route(principal, scope, method, path, body, now, cluster_id)
                }
                "jwt" => match native_jwt_lifetime {
                    Some(lifetime) => self.jwt_route_with_native_lifetime(
                        principal,
                        scope,
                        method,
                        path,
                        body,
                        now,
                        Some(lifetime),
                    ),
                    None => self.jwt_route(principal, scope, method, path, body, now),
                },
                "cert" => self.cert_route(
                    principal,
                    scope,
                    method,
                    suffix,
                    body,
                    time,
                    peer_certificates,
                ),
                "oidc" => self.oidc_route(principal, scope, method, suffix, body, now),
                "kubernetes" => self.kubernetes_route(principal, scope, method, suffix, body, now),
                "ldap" => self.ldap_route(principal, scope, method, suffix, body, now),
                "radius" if suffix == "config" => {
                    self.radius_route(principal, scope, method, body, now)
                }
                "radius" if suffix == "users" || suffix.starts_with("users/") => {
                    self.radius_native_user_route(principal, scope, method, path, body, now)
                }
                "radius" if suffix == "login" || suffix.starts_with("login/") => Err(err(
                    503,
                    "RADIUS login requires the Service online-auth dispatcher",
                )),
                "kerberos" if suffix == "config" => {
                    self.kerberos_route(principal, scope, method, body, now)
                }
                "kerberos" if suffix == "login" => Err(err(
                    503,
                    "Kerberos login requires the Service online-auth dispatcher",
                )),
                "plugin" if suffix == "config" => {
                    self.plugin_auth_route(principal, scope, method, body, now)
                }
                "plugin" if suffix == "login" => Err(err(
                    503,
                    "plugin login requires the Service external-effect dispatcher",
                )),
                _ => Err(err(404, "unsupported auth route")),
            };
            return result.map(Some);
        }
        if path == "sys/policies/password" || path.starts_with("sys/policies/password/") {
            return self
                .password_policy_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        if path == "sys/policies/acl"
            || path.starts_with("sys/policies/acl/")
            || path == "sys/policy"
            || path.starts_with("sys/policy/")
        {
            return self
                .policy_route(principal, namespace, method, path, body, now)
                .map(Some);
        }
        Ok(None)
    }

    pub(crate) fn has_plugin_auth_state(&self) -> bool {
        self.plugin_auth_mounts
            .values()
            .any(|mounts| !mounts.is_empty())
    }

    pub(crate) fn has_userpass_lockout_state(&self) -> bool {
        self.users.values().any(|users| {
            users.values().any(|user| {
                user.failed_login_count != 0
                    || user.failed_login_last_at != 0
                    || user.locked_until != 0
            })
        }) || self.mounted_users.values().any(|mounts| {
            mounts.values().any(|users| {
                users.values().any(|user| {
                    user.failed_login_count != 0
                        || user.failed_login_last_at != 0
                        || user.locked_until != 0
                })
            })
        }) || self.auth_mounts.values().any(|mounts| {
            mounts.values().any(|mount| {
                mount.kind == "userpass"
                    && (mount.user_lockout_disable != default_userpass_lockout_disable()
                        || mount.user_lockout_threshold != USERPASS_LOCKOUT_THRESHOLD
                        || mount.user_lockout_duration != USERPASS_LOCKOUT_DURATION
                        || mount.user_lockout_counter_reset_duration
                            != USERPASS_LOCKOUT_COUNTER_RESET)
            })
        })
    }

    pub(crate) fn validate_userpass_lockout_state(&self) -> Result<(), AuthError> {
        for namespace in self.known_namespaces() {
            for mount in self.effective_auth_mounts(&namespace).values() {
                if mount.kind != "userpass" {
                    continue;
                }
                if !(1..=MAX_USERPASS_LOCKOUT_THRESHOLD).contains(&mount.user_lockout_threshold)
                    || mount.user_lockout_duration == 0
                    || mount.user_lockout_duration > MAX_TTL
                    || mount.user_lockout_counter_reset_duration == 0
                    || mount.user_lockout_counter_reset_duration > MAX_TTL
                {
                    return Err(err(503, "invalid persisted userpass lockout settings"));
                }
            }
        }
        for users in self.users.values() {
            for user in users.values() {
                if (user.failed_login_count == 0) != (user.failed_login_last_at == 0)
                    || user.locked_until != 0 && user.failed_login_count == 0
                {
                    return Err(err(503, "invalid persisted userpass lockout state"));
                }
            }
        }
        for mounts in self.mounted_users.values() {
            for users in mounts.values() {
                for user in users.values() {
                    if (user.failed_login_count == 0) != (user.failed_login_last_at == 0)
                        || user.locked_until != 0 && user.failed_login_count == 0
                    {
                        return Err(err(503, "invalid persisted userpass lockout state"));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn has_radius_state(&self) -> bool {
        self.radius_mounts.values().any(|mounts| !mounts.is_empty())
    }

    pub(crate) fn validate_plugin_auth_state(&self) -> Result<(), AuthError> {
        for (namespace, mounts) in &self.plugin_auth_mounts {
            validate_namespace(namespace)?;
            let effective = self.effective_auth_mounts(namespace);
            for (mount, config) in mounts {
                if let Some(sdk) = &config.sdk {
                    sdk.validate_local(effective.get(mount))?;
                }
                if mount.is_empty()
                    || mount.len() > 256
                    || !mount.split('/').all(valid_name)
                    || !effective
                        .get(mount)
                        .is_some_and(|entry| entry.kind == "plugin")
                    || !valid_name(&config.plugin_id)
                    || config.policies.contains("root")
                    || config.policies.iter().any(|policy| !valid_name(policy))
                    || config.token_ttl > MAX_TTL
                    || config.token_max_ttl > MAX_TTL
                    || config.token_ttl > 0
                        && config.token_max_ttl > 0
                        && config.token_ttl > config.token_max_ttl
                {
                    return Err(err(503, "invalid persisted authentication plugin state"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn prepare_plugin_auth_login(
        &self,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<Option<PluginAuthLoginPlan>, AuthError> {
        if !matches!(method, "POST" | "PUT") {
            return Ok(None);
        }
        let Some(auth_path) = path.strip_prefix("auth/") else {
            return Ok(None);
        };
        let mounts = self.effective_auth_mounts(namespace);
        let Some((mount, entry, suffix)) = mounts.iter().find_map(|(mount, entry)| {
            auth_path
                .strip_prefix(&format!("{mount}/"))
                .map(|suffix| (mount, entry, suffix))
        }) else {
            return Ok(None);
        };
        if entry.kind != "plugin" || suffix != "login" {
            return Ok(None);
        }
        if body.as_object().is_none() {
            return Err(bad("plugin login requires a JSON object"));
        }
        let encoded =
            serde_json::to_vec(body).map_err(|_| bad("plugin login request encoding failed"))?;
        if encoded.len() > 256 * 1024 {
            return Err(err(413, "plugin login request exceeds bound"));
        }
        let config = self
            .plugin_auth_mounts
            .get(namespace)
            .and_then(|entries| entries.get(mount))
            .cloned()
            .ok_or_else(|| err(503, "plugin authentication is not configured"))?;
        Ok(Some(PluginAuthLoginPlan {
            namespace: namespace.into(),
            mount: mount.clone(),
            mount_revision: entry.clone(),
            config,
            now,
            started: std::time::Instant::now(),
        }))
    }

    pub(crate) fn validate_plugin_auth_login_binding(
        &self,
        plan: &PluginAuthLoginPlan,
    ) -> Result<(), AuthError> {
        let current = self
            .plugin_auth_mounts
            .get(&plan.namespace)
            .and_then(|entries| entries.get(&plan.mount))
            .ok_or_else(|| err(409, "plugin authentication configuration changed"))?;
        if !current.same_binding(&plan.config)
            || !self
                .effective_auth_mounts(&plan.namespace)
                .get(&plan.mount)
                .is_some_and(|entry| entry == &plan.mount_revision && entry.kind == "plugin")
        {
            return Err(err(409, "plugin authentication binding changed"));
        }
        if plan.config.policies.contains("root") {
            return Err(denied());
        }
        Ok(())
    }

    pub(crate) fn finish_plugin_auth_login(
        &mut self,
        plan: PluginAuthLoginPlan,
        alias: &str,
    ) -> Result<AuthResponse, AuthError> {
        if alias.is_empty() || alias.len() > 1024 || alias.chars().any(char::is_control) {
            return Err(denied());
        }
        self.validate_plugin_auth_login_binding(&plan)?;
        let now = plan.now();
        let scope = AuthScope {
            namespace: &plan.namespace,
            mount: &plan.mount,
        };
        let (token_ttl, token_max_ttl) =
            self.auth_mount_token_limits(scope, plan.config.token_ttl, plan.config.token_max_ttl)?;
        let alias_hash = hash(alias);
        let suffix = alias_hash.get(..16).unwrap_or(alias_hash.as_str());
        let mut token = login_token(
            &plan.namespace,
            plan.config.policies.clone(),
            token_ttl,
            token_max_ttl,
            plan.config.token_num_uses,
            format!("plugin-{suffix}"),
            now,
        )?;
        token.auth_mount = Some(plan.mount.clone());
        let (token_id, token, mut response) = Self::prepare_issue(token, now)?;
        response.login_identity = Some(LoginIdentity {
            token_api_alias: false,
            metadata: None,
            mount: plan.mount,
            alias: alias.into(),
        });
        self.store_token(token_id, token);
        Ok(response)
    }

    fn plugin_auth_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let path = format!("auth/{}/config", scope.mount);
        let capability = route_capability(method, false)?;
        let actor = self.permission(principal, scope.namespace, &path, capability, now)?;
        match method {
            "GET" => {
                reject_unknown(body, &[])?;
                let config = self
                    .plugin_auth_mounts
                    .get(scope.namespace)
                    .and_then(|entries| entries.get(scope.mount))
                    .ok_or_else(|| err(404, "plugin authentication is not configured"))?;
                Ok(response(
                    json!({
                        "plugin_id": config.plugin_id,
                        "policies": config.policies,
                        "token_policies": config.policies,
                        "token_ttl": config.token_ttl,
                        "token_max_ttl": config.token_max_ttl,
                        "token_num_uses": config.token_num_uses
                    }),
                    false,
                ))
            }
            "POST" | "PUT" => {
                self.authorize_request(actor, scope.namespace, &path, "sudo", now)?;
                reject_unknown(
                    body,
                    &[
                        "plugin_id",
                        "policies",
                        "token_policies",
                        "token_ttl",
                        "token_max_ttl",
                        "token_num_uses",
                    ],
                )?;
                reject_alias_pair(body, "policies", "token_policies")?;
                let plugin_id = string_field(body, "plugin_id")?;
                if !valid_name(plugin_id) {
                    return Err(bad("invalid plugin identifier"));
                }
                let policy_field = if body.get("token_policies").is_some() {
                    "token_policies"
                } else {
                    "policies"
                };
                let configured_policies = policies(body, policy_field, &BTreeSet::new(), true)?;
                if configured_policies.contains("root") {
                    return Err(bad("plugin authentication cannot grant root policy"));
                }
                let token_ttl = duration(body, "token_ttl", 0)?;
                let token_max_ttl = duration(body, "token_max_ttl", 0)?;
                let token_num_uses = number(body, "token_num_uses", 0)?;
                if token_ttl > MAX_TTL
                    || token_max_ttl > MAX_TTL
                    || token_ttl > 0 && token_max_ttl > 0 && token_ttl > token_max_ttl
                {
                    return Err(bad("invalid plugin authentication token TTL limits"));
                }
                let next = PluginAuthMount {
                    sdk: None,
                    plugin_id: plugin_id.into(),
                    policies: configured_policies,
                    token_ttl,
                    token_max_ttl,
                    token_num_uses,
                };
                let changed = self
                    .plugin_auth_mounts
                    .entry(scope.namespace.into())
                    .or_default()
                    .insert(scope.mount.into(), next.clone())
                    .as_ref()
                    != Some(&next);
                Ok(empty(changed))
            }
            "DELETE" => {
                self.authorize_request(actor, scope.namespace, &path, "sudo", now)?;
                reject_unknown(body, &[])?;
                let removed = self
                    .plugin_auth_mounts
                    .entry(scope.namespace.into())
                    .or_default()
                    .remove(scope.mount);
                if removed.is_some() {
                    Ok(empty(true))
                } else {
                    Err(err(404, "plugin authentication is not configured"))
                }
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    fn ldap_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        suffix: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let path = format!("auth/{}/{}", scope.mount, suffix);
        if suffix != "config" {
            return Err(err(404, "unsupported LDAP route"));
        }
        let actor = self.permission(
            principal,
            scope.namespace,
            &path,
            route_capability(method, false)?,
            now,
        )?;
        if suffix == "config" && self.ldap_native_config_request(scope, body)? {
            return self.ldap_native_config_route(principal, scope, method, body, now);
        }
        match method {
            "GET" => {
                reject_unknown(body, &[])?;
                let config = self
                    .ldap_mounts
                    .get(scope.namespace)
                    .and_then(|m| m.get(scope.mount))
                    .ok_or_else(|| err(404, "LDAP auth is not configured"))?;
                Ok(response(
                    json!({"url": config.url, "bind_dn": config.bind_dn,
                        "user_dn_template": config.user_dn_template, "starttls": config.starttls,
                        "group_dn": config.group_dn, "group_attr": config.group_attr(),
                        "group_name_attr": config.group_name_attr()}),
                    false,
                ))
            }
            "POST" | "PUT" => {
                self.authorize_request(actor, scope.namespace, &path, "sudo", now)?;
                reject_unknown(
                    body,
                    &[
                        "url",
                        "bind_dn",
                        "user_dn_template",
                        "starttls",
                        "group_dn",
                        "group_attr",
                        "group_name_attr",
                    ],
                )?;
                let url = string_field(body, "url")?;
                let authority = url
                    .strip_prefix("ldaps://")
                    .or_else(|| url.strip_prefix("ldap://"));
                if authority.is_none_or(|host| {
                    host.is_empty()
                        || host.starts_with('/')
                        || host
                            .chars()
                            .any(|c| matches!(c, '?' | '(' | ')' | '*' | '|'))
                }) || url.len() > 2048
                    || url.chars().any(char::is_control)
                {
                    return Err(bad("LDAP url must be ldap:// or ldaps:// with a host"));
                }
                let bind_dn = string_field(body, "bind_dn")?;
                let user_dn_template = string_field(body, "user_dn_template")?;
                if bind_dn.is_empty()
                    || bind_dn.len() > 1024
                    || bind_dn.chars().any(char::is_control)
                {
                    return Err(bad("invalid LDAP bind_dn"));
                }
                if user_dn_template.len() > 1024
                    || !user_dn_template.contains("{{username}}")
                    || user_dn_template.chars().any(char::is_control)
                {
                    return Err(bad(
                        "user_dn_template must contain {{username}} and no control characters",
                    ));
                }
                let starttls = boolean(body, "starttls", false)?;
                let group_dn = body
                    .get("group_dn")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| bad("group_dn must be a string"))
                    })
                    .transpose()?
                    .unwrap_or("");
                if group_dn.len() > 1024 || group_dn.chars().any(char::is_control) {
                    return Err(bad("invalid LDAP group_dn"));
                }
                let group_attr = body
                    .get("group_attr")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| bad("group_attr must be a string"))
                    })
                    .transpose()?
                    .unwrap_or("member");
                let group_name_attr = body
                    .get("group_name_attr")
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or_else(|| bad("group_name_attr must be a string"))
                    })
                    .transpose()?
                    .unwrap_or("cn");
                if !valid_ldap_attribute_name(group_attr)
                    || !valid_ldap_attribute_name(group_name_attr)
                {
                    return Err(bad("invalid LDAP group attribute name"));
                }
                let next = LdapMount {
                    url: url.into(),
                    bind_dn: bind_dn.into(),
                    user_dn_template: user_dn_template.into(),
                    starttls,
                    group_dn: group_dn.into(),
                    group_attr: if group_attr == "member" {
                        String::new()
                    } else {
                        group_attr.into()
                    },
                    group_name_attr: if group_name_attr == "cn" {
                        String::new()
                    } else {
                        group_name_attr.into()
                    },
                    native: None,
                };
                let changed = self
                    .ldap_mounts
                    .entry(scope.namespace.into())
                    .or_default()
                    .insert(scope.mount.into(), next.clone())
                    .as_ref()
                    != Some(&next);
                Ok(empty(changed))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    fn ldap_group_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        if self.ldap_native_at(scope).is_some() {
            return self.ldap_native_group_route(principal, scope, method, path, body, now);
        }
        let prefix = format!("auth/{}/groups", scope.mount);
        let name = path
            .strip_prefix(&prefix)
            .ok_or_else(|| bad("invalid LDAP group route"))?
            .trim_start_matches('/');
        let capability = route_capability(method, name.is_empty())?;
        let actor = self.permission(principal, scope.namespace, path, capability, now)?;
        if name.is_empty() {
            if capability != "list" {
                return Err(err(405, "method not allowed"));
            }
            reject_unknown(body, &[])?;
            let keys = self
                .ldap_groups_at(scope)
                .map(|groups| groups.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            return Ok(response(json!({"keys": keys}), false));
        }
        if !valid_name(name) {
            return Err(bad("invalid LDAP group name"));
        }
        match capability {
            "read" => {
                reject_unknown(body, &[])?;
                let mapped = self
                    .ldap_groups_at(scope)
                    .and_then(|groups| groups.get(name))
                    .cloned()
                    .ok_or_else(|| err(404, "LDAP group not found"))?;
                Ok(response(
                    json!({"policies": mapped, "token_policies": mapped}),
                    false,
                ))
            }
            "delete" => {
                reject_unknown(body, &[])?;
                self.authorize_request(actor, scope.namespace, path, "sudo", now)?;
                let removed = self.ldap_groups_at_mut(scope).remove(name);
                if removed.is_some() {
                    Ok(empty(true))
                } else {
                    Err(err(404, "LDAP group not found"))
                }
            }
            "update" => {
                self.authorize_request(actor, scope.namespace, path, "sudo", now)?;
                reject_unknown(body, &["policies", "token_policies"])?;
                reject_alias_pair(body, "policies", "token_policies")?;
                let current = self
                    .ldap_groups_at(scope)
                    .and_then(|groups| groups.get(name))
                    .cloned()
                    .unwrap_or_default();
                let field = if body.get("token_policies").is_some() {
                    "token_policies"
                } else {
                    "policies"
                };
                let mapped = policies(body, field, &current, false)?;
                self.validate_assignment(actor, &mapped)?;
                let changed = self
                    .ldap_groups_at_mut(scope)
                    .insert(name.into(), mapped.clone())
                    .as_ref()
                    != Some(&mapped);
                Ok(empty(changed))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare_ldap_login(
        &self,
        namespace: &str,
        mount: &str,
        name: &str,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<LdapLoginPlan, AuthError> {
        self.prepare_ldap_login_from(namespace, mount, name, method, body, now, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_ldap_login_from(
        &self,
        namespace: &str,
        mount: &str,
        name: &str,
        method: &str,
        body: &Value,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<LdapLoginPlan, AuthError> {
        if !matches!(method, "POST" | "PUT") {
            return Err(err(405, "method not allowed"));
        }
        validate_namespace(namespace)?;
        if !valid_name(name)
            || !self
                .effective_auth_mounts(namespace)
                .get(mount)
                .is_some_and(|entry| entry.kind == "ldap")
        {
            return Err(denied());
        }
        reject_unknown(body, &["password", "totp_code"])?;
        let password = string_field(body, "password")?;
        let scope = AuthScope { namespace, mount };
        let config = self
            .ldap_mounts
            .get(namespace)
            .and_then(|mounts| mounts.get(mount))
            .cloned()
            .ok_or_else(|| err(503, "LDAP auth is not configured"))?;
        if !config.url.starts_with("ldaps://") || config.starttls {
            return Err(err(
                503,
                "external LDAP login requires a host-enrolled LDAPS endpoint",
            ));
        }
        if config.native.is_some() {
            return self.prepare_native_ldap_login(scope, name, body, config, now, origin_peer);
        }
        if password.is_empty() || password.len() > 1024 || password.contains('\0') {
            return Err(denied());
        }
        let dn = config.user_dn_template.replace("{{username}}", name);
        if dn.is_empty() || dn.len() > 1024 || dn.bytes().any(|byte| byte == 0 || byte < 0x20) {
            return Err(bad("LDAP user DN is outside bounds"));
        }
        let totp_code = body
            .get("totp_code")
            .map(|value| {
                value
                    .as_str()
                    .filter(|value| value.len() <= 64 && !value.contains('\0'))
                    .map(|value| Zeroizing::new(value.to_owned()))
                    .ok_or_else(denied)
            })
            .transpose()?;
        // Policy/token mapping remains a local administrative object, but the
        // password verifier is deliberately not consulted for LDAP login.
        let _ = self.users_at(scope).and_then(|users| users.get(name));
        Ok(LdapLoginPlan {
            origin_peer,
            namespace: namespace.into(),
            mount: mount.into(),
            mount_revision: self
                .effective_auth_mounts(namespace)
                .get(mount)
                .cloned()
                .ok_or_else(denied)?,
            name: name.into(),
            dn,
            config,
            password: Zeroizing::new(password.to_owned()),
            totp_code,
            native_revision: None,
            now,
            started: std::time::Instant::now(),
        })
    }

    pub(crate) fn finish_ldap_login(
        &mut self,
        plan: LdapLoginPlan,
        observation: LdapLoginObservation,
    ) -> Result<AuthResponse, AuthError> {
        let scope = AuthScope {
            namespace: &plan.namespace,
            mount: &plan.mount,
        };
        if self.effective_auth_mounts(&plan.namespace).get(&plan.mount)
            != Some(&plan.mount_revision)
            || self
                .ldap_mounts
                .get(&plan.namespace)
                .and_then(|mounts| mounts.get(&plan.mount))
                != Some(&plan.config)
        {
            return Err(err(409, "LDAP configuration changed during bind"));
        }
        if plan.config.native.is_some() {
            return self.finish_native_ldap_login(plan, observation);
        }
        let mut user = self
            .users_at(scope)
            .and_then(|users| users.get(&plan.name))
            .cloned()
            .ok_or_else(denied)?;
        let now = plan.observed_now();
        let accepted_counter = match user.mfa.as_ref() {
            Some(enrollment) => Some(verify_totp(
                enrollment,
                plan.totp_code
                    .as_ref()
                    .map(|value| value.as_str())
                    .ok_or_else(denied)?,
                now,
            )?),
            None => {
                if plan.totp_code.is_some() {
                    return Err(bad("MFA is not configured for this LDAP user"));
                }
                None
            }
        };
        let (token_ttl, token_max_ttl) =
            self.auth_mount_token_limits(scope, user.token_ttl, user.token_max_ttl)?;
        let mut effective_policies = user.policies.clone();
        if let Some(mappings) = self.ldap_groups_at(scope) {
            for group in &observation.groups {
                if let Some(mapped) = mappings.get(group) {
                    effective_policies.extend(mapped.iter().cloned());
                }
            }
        }
        let mut token = login_token(
            &plan.namespace,
            effective_policies,
            token_ttl,
            token_max_ttl,
            user.token_num_uses,
            format!("ldap-{}", plan.name),
            now,
        )?;
        token.auth_mount = Some(plan.mount.clone());
        // Ordinary provider maxima are read live during renewal. Retain stored
        // caps on legacy tokens, but do not manufacture an explicit cap at login.
        token.max_expires_at = None;
        token.auth_provenance = Some(TokenAuthProvenance::Ldap {
            username: plan.name.clone(),
            credential: ProviderCredential::new(&plan.password),
        });
        let (token_id, token, mut response) = Self::prepare_issue(token, now)?;
        response.login_identity = Some(LoginIdentity {
            token_api_alias: false,
            metadata: None,
            mount: plan.mount.clone(),
            alias: plan.name.clone(),
        });
        response.external_groups = Some(identity::ExternalGroups {
            mount: plan.mount.clone(),
            alias: plan.name.clone(),
            names: observation.groups,
        });
        if let Some(counter) = accepted_counter {
            let enrollment = user
                .mfa
                .as_mut()
                .ok_or_else(|| err(500, "LDAP MFA enrollment disappeared during login"))?;
            enrollment.last_accepted_counter = Some(counter);
        }
        self.users_at_mut(scope).insert(plan.name, user);
        self.store_token(token_id, token);
        Ok(response)
    }

    fn radius_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let path = format!("auth/{}/config", scope.mount);
        let actor = self.permission(
            principal,
            scope.namespace,
            &path,
            route_capability(method, false)?,
            now,
        )?;
        if self.radius_native_config_request(scope, body)? {
            return self.radius_native_config_route(principal, scope, method, body, now);
        }
        match method {
            "GET" => {
                reject_unknown(body, &[])?;
                let config = self
                    .radius_mounts
                    .get(scope.namespace)
                    .and_then(|mounts| mounts.get(scope.mount))
                    .ok_or_else(|| err(404, "RADIUS authentication is not configured"))?;
                Ok(response(
                    json!({
                        "url": config.url,
                        "policies": config.policies,
                        "token_policies": config.policies,
                        "token_ttl": config.token_ttl,
                        "token_max_ttl": config.token_max_ttl,
                        "token_period": config.token_period,
                        "token_explicit_max_ttl": config.token_explicit_max_ttl,
                        "token_num_uses": config.token_num_uses
                    }),
                    false,
                ))
            }
            "POST" | "PUT" => {
                self.authorize_request(actor, scope.namespace, &path, "sudo", now)?;
                reject_unknown(
                    body,
                    &[
                        "url",
                        "policies",
                        "token_policies",
                        "token_ttl",
                        "token_max_ttl",
                        "token_period",
                        "token_explicit_max_ttl",
                        "token_num_uses",
                    ],
                )?;
                reject_alias_pair(body, "policies", "token_policies")?;
                let mut next = self
                    .radius_mounts
                    .get(scope.namespace)
                    .and_then(|mounts| mounts.get(scope.mount))
                    .cloned()
                    .unwrap_or(RadiusMount {
                        url: String::new(),
                        policies: BTreeSet::new(),
                        token_ttl: 0,
                        token_max_ttl: 0,
                        token_period: 0,
                        token_explicit_max_ttl: 0,
                        token_num_uses: 0,
                        native: None,
                    });
                if body.get("url").is_some() {
                    next.url = string_field(body, "url")?.into();
                }
                let target = crate::outbound::Target::parse(&next.url, "radius")
                    .map_err(|_| bad("RADIUS url must be radius://host:port"))?;
                if target.path != "/" {
                    return Err(bad("RADIUS url cannot contain a path"));
                }
                let policy_field = if body.get("token_policies").is_some() {
                    "token_policies"
                } else {
                    "policies"
                };
                if let Some(value) = body.get(policy_field) {
                    next.policies = if value.is_null() {
                        BTreeSet::new()
                    } else {
                        policies(body, policy_field, &next.policies, false)?
                    };
                }
                if next.policies.contains("root") || next.policies.len() > 128 {
                    return Err(bad("RADIUS authentication cannot grant root policy"));
                }
                for (field, target) in [
                    ("token_ttl", &mut next.token_ttl),
                    ("token_max_ttl", &mut next.token_max_ttl),
                    ("token_period", &mut next.token_period),
                    ("token_explicit_max_ttl", &mut next.token_explicit_max_ttl),
                ] {
                    if body.get(field).is_some_and(|v| !v.is_null()) {
                        *target = duration(body, field, *target)?;
                    }
                }
                if let Some(value) = body.get("token_num_uses") {
                    next.token_num_uses = if value.is_null() {
                        0
                    } else {
                        number(body, "token_num_uses", next.token_num_uses)?
                    };
                }
                if next.token_ttl > MAX_TTL
                    || next.token_max_ttl > MAX_TTL
                    || next.token_period > MAX_TTL
                    || next.token_explicit_max_ttl > MAX_TTL
                    || next.token_ttl > 0
                        && next.token_max_ttl > 0
                        && next.token_ttl > next.token_max_ttl
                {
                    return Err(bad("invalid RADIUS token TTL limits"));
                }
                let changed = self
                    .radius_mounts
                    .entry(scope.namespace.into())
                    .or_default()
                    .insert(scope.mount.into(), next.clone())
                    .as_ref()
                    != Some(&next);
                Ok(empty(changed))
            }
            "DELETE" => {
                self.authorize_request(actor, scope.namespace, &path, "sudo", now)?;
                reject_unknown(body, &[])?;
                let removed = self
                    .radius_mounts
                    .entry(scope.namespace.into())
                    .or_default()
                    .remove(scope.mount);
                if removed.is_some() {
                    Ok(empty(true))
                } else {
                    Err(err(404, "RADIUS authentication is not configured"))
                }
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    #[cfg(test)]
    pub(crate) fn prepare_radius_login(
        &self,
        namespace: &str,
        mount: &str,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<RadiusLoginPlan, AuthError> {
        self.prepare_radius_login_with_path(namespace, mount, None, method, body, now)
    }

    #[cfg(test)]
    pub(crate) fn prepare_radius_login_with_path(
        &self,
        namespace: &str,
        mount: &str,
        path_username: Option<&str>,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<RadiusLoginPlan, AuthError> {
        self.prepare_radius_login_from(namespace, mount, path_username, method, body, now, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_radius_login_from(
        &self,
        namespace: &str,
        mount: &str,
        path_username: Option<&str>,
        method: &str,
        body: &Value,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<RadiusLoginPlan, AuthError> {
        if !matches!(method, "POST" | "PUT") {
            return Err(err(405, "method not allowed"));
        }
        validate_namespace(namespace)?;
        let mount_revision = self
            .effective_auth_mounts(namespace)
            .get(mount)
            .filter(|entry| entry.kind == "radius")
            .cloned()
            .ok_or_else(denied)?;
        let config = self
            .radius_mounts
            .get(namespace)
            .and_then(|mounts| mounts.get(mount))
            .cloned()
            .ok_or_else(|| err(503, "RADIUS authentication is not configured"))?;
        if config.native.is_some() {
            return self.prepare_native_radius_login(
                AuthScope { namespace, mount },
                mount_revision,
                config,
                path_username,
                body,
                now,
                origin_peer,
            );
        }
        if path_username.is_some() {
            return Err(err(404, "unsupported legacy RADIUS login route"));
        }
        reject_unknown(body, &["username", "password"])?;
        let username = string_field(body, "username")?;
        if username.is_empty()
            || username.len() > 253
            || username.bytes().any(|byte| byte == 0 || byte < 0x20)
        {
            return Err(denied());
        }
        let password = string_field(body, "password")?;
        if password.is_empty() || password.len() > 128 || password.bytes().any(|byte| byte == 0) {
            return Err(denied());
        }
        Ok(RadiusLoginPlan {
            origin_peer,
            namespace: namespace.into(),
            mount: mount.into(),
            mount_revision,
            username: username.into(),
            password: Zeroizing::new(password.into()),
            config,
            native_revision: None,
            now,
            started: std::time::Instant::now(),
        })
    }

    pub(crate) fn finish_radius_login(
        &mut self,
        plan: RadiusLoginPlan,
        _observation: RadiusLoginObservation,
    ) -> Result<AuthResponse, AuthError> {
        let scope = AuthScope {
            namespace: &plan.namespace,
            mount: &plan.mount,
        };
        if self.effective_auth_mounts(&plan.namespace).get(&plan.mount)
            != Some(&plan.mount_revision)
            || self
                .radius_mounts
                .get(&plan.namespace)
                .and_then(|mounts| mounts.get(&plan.mount))
                != Some(&plan.config)
        {
            return Err(err(409, "RADIUS configuration changed during login"));
        }
        if plan.config.native.is_some() {
            return self.finish_native_radius_login(plan);
        }
        let now = plan.observed_now();
        let (token_ttl, token_max_ttl) =
            self.auth_mount_token_limits(scope, plan.config.token_ttl, plan.config.token_max_ttl)?;
        let explicit_max_expires_at = if plan.config.token_explicit_max_ttl == 0 {
            None
        } else {
            Some(checked_expiry(now, plan.config.token_explicit_max_ttl)?)
        };
        let expires_at = self.native_token_expiry(
            scope,
            NativeTokenLimits {
                ttl: plan.config.token_ttl,
                max_ttl: plan.config.token_max_ttl,
                period: plan.config.token_period,
            },
            now,
            explicit_max_expires_at,
            0,
            now,
        )?;
        let mut configured_policies = plan.config.policies.clone();
        configured_policies.insert("default".into());
        let mut token = login_token(
            &plan.namespace,
            configured_policies,
            token_ttl,
            token_max_ttl,
            plan.config.token_num_uses,
            format!("radius-{}", plan.username),
            now,
        )?;
        token.auth_mount = Some(plan.mount.clone());
        // Ordinary provider maxima are read live during renewal. Retain stored
        // caps on legacy tokens; capture only an explicitly configured cap at login.
        token.expires_at = Some(expires_at);
        token.max_expires_at = explicit_max_expires_at;
        token.period = plan.config.token_period;
        token.auth_provenance = Some(TokenAuthProvenance::Radius {
            username: plan.username.clone(),
            credential: ProviderCredential::new(plan.password.as_str()),
        });
        let (token_id, token, mut response) = Self::prepare_issue(token, now)?;
        response.login_identity = Some(LoginIdentity {
            token_api_alias: false,
            metadata: None,
            mount: plan.mount,
            alias: plan.username,
        });
        self.store_token(token_id, token);
        Ok(response)
    }

    fn login_ldap(
        &mut self,
        _scope: AuthScope<'_>,
        _method: &str,
        _name: &str,
        _body: &Value,
        _now: u64,
    ) -> Result<AuthResponse, AuthError> {
        Err(err(
            503,
            "LDAP login requires the Service online-auth dispatcher",
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn cert_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        suffix: &str,
        body: &Value,
        time: AuthorityTime,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<AuthResponse, AuthError> {
        let now = time.seconds();
        let AuthScope { namespace, mount } = scope;
        let route = format!("auth/{mount}/{suffix}");
        if suffix == "login" {
            if !matches!(method, "POST" | "PUT") {
                return Err(err(405, "method not allowed"));
            }
            let requested_role = match body.get("name") {
                None => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .filter(|name| valid_name(name))
                        .ok_or_else(|| bad("certificate role name must be a valid string"))?,
                ),
            };
            reject_unknown(body, &["name"])?;
            let presented =
                parse_presented_certificate(peer_certificates.ok_or_else(denied)?, time)?;
            let roles = self
                .cert_roles
                .get(namespace)
                .and_then(|mounts| mounts.get(mount))
                .ok_or_else(denied)?;
            // The leaf has already passed strict DER and request-time validity
            // checks. Derive metadata only from this presented certificate.
            let attributes = peer_certificates
                .and_then(|chain| chain.first())
                .and_then(|leaf| parse_certificate_attributes(leaf));
            let (role_name, role) = match requested_role {
                Some(name) => roles
                    .get(name)
                    .filter(|role| matches_cert_role(&presented, attributes.as_ref(), role))
                    .map(|role| (name, role))
                    .ok_or_else(denied)?,
                None => roles
                    .iter()
                    .find(|(_, role)| matches_cert_role(&presented, attributes.as_ref(), role))
                    .map(|(name, role)| (name.as_str(), role))
                    .ok_or_else(denied)?,
            };
            let explicit_max_expires_at = if role.token_explicit_max_ttl == 0 {
                None
            } else {
                Some(checked_expiry(now, role.token_explicit_max_ttl)?)
            };
            let expires_at = self.native_token_expiry(
                scope,
                native_token::NativeTokenLimits {
                    ttl: role.token_ttl,
                    max_ttl: role.token_max_ttl,
                    period: role.token_period,
                },
                now,
                explicit_max_expires_at,
                0,
                now,
            )?;
            let token_ttl = expires_at - now;
            let mut metadata = approle_metadata::Metadata::new(certificate_metadata(
                attributes.as_ref(),
                role_name,
                role,
            ));
            cert_metadata::validate(&metadata.0, role_name)?;
            let display_suffix = presented.sha256.get(..16).unwrap_or(&presented.sha256);
            if self.cert_uses_batch(scope, role) {
                let mut response = batch_issuance::PendingBatchGrant::response(
                    batch::BatchClaims {
                        namespace_binding: None,
                        token_role: None,
                        token_api_precision: None,
                        token_api_policy_names: false,
                        public_origin: None,
                        namespace: namespace.into(),
                        policies: role.policies.clone(),
                        metadata: metadata.take(),
                        display_name: format!("cert-{display_suffix}"),
                        path: format!("auth/{mount}/login"),
                        bound_cidrs: Vec::new(),
                        issued_at: now,
                        expires_at,
                        parent: None,
                        entity_id: None,
                    },
                    Some(mount.into()),
                );
                // A forced batch mount preserves the backend response's use
                // count, while the self-contained batch has no use counter.
                response.body["auth"]["num_uses"] = json!(role.token_num_uses);
                response.login_identity = Some(LoginIdentity {
                    token_api_alias: false,
                    metadata: None,
                    mount: mount.into(),
                    alias: certificate_identity_alias(attributes.as_ref(), role_name),
                });
                return Ok(response);
            }
            let mut token = login_token(
                namespace,
                role.policies.clone(),
                token_ttl,
                token_ttl,
                role.token_num_uses,
                format!("cert-{display_suffix}"),
                now,
            )?;
            token.auth_mount = Some(mount.into());
            token.auth_cert_role = Some(role_name.to_owned());
            token.auth_cert_sha256 = Some(presented.sha256.clone());
            // Only the issue-time explicit cap is frozen. Legacy Some caps are
            // left intact by renewal because their historical source is ambiguous.
            token.max_expires_at = explicit_max_expires_at;
            token.period = role.token_period;
            token.auth_provenance = Some(TokenAuthProvenance::Cert {
                issued_metadata: metadata.take(),
                issued_creation_ttl: Some(token_ttl),
            });
            let (token_id, token, mut response) = Self::prepare_issue(token, now)?;
            response.login_identity = Some(LoginIdentity {
                token_api_alias: false,
                metadata: None,
                mount: mount.into(),
                alias: certificate_identity_alias(attributes.as_ref(), role_name),
            });
            if let Some(metadata) = cert_metadata::snapshot(&token) {
                response.body["auth"]["metadata"] = json!(metadata);
            }
            self.store_token(token_id, token);
            return Ok(response);
        }
        let Some(name) = suffix.strip_prefix("certs/") else {
            if suffix == "certs" && matches!(method, "GET" | "LIST") {
                self.permission(principal, namespace, &route, "list", now)?;
                reject_unknown(body, &[])?;
                let keys = self
                    .cert_roles
                    .get(namespace)
                    .and_then(|mounts| mounts.get(mount))
                    .map(|roles| roles.keys().map(String::as_str).collect::<Vec<_>>())
                    .unwrap_or_default();
                return Ok(response(json!({"keys":keys}), false));
            }
            return Err(err(404, "unsupported certificate auth route"));
        };
        if !valid_name(name) {
            return Err(bad("invalid certificate role name"));
        }
        let role_path = format!("auth/{mount}/certs/{name}");
        match method {
            "GET" => {
                self.permission(principal, namespace, &role_path, "read", now)?;
                reject_unknown(body, &[])?;
                let Some(role) = self
                    .cert_roles
                    .get(namespace)
                    .and_then(|mounts| mounts.get(mount))
                    .and_then(|roles| roles.get(name))
                else {
                    return Ok(AuthResponse {
                        status: 404,
                        body: json!({}),
                        ..empty(false)
                    });
                };
                let mut data = json!({
                    "certificate_sha256": role.certificate_sha256,
                    "token_policies": role.policies,
                    "token_ttl": role.token_ttl,
                    "token_max_ttl": role.token_max_ttl,
                    "token_num_uses": role.token_num_uses,
                    "token_type": role.token_type.unwrap_or_default().name(),
                    "allowed_names": role.allowed_names,
                    "allowed_common_names": role.allowed_common_names,
                    "allowed_dns_sans": role.allowed_dns_sans,
                    "allowed_email_sans": role.allowed_email_sans,
                    "allowed_uri_sans": role.allowed_uri_sans,
                    "allowed_organizational_units": role.allowed_organizational_units,
                    "required_extensions": role.required_extensions,
                    "allowed_metadata_extensions": role.allowed_metadata_extensions,
                });
                cert_ttl::extend_read(&mut data, role);
                Ok(response(data, false))
            }
            "POST" | "PUT" => {
                let actor = self.permission(principal, namespace, &role_path, "update", now)?;
                self.authorize_request(actor, namespace, &role_path, "sudo", now)?;
                reject_unknown(
                    body,
                    &[
                        "certificate",
                        "certificate_sha256",
                        "token_policies",
                        "policies",
                        "token_ttl",
                        "token_max_ttl",
                        "token_period",
                        "token_explicit_max_ttl",
                        "ttl",
                        "max_ttl",
                        "period",
                        "lease",
                        "token_num_uses",
                        "token_type",
                        "allowed_names",
                        "allowed_common_names",
                        "allowed_dns_sans",
                        "allowed_email_sans",
                        "allowed_uri_sans",
                        "allowed_organizational_units",
                        "required_extensions",
                        "allowed_metadata_extensions",
                    ],
                )?;
                let previous = self
                    .cert_roles
                    .get(namespace)
                    .and_then(|mounts| mounts.get(mount))
                    .and_then(|roles| roles.get(name))
                    .cloned();
                let certificate_sha256 =
                    match (body.get("certificate"), body.get("certificate_sha256")) {
                        (Some(_), Some(_)) => {
                            return Err(bad(
                                "certificate and certificate_sha256 are mutually exclusive",
                            ));
                        }
                        (Some(value), None) => {
                            let pem = value
                                .as_str()
                                .ok_or_else(|| bad("certificate must be PEM text"))?;
                            let certificates =
                                rustls_pemfile::certs(&mut BufReader::new(pem.as_bytes()))
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(|_| bad("invalid certificate PEM"))?;
                            let der = certificates
                                .first()
                                .ok_or_else(|| bad("certificate is required"))?;
                            if certificates.len() != 1 {
                                return Err(bad(
                                    "certificate role accepts exactly one leaf certificate",
                                ));
                            }
                            certificate_sha256(der.as_ref())
                        }
                        (None, Some(value)) => normalized_certificate_sha256(
                            value
                                .as_str()
                                .ok_or_else(|| bad("certificate_sha256 must be a hex string"))?,
                        )
                        .ok_or_else(|| bad("certificate_sha256 must be 64 hex characters"))?,
                        (None, None) => previous
                            .as_ref()
                            .map(|role| role.certificate_sha256.clone())
                            .ok_or_else(|| bad("certificate or certificate_sha256 is required"))?,
                    };
                let mut policies = policies(
                    body,
                    if body.get("token_policies").is_some() {
                        "token_policies"
                    } else {
                        "policies"
                    },
                    &previous
                        .as_ref()
                        .map(|role| role.policies.clone())
                        .unwrap_or_else(|| BTreeSet::from(["default".into()])),
                    true,
                )?;
                self.validate_assignment(actor, &policies)?;
                policies.remove("root");
                let token_ttl = previous.as_ref().map_or(0, |role| role.token_ttl);
                let token_max_ttl = previous.as_ref().map_or(0, |role| role.token_max_ttl);
                let allowed_names = if body.get("allowed_names").is_some() {
                    bounded_string_list(
                        body,
                        "allowed_names",
                        MAX_CERT_ROLE_MATCH_VALUES,
                        MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                    )?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.allowed_names.clone())
                        .unwrap_or_default()
                };
                let allowed_common_names = if body.get("allowed_common_names").is_some() {
                    bounded_string_list(
                        body,
                        "allowed_common_names",
                        MAX_CERT_ROLE_MATCH_VALUES,
                        MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                    )?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.allowed_common_names.clone())
                        .unwrap_or_default()
                };
                let allowed_dns_sans = if body.get("allowed_dns_sans").is_some() {
                    bounded_string_list(
                        body,
                        "allowed_dns_sans",
                        MAX_CERT_ROLE_MATCH_VALUES,
                        MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                    )?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.allowed_dns_sans.clone())
                        .unwrap_or_default()
                };
                let allowed_email_sans = if body.get("allowed_email_sans").is_some() {
                    bounded_string_list(
                        body,
                        "allowed_email_sans",
                        MAX_CERT_ROLE_MATCH_VALUES,
                        MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                    )?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.allowed_email_sans.clone())
                        .unwrap_or_default()
                };
                let allowed_uri_sans = if body.get("allowed_uri_sans").is_some() {
                    bounded_string_list(
                        body,
                        "allowed_uri_sans",
                        MAX_CERT_ROLE_MATCH_VALUES,
                        MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                    )?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.allowed_uri_sans.clone())
                        .unwrap_or_default()
                };
                let allowed_organizational_units =
                    if body.get("allowed_organizational_units").is_some() {
                        bounded_string_list(
                            body,
                            "allowed_organizational_units",
                            MAX_CERT_ROLE_MATCH_VALUES,
                            MAX_CERT_ROLE_MATCH_VALUE_BYTES,
                        )?
                    } else {
                        previous
                            .as_ref()
                            .map(|role| role.allowed_organizational_units.clone())
                            .unwrap_or_default()
                    };
                let required_extensions = if body.get("required_extensions").is_some() {
                    certificate_extension_requirements(body, "required_extensions")?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.required_extensions.clone())
                        .unwrap_or_default()
                };
                let allowed_metadata_extensions =
                    if body.get("allowed_metadata_extensions").is_some() {
                        certificate_metadata_extensions(body, "allowed_metadata_extensions")?
                    } else {
                        previous
                            .as_ref()
                            .map(|role| role.allowed_metadata_extensions.clone())
                            .unwrap_or_default()
                    };
                let mut role = CertRole {
                    certificate_sha256,
                    token_type: body
                        .get("token_type")
                        .map(batch_issuance::UserTokenType::parse)
                        .transpose()?
                        .or_else(|| previous.as_ref().and_then(|role| role.token_type)),
                    allowed_names,
                    allowed_common_names,
                    allowed_dns_sans,
                    allowed_email_sans,
                    allowed_uri_sans,
                    allowed_organizational_units,
                    required_extensions,
                    allowed_metadata_extensions,
                    policies,
                    token_ttl,
                    token_max_ttl,
                    token_period: previous.as_ref().map_or(0, |role| role.token_period),
                    token_explicit_max_ttl: previous
                        .as_ref()
                        .map_or(0, |role| role.token_explicit_max_ttl),
                    legacy_ttl: previous.as_ref().map_or(0, |role| role.legacy_ttl),
                    legacy_max_ttl: previous.as_ref().map_or(0, |role| role.legacy_max_ttl),
                    legacy_period: previous.as_ref().map_or(0, |role| role.legacy_period),
                    token_num_uses: approle_renewal::role_count(
                        body,
                        "token_num_uses",
                        previous.as_ref().map_or(0, |role| role.token_num_uses),
                    )?,
                };
                cert_ttl::apply(&mut role, body)?;
                let (mount_default, mount_max) = self.auth_mount_lease_defaults(scope)?;
                let response = cert_ttl::write_response(&role, mount_default, mount_max);
                self.cert_roles
                    .entry(namespace.into())
                    .or_default()
                    .entry(mount.into())
                    .or_default()
                    .insert(name.into(), role);
                Ok(response)
            }
            "DELETE" => {
                let actor = self.permission(principal, namespace, &role_path, "delete", now)?;
                self.authorize_request(actor, namespace, &role_path, "sudo", now)?;
                reject_unknown(body, &[])?;
                let removed = self
                    .cert_roles
                    .get_mut(namespace)
                    .and_then(|mounts| mounts.get_mut(mount))
                    .and_then(|roles| roles.remove(name))
                    .is_some();
                if !removed {
                    return Err(err(404, "certificate role not found"));
                }
                Ok(empty(true))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    fn jwt_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        self.jwt_route_with_native_lifetime(principal, scope, method, path, body, now, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn jwt_route_with_native_lifetime(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
        native_lifetime: Option<&mut Option<crate::federated_auth::NativeJwtLifetime>>,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        if path == format!("auth/{mount}/config") {
            return self.jwt_config_route(principal, scope, method, body, now);
        }
        if path == format!("auth/{mount}/login") {
            if !matches!(method, "POST" | "PUT") {
                return Err(err(405, "method not allowed"));
            }
            reject_unknown(body, &["role", "jwt"])?;
            let role_name = string_field(body, "role")?;
            if !valid_name(role_name) {
                return Err(bad("invalid JWT role name"));
            }
            let jwt = string_field(body, "jwt")?;
            let config = self
                .jwt_at(scope)
                .and_then(|state| state.config.as_ref())
                .cloned()
                .ok_or_else(|| err(503, "JWT auth is not configured"))?;
            let role = self
                .jwt_at(scope)
                .map(|state| &state.roles)
                .and_then(|roles| roles.get(role_name))
                .cloned()
                .ok_or_else(|| bad("JWT role not found"))?;
            let mut verification_config = config.clone();
            if verification_config.audiences.is_empty() {
                verification_config.audiences = role.bound_audiences.clone();
            }
            let verifier = verification_config.verifier()?;
            let time_policy = jwt_login::native_time_policy(&config, &role);
            let user_claim = role.user_claim.as_deref().unwrap_or("sub");
            let (verified, lifetime) = if native_lifetime.is_some() {
                verifier
                    .verify_native_with_user_claim_and_lifetime(
                        jwt,
                        now,
                        time_policy,
                        role.bound_claims.as_ref(),
                        user_claim,
                    )
                    .map(|(identity, lifetime)| (identity, Some(lifetime)))
            } else {
                verifier
                    .verify_native_with_user_claim(
                        jwt,
                        now,
                        time_policy,
                        role.bound_claims.as_ref(),
                        user_claim,
                    )
                    .map(|identity| (identity, None))
            }
            .map_err(|_| bad("JWT signature or claims validation failed"))?;
            let claimed_namespace = verified.namespace.as_deref().unwrap_or("");
            if claimed_namespace != namespace
                || !role.bound_groups.is_subset(&verified.groups)
                || role
                    .bound_subject
                    .as_ref()
                    .is_some_and(|subject| subject != &verified.subject)
                || !role.bound_audiences.is_empty()
                    && role.bound_audiences.is_disjoint(&verified.audiences)
                || role.policies.contains("root")
            {
                return Err(bad("JWT role or namespace claims do not match"));
            }
            let explicit_max_expires_at = (role.token_explicit_max_ttl > 0)
                .then(|| checked_expiry(now, role.token_explicit_max_ttl))
                .transpose()?;
            let expires_at =
                self.jwt_token_expiry(scope, &role, now, explicit_max_expires_at, 0, now)?;
            let identity_key = hash(&format!("{}\0{}", verified.issuer, verified.subject));
            let identity = ExternalIdentity {
                issuer: verified.issuer.clone(),
                subject: verified.subject.clone(),
                namespace: namespace.into(),
                groups: verified.groups.clone(),
                last_seen: now,
            };
            let mut display_name = format!("{}-{}", mount.replace('/', "-"), verified.alias);
            if display_name.ends_with('-') {
                display_name.pop();
            }
            let issuance_warning = self.native_issuance_warning(
                scope,
                role.token_ttl,
                role.token_period,
                expires_at - now,
            )?;
            let metadata = BTreeMap::from([("role".into(), role_name.to_owned())]);
            // Role configuration and issued-token defaults are separate. The
            // existing root-policy rejection above applies to both branches.
            let issued_policies = jwt_policies::issued_policies(&role);
            let mut response = if self.jwt_uses_batch(scope, &role) {
                batch_issuance::PendingBatchGrant::response(
                    batch::BatchClaims {
                        namespace_binding: None,
                        token_role: None,
                        token_api_precision: None,
                        token_api_policy_names: false,
                        public_origin: None,
                        namespace: namespace.into(),
                        policies: issued_policies.clone(),
                        metadata: metadata.clone(),
                        display_name,
                        path: format!("auth/{mount}/login"),
                        bound_cidrs: Vec::new(),
                        issued_at: now,
                        expires_at,
                        parent: None,
                        entity_id: None,
                    },
                    Some(mount.into()),
                )
            } else {
                let token = Token {
                    token_api_precision: None,
                    public_origin: None,
                    issue_stamp: None,
                    token_api_lease_ttl: None,
                    token_role: None,
                    bound_cidrs: Vec::new(),
                    wrapping: None,
                    raw_wrapped_reply_custody: None,
                    entity_id: None,
                    cubbyhole: cubbyhole::TokenCubbyhole::default(),
                    accessor: random_id("a.")?,
                    namespace: namespace.into(),
                    policies: issued_policies,
                    root: false,
                    parent: None,
                    created_at: now,
                    expires_at: Some(expires_at),
                    max_expires_at: explicit_max_expires_at,
                    period: role.token_period,
                    renewable: true,
                    uses_remaining: unlimited_zero(role.token_num_uses),
                    display_name,
                    auth_mount: Some(mount.into()),
                    auth_origin_known: true,
                    auth_cert_role: None,
                    auth_cert_sha256: None,
                    auth_provenance: Some(TokenAuthProvenance::Jwt {
                        role_name: role_name.into(),
                    }),
                };
                self.issue(token, now)?
            };
            response.body["auth"]["metadata"] = json!(metadata);
            if let Some(warning) = issuance_warning {
                response.body["warnings"] = json!([warning]);
            }
            response.login_identity = Some(LoginIdentity {
                token_api_alias: false,
                metadata: Some(metadata),
                mount: mount.into(),
                alias: verified.alias,
            });
            self.retire_jwt_login_replay(scope);
            self.jwt_at_mut(scope)
                .identities
                .insert(identity_key, identity);
            if let Some(output) = native_lifetime {
                *output = lifetime;
            }
            return Ok(response);
        }
        if path == format!("auth/{mount}/role") {
            if method == "GET" {
                self.permission(principal, namespace, path, "read", now)?;
                return Err(err(405, "unsupported operation"));
            }
            if method != "LIST" {
                return Err(err(405, "method not allowed"));
            }
            self.permission(principal, namespace, path, "list", now)?;
            reject_unknown(body, &[])?;
            let keys: Vec<&str> = self
                .jwt_at(scope)
                .map(|state| &state.roles)
                .map(|roles| roles.keys().map(String::as_str).collect())
                .unwrap_or_default();
            return Ok(response(json!({"keys": keys}), false));
        }
        if let Some(name) = path.strip_prefix(&format!("auth/{mount}/role/")) {
            if !valid_name(name) {
                return Err(bad("invalid JWT role name"));
            }
            return self.jwt_role_route(principal, scope, method, name, body, now);
        }
        Err(err(404, "JWT auth path is not implemented"))
    }

    fn jwt_config_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let path = format!("auth/{mount}/config");
        let path = path.as_str();
        match method {
            "GET" => {
                self.permission(principal, namespace, path, "read", now)?;
                reject_unknown(body, &[])?;
                let config = self
                    .jwt_at(scope)
                    .and_then(|state| state.config.as_ref())
                    .ok_or_else(|| err(404, "JWT auth is not configured"))?;
                let keys: Vec<Value> = config
                    .keys
                    .iter()
                    .map(|(kid, key)| json!({"kid": kid, "algorithm": key.algorithm}))
                    .collect();
                Ok(response(
                    json!({
                        "jwks_url": config.remote.as_ref().and_then(|s| s.jwks_url.as_deref()),
                        "jwks_ca_pem": config.remote.as_ref().map_or("", |s| s.ca_pem(true)),
                        "oidc_discovery_ca_pem": config.remote.as_ref().map_or("", |s| s.ca_pem(false)),
                        "oidc_discovery_url": config.remote.as_ref().and_then(|s| s.oidc_discovery_url.as_deref()),
                        "issuer": config.issuer,
                        // OpenBao clients use `bound_issuer` for the same
                        // trust field. Keep both spellings on readback so a
                        // config written through either alias round-trips.
                        "bound_issuer": config.issuer,
                        "jwt_supported_algs": config.jwt_supported_algs,
                        "audiences": config.audiences,
                        "required_namespace": config.required_namespace,
                        "clock_skew_seconds": config.clock_skew_seconds,
                        "maximum_token_lifetime_seconds": config.maximum_token_lifetime_seconds,
                        "keys": keys,
                        "jwt_validation_pubkeys": config.jwt_validation_pubkeys.as_deref().unwrap_or(&[])
                    }),
                    false,
                ))
            }
            "POST" | "PUT" => {
                let config = self.parse_jwt_config(principal, scope, body, now)?;
                let mutated =
                    self.jwt_at(scope).and_then(|state| state.config.as_ref()) != Some(&config);
                self.jwt_at_mut(scope).config = Some(config);
                Ok(empty(mutated))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    fn parse_jwt_config(
        &self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        body: &Value,
        now: u64,
    ) -> Result<JwtConfig, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let path = format!("auth/{mount}/config");
        let path = path.as_str();
        self.permission(principal, namespace, path, "update", now)?;
        reject_unknown(
            body,
            &[
                "issuer",
                "audiences",
                "required_namespace",
                "clock_skew_seconds",
                "maximum_token_lifetime_seconds",
                "keys",
                "jwks",
                "jwt_validation_pubkeys",
                "jwks_url",
                "jwks_ca_pem",
                "oidc_discovery_ca_pem",
                "oidc_discovery_url",
                "bound_issuer",
                "jwt_supported_algs",
            ],
        )?;
        reject_alias_pair(body, "issuer", "bound_issuer")?;
        let issuer = string_field(
            body,
            if body.get("issuer").is_some() {
                "issuer"
            } else {
                "bound_issuer"
            },
        )?
        .to_owned();
        let audiences = claim_values(body, "audiences")?;
        let required_namespace = body
            .get("required_namespace")
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| bad("required_namespace must be a string"))
            })
            .transpose()?
            .map(str::to_owned);
        if required_namespace
            .as_deref()
            .is_some_and(|value| value != namespace)
        {
            return Err(bad(
                "required_namespace must equal the configured auth namespace",
            ));
        }
        let clock_skew_seconds = body
            .get("clock_skew_seconds")
            .map(|_| number(body, "clock_skew_seconds", 0))
            .transpose()?;
        let maximum_token_lifetime_seconds = body
            .get("maximum_token_lifetime_seconds")
            .map(|_| number(body, "maximum_token_lifetime_seconds", 0))
            .transpose()?;
        if ["keys", "jwks", "jwt_validation_pubkeys"]
            .iter()
            .filter(|field| body.get(**field).is_some())
            .count()
            > 1
        {
            return Err(bad("exactly one local JWT key source is required"));
        }
        let jwt_supported_algs = if body.get("jwt_supported_algs").is_some() {
            let values = claim_values(body, "jwt_supported_algs")?;
            if values.is_empty()
                || values
                    .iter()
                    .any(|v| !matches!(v.as_str(), "EdDSA" | "ES256" | "RS256"))
            {
                return Err(bad("unsupported JWT algorithm allowlist"));
            }
            Some(values)
        } else {
            None
        };
        let remote = RemoteJwtSource::parse(
            body,
            self.jwt_at(scope)
                .and_then(|state| state.config.as_ref())
                .and_then(|config| config.remote.as_ref()),
        )?;
        let pem_source = body
            .get("jwt_validation_pubkeys")
            .map(jwt_pem::parse)
            .transpose()?;
        let keys = if let Some((_, keys)) = &pem_source {
            keys.clone()
        } else if remote.is_some() {
            BTreeMap::new()
        } else if let Some(jwks) = body.get("jwks") {
            parse_jwks(jwks)?
        } else {
            let key_values = body
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| bad("JWT keys or jwks are required"))?;
            parse_legacy_jwt_keys(key_values)?
        };
        let config = JwtConfig {
            jwt_validation_pubkeys: pem_source.map(|(pems, _)| pems),
            remote,
            jwt_supported_algs,
            issuer,
            audiences,
            required_namespace,
            clock_skew_seconds,
            maximum_token_lifetime_seconds,
            keys,
        };
        if config.remote.is_none() && config.jwt_validation_pubkeys.is_none() {
            config.verifier()?;
        } else {
            let mut audiences = config.audiences.clone();
            if audiences.is_empty() {
                audiences.insert("configuration-shape-only".into());
            }
            TrustPolicy::new(
                config.issuer.clone(),
                audiences,
                config.required_namespace.clone().filter(|s| !s.is_empty()),
                config.clock_skew_seconds.unwrap_or(30),
                config.maximum_token_lifetime_seconds.unwrap_or(86400),
            )
            .map_err(|_| bad("invalid remote JWT trust policy"))?;
        }
        Ok(config)
    }

    // OpenBao's role existence check chooses Create or Update before dispatch.
    // The native owner captures this same source decision for later delivery.
    fn jwt_role_write_capability(&self, scope: AuthScope<'_>, name: &str) -> &'static str {
        if self
            .jwt_at(scope)
            .is_some_and(|state| state.roles.contains_key(name))
        {
            "update"
        } else {
            "create"
        }
    }

    fn jwt_role_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        name: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let path = format!("auth/{mount}/role/{name}");
        match method {
            "GET" => {
                self.permission(principal, namespace, &path, "read", now)?;
                reject_unknown(body, &[])?;
                let Some(role) = self
                    .jwt_at(scope)
                    .map(|state| &state.roles)
                    .and_then(|roles| roles.get(name))
                else {
                    return Ok(AuthResponse {
                        status: 404,
                        body: json!({"errors": []}),
                        ..empty(false)
                    });
                };
                Ok(response(
                    json!({
                        "role_type": "jwt",
                        "token_type": role.token_type.unwrap_or_default().name(),
                        "user_claim": role.user_claim.as_deref().unwrap_or("sub"),
                        "bound_claims_type": role.bound_claims.as_ref().map_or("string", |bounds| bounds.kind.as_str()),
                        "bound_claims": role.bound_claims.as_ref().map(|bounds| &bounds.claims),
                        "bound_groups": role.bound_groups,
                        "bound_subject": role.bound_subject,
                        "bound_audiences": role.bound_audiences,
                        "policies": role.policies,
                        "token_policies": role.policies,
                        "token_no_default_policy": role.token_no_default_policy.unwrap_or(false),
                        "token_ttl": role.token_ttl,
                        "token_max_ttl": role.token_max_ttl,
                        "token_period": role.token_period,
                        "token_explicit_max_ttl": role.token_explicit_max_ttl,
                        "clock_skew_leeway": role.clock_skew_leeway.unwrap_or(0),
                        "expiration_leeway": role.expiration_leeway.unwrap_or(0),
                        "not_before_leeway": role.not_before_leeway.unwrap_or(0),
                        "token_num_uses": role.token_num_uses
                    }),
                    false,
                ))
            }
            "POST" | "PUT" => {
                let capability = self.jwt_role_write_capability(scope, name);
                self.permission(principal, namespace, &path, capability, now)?;
                reject_unknown(
                    body,
                    &[
                        "role_type",
                        "user_claim",
                        "bound_claims_type",
                        "bound_claims",
                        "bound_groups",
                        "bound_subject",
                        "bound_audiences",
                        "policies",
                        "token_policies",
                        "token_no_default_policy",
                        "token_ttl",
                        "token_max_ttl",
                        "token_num_uses",
                        "token_type",
                        "token_period",
                        "token_explicit_max_ttl",
                        "clock_skew_leeway",
                        "expiration_leeway",
                        "not_before_leeway",
                    ],
                )?;
                if body
                    .get("role_type")
                    .is_some_and(|v| v.as_str() != Some("jwt"))
                {
                    return Err(err(501, "only role_type jwt is implemented"));
                }
                let previous = self
                    .jwt_at(scope)
                    .and_then(|state| state.roles.get(name))
                    .cloned();
                let user_claim = jwt_login::user_claim_update(body, previous.as_ref())?;
                let bound_claims = jwt_login::bound_claims_update(
                    body,
                    previous
                        .as_ref()
                        .and_then(|role| role.bound_claims.as_ref()),
                )?;
                let bound_groups = if body.get("bound_groups").is_some() {
                    claim_values(body, "bound_groups")?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.bound_groups.clone())
                        .unwrap_or_default()
                };
                let bound_audiences = if body.get("bound_audiences").is_some() {
                    claim_values(body, "bound_audiences")?
                } else {
                    previous
                        .as_ref()
                        .map(|role| role.bound_audiences.clone())
                        .unwrap_or_default()
                };
                let bound_subject = body
                    .get("bound_subject")
                    .map(|value| {
                        value
                            .as_str()
                            .filter(|value| {
                                !value.is_empty()
                                    && value.len() <= 1024
                                    && !value.chars().any(char::is_control)
                            })
                            .map(str::to_owned)
                            .ok_or_else(|| bad("invalid bound subject"))
                    })
                    .transpose()?
                    .or_else(|| {
                        previous
                            .as_ref()
                            .and_then(|role| role.bound_subject.clone())
                    });
                reject_alias_pair(body, "policies", "token_policies")?;
                let role_policies = policies(
                    body,
                    if body.get("token_policies").is_some() {
                        "token_policies"
                    } else {
                        "policies"
                    },
                    &previous
                        .as_ref()
                        .map(|role| role.policies.clone())
                        .unwrap_or_default(),
                    false,
                )?;
                // A JWT role defines a future login grant. Its path capability
                // does not require that grant to be a subset of the writer.
                let token_no_default_policy =
                    jwt_policies::configured_flag(body, previous.as_ref())?;
                let token_ttl = jwt_renewal::role_duration(
                    body,
                    "token_ttl",
                    previous.as_ref().map_or(0, |role| role.token_ttl),
                )?;
                let token_max_ttl = jwt_renewal::role_duration(
                    body,
                    "token_max_ttl",
                    previous.as_ref().map_or(0, |role| role.token_max_ttl),
                )?;
                let token_num_uses = number(
                    body,
                    "token_num_uses",
                    previous.as_ref().map_or(0, |role| role.token_num_uses),
                )?;
                let token_period = jwt_renewal::role_duration(
                    body,
                    "token_period",
                    previous.as_ref().map_or(0, |role| role.token_period),
                )?;
                let token_explicit_max_ttl = jwt_renewal::role_duration(
                    body,
                    "token_explicit_max_ttl",
                    previous
                        .as_ref()
                        .map_or(0, |role| role.token_explicit_max_ttl),
                )?;
                let clock_skew_leeway = jwt_login::role_leeway(
                    body,
                    "clock_skew_leeway",
                    previous.as_ref().and_then(|role| role.clock_skew_leeway),
                )?;
                let expiration_leeway = jwt_login::role_leeway(
                    body,
                    "expiration_leeway",
                    previous.as_ref().and_then(|role| role.expiration_leeway),
                )?;
                let not_before_leeway = jwt_login::role_leeway(
                    body,
                    "not_before_leeway",
                    previous.as_ref().and_then(|role| role.not_before_leeway),
                )?;
                if token_ttl > MAX_TTL
                    || token_max_ttl > 0 && token_max_ttl < token_ttl
                    || token_max_ttl > MAX_TTL
                    || token_period > MAX_TTL
                    || token_explicit_max_ttl > MAX_TTL
                {
                    return Err(bad("JWT role token TTL is outside bounds"));
                }
                let role = JwtRole {
                    user_claim,
                    token_type: body
                        .get("token_type")
                        .map(batch_issuance::UserTokenType::parse)
                        .transpose()?
                        .or_else(|| previous.as_ref().and_then(|role| role.token_type)),
                    bound_claims,
                    bound_groups,
                    bound_subject,
                    bound_audiences,
                    policies: role_policies,
                    token_no_default_policy,
                    token_ttl,
                    token_max_ttl,
                    token_num_uses,
                    token_period,
                    token_explicit_max_ttl,
                    clock_skew_leeway,
                    expiration_leeway,
                    not_before_leeway,
                };
                jwt_batch::validate_role_type(&role)?;
                let roles = &mut self.jwt_at_mut(scope).roles;
                let mutated = roles.get(name) != Some(&role);
                roles.insert(name.into(), role);
                Ok(empty(mutated))
            }
            "DELETE" => {
                self.permission(principal, namespace, &path, "delete", now)?;
                reject_unknown(body, &[])?;
                let removed = self
                    .jwt_mounts
                    .get_mut(namespace)
                    .and_then(|mounts| mounts.get_mut(mount))
                    .is_some_and(|state| state.roles.remove(name).is_some());
                Ok(empty(removed))
            }
            _ => Err(err(405, "method not allowed")),
        }
    }

    fn tidy_secret_ids(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        if !matches!(method, "POST" | "PUT") {
            return Err(err(405, "method not allowed"));
        }
        reject_unknown(body, &[])?;
        self.permission(principal, scope.namespace, path, "update", now)?;
        Ok(AuthResponse {
            status: 202,
            body: json!({
                "warnings": ["Tidy operation successfully started. Any information from the operation will be printed to OpenBao's server logs."]
            }),
            ..empty(false)
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    fn token_route(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<AuthResponse, AuthError> {
        self.token_route_observed(
            principal,
            namespace,
            method,
            path,
            body,
            AuthorityTime::Coarse(now),
            peer_certificates,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn token_route_observed(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<AuthResponse, AuthError> {
        self.token_route_with_clock(
            principal,
            namespace,
            method,
            path,
            body,
            time,
            None,
            peer_certificates,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn token_route_with_clock(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        clock: Option<RequestClock>,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<AuthResponse, AuthError> {
        let time = self.token_api_observed_time(time);
        let clock = clock.map(|clock| self.token_api_request_clock(clock));
        let operation = path
            .strip_prefix("auth/token/")
            .ok_or_else(|| bad("invalid token path"))?;
        if operation == "roles" || operation.starts_with("roles/") {
            return self.token_role_route_observed(principal, namespace, method, path, body, time);
        }
        let allowed_method = match operation {
            "lookup-self" => matches!(method, "GET" | "POST"),
            "lookup" => matches!(method, "GET" | "POST"),
            "lookup-accessor" => matches!(method, "POST" | "PUT"),
            "accessors" => matches!(method, "LIST" | "GET"),
            _ => matches!(method, "POST" | "PUT"),
        };
        // The fixed 2.7.1 accessor backend has only Update. Its unsupported
        // Read still passes the original actor ACL before backend dispatch.
        let unsupported_accessor_read = operation == "lookup-accessor" && method == "GET";
        if !allowed_method && !unsupported_accessor_read {
            return Err(err(405, "method not allowed"));
        }
        let capability = match operation {
            "lookup-self" | "lookup" => "read",
            "lookup-accessor" if unsupported_accessor_read => "read",
            "accessors" => "list",
            _ => "update",
        };
        let actor = self.permission_observed(principal, namespace, path, capability, time)?;
        // Actor ACL admission may reobserve the original Service clock. Carry
        // that actual observation into target resolution and public projections.
        let time = self.principal_token_api_time(actor, time)?;
        if unsupported_accessor_read {
            return Err(err(405, "unsupported operation"));
        }
        let now = time.seconds();
        match operation {
            "create" | "create-orphan" => {
                if time.exact().is_none() {
                    self.create_token(
                        actor,
                        namespace,
                        path,
                        body,
                        now,
                        operation == "create-orphan",
                    )
                } else {
                    self.create_token_observed(
                        actor,
                        namespace,
                        path,
                        body,
                        time,
                        clock,
                        operation == "create-orphan",
                    )
                }
            }
            operation if operation.starts_with("create/") => {
                if time.exact().is_none() {
                    self.create_token(actor, namespace, path, body, now, false)
                } else {
                    self.create_token_observed(actor, namespace, path, body, time, clock, false)
                }
            }
            "lookup-self" => {
                reject_unknown(body, &[])?;
                let token = self.check_principal_observed(actor, namespace, time)?;
                let time = self.principal_token_api_time(actor, time)?;
                Ok(response(token.info_observed(time)?, false))
            }
            "lookup" | "lookup-accessor" => {
                reject_unknown(
                    body,
                    if operation == "lookup" {
                        &["token"]
                    } else {
                        &["accessor"]
                    },
                )?;
                if operation == "lookup"
                    && body
                        .get("token")
                        .is_none_or(|value| value.is_null() || value.as_str() == Some(""))
                {
                    let token = self.check_principal_observed(actor, namespace, time)?;
                    let time = self.principal_token_api_time(actor, time)?;
                    return Ok(response(token.info_observed(time)?, false));
                }
                if operation == "lookup" {
                    let target = self
                        .inspect_raw_target_observed(string_field(body, "token")?, namespace, time)
                        .map_err(|error| {
                            if error.status == 403 {
                                err(403, "bad token")
                            } else {
                                error
                            }
                        })?;
                    let time = self.principal_token_api_time(actor, time)?;
                    return Ok(response(
                        target.view_observed(self, time)?.info_observed(time)?,
                        false,
                    ));
                }
                let id = self
                    .target_token_observed(namespace, body, true, time)
                    .map_err(lookup_accessor_target_error)?;
                let time = self.principal_token_api_time(actor, time)?;
                let token = self
                    .active_token_observed(&id, time, true)
                    .map_err(lookup_accessor_target_error)?;
                let time = self.principal_token_api_time(actor, time)?;
                // Projection cannot deliver a target that expired during its
                // preceding accessor resolution.
                self.active_token_observed(&id, time, true)
                    .map_err(lookup_accessor_target_error)?;
                Ok(response(token_info_observed(token, time)?, false))
            }
            "accessors" => {
                self.authorize_request_observed(actor, namespace, path, "sudo", time)?;
                let time = self.principal_token_api_time(actor, time)?;
                let keys: Vec<&str> = self
                    .tokens
                    .values()
                    .filter(|t| {
                        t.namespace == namespace
                            && time.service_live(t.token_api_precision.as_ref(), t.expires_at)
                    })
                    .map(|t| t.accessor.as_str())
                    .collect();
                Ok(response(json!({"keys": keys}), false))
            }
            "tidy" => {
                reject_unknown(body, &[])?;
                self.authorize_request_observed(actor, namespace, path, "sudo", time)?;
                if time.exact().is_none() && self.has_token_api_precision_state() {
                    return Err(err(
                        503,
                        "trusted precise clock required for token maintenance",
                    ));
                }
                let time = self.principal_token_api_time(actor, time)?;
                let stale: Vec<String> = self
                    .tokens
                    .iter()
                    .filter(|(id, token)| {
                        token.namespace == namespace
                            && self.active_token_observed(id, time, true).is_err()
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                let removed = stale.len();
                for mut id in stale {
                    if let Some((mut stored_id, _)) = self.tokens.remove_entry(&id) {
                        stored_id.zeroize();
                    }
                    id.zeroize();
                }
                Ok(response(json!({"removed_tokens": removed}), removed > 0))
            }
            "revoke-self" => {
                reject_unknown(body, &[])?;
                actor.require_service("batch tokens cannot be revoked")?;
                self.revoke(&actor.digest);
                Ok(empty(true))
            }
            "revoke-orphan" => {
                reject_unknown(body, &["token"])?;
                let raw = string_field(body, "token")?;
                if raw.is_empty() {
                    return Err(bad("missing token"));
                }
                if self
                    .authorize_request_observed(actor, namespace, path, "sudo", time)
                    .is_err()
                {
                    return Err(bad("root or sudo privileges required to revoke and orphan"));
                }
                let target = self
                    .inspect_raw_target_observed(raw, namespace, time)
                    .map_err(|error| {
                        if error.status == 403 {
                            bad("token to revoke not found")
                        } else {
                            error
                        }
                    })?;
                match &target {
                    batch_principal::InspectionCredential::Batch(_) => {
                        Err(bad("batch tokens cannot be revoked"))
                    }
                    batch_principal::InspectionCredential::Service(id) => {
                        self.revoke_orphan(id)?;
                        Ok(empty(true))
                    }
                }
            }
            "revoke" | "revoke-accessor" => {
                reject_unknown(
                    body,
                    if operation == "revoke" {
                        &["token"]
                    } else {
                        &["accessor"]
                    },
                )?;
                if operation == "revoke" {
                    let raw = string_field(body, "token")?;
                    if raw.starts_with("hvb.") {
                        self.inspect_raw_target_observed(raw, namespace, time)?;
                        return Err(bad("batch tokens cannot be revoked"));
                    }
                }
                let id = self.target_token_observed(
                    namespace,
                    body,
                    operation.ends_with("accessor"),
                    time,
                )?;
                self.revoke(&id);
                Ok(empty(true))
            }
            "renew-self" | "renew" | "renew-accessor" => {
                let id = if operation == "renew-self" {
                    reject_unknown(body, &["increment"])?;
                    actor.require_service("batch tokens cannot be renewed")?;
                    actor.digest.clone()
                } else {
                    reject_unknown(
                        body,
                        if operation == "renew" {
                            &["token", "increment"]
                        } else {
                            &["accessor", "increment"]
                        },
                    )?;
                    self.target_token_observed(
                        namespace,
                        body,
                        operation.ends_with("accessor"),
                        time,
                    )?
                };
                // Target classification runs only after the actor's path ACL.
                // An exhausted issued Token API handle is no longer renewable,
                // even when this operation consumed its own admitted final use.
                // That restriction is independent of a real wall-time expiry.
                // An owned precise deadline is never classified from its ceil
                // projection; absent, revoked, foreign and ancestor-only failures
                // keep the closed target resolution behavior.
                if self.tokens.get(&id).is_some_and(|token| {
                    token.namespace == namespace
                        && matches!(
                            token.auth_provenance,
                            Some(TokenAuthProvenance::TokenApi { .. })
                        )
                        && (token.uses_remaining == Some(0)
                            || match token.token_api_precision.as_ref() {
                                Some(lease) => time.exact().is_some_and(|now| {
                                    lease.expires_at.is_some_and(|end| end < now)
                                }),
                                None => token.expires_at.is_some_and(|end| end <= time.seconds()),
                            })
                }) {
                    return Err(bad("token not found"));
                }
                let time = self.principal_token_api_time(actor, time)?;
                let now = time.seconds();
                self.active_token_observed(&id, time, false)?;
                self.require_offline_renewal_origin(&id)?;
                if let Some(response) =
                    self.renew_userpass_token(namespace, &id, operation, body, now)?
                {
                    return Ok(response);
                }
                if let Some(response) = self.renew_jwt_token(namespace, &id, body, now)? {
                    return Ok(response);
                }
                if let Some(response) = self.renew_approle_token(namespace, &id, body, now)? {
                    return Ok(response);
                }
                if let Some(response) = self.renew_kubernetes_token(namespace, &id, body, now)? {
                    return Ok(response);
                }
                if let Some(response) = self.renew_oidc_token(namespace, &id, body, now)? {
                    return Ok(response);
                }
                if let Some(clock) = clock
                    && let Some(response) = self
                        .renew_precise_token_api_token(actor, namespace, path, &id, body, clock)?
                {
                    return Ok(response);
                }
                if let Some(response) = self.renew_token_api_token(namespace, &id, body, now)? {
                    return Ok(response);
                }
                if let Some(response) =
                    self.renew_cert_token(namespace, &id, body, time, peer_certificates)?
                {
                    return Ok(response);
                }
                let increment = duration(body, "increment", LEGACY_DEFAULT_TTL)?;
                let token = self.tokens.get_mut(&id).ok_or_else(denied)?;
                if !token.renewable {
                    return Err(bad("token is not renewable"));
                }
                let ttl = if token.period > 0 {
                    token.period
                } else if increment == 0 {
                    LEGACY_DEFAULT_TTL
                } else {
                    increment.min(MAX_TTL)
                };
                if ttl == 0 {
                    return Err(denied());
                }
                let proposed = checked_expiry(now, ttl)?;
                let expires_at = token
                    .max_expires_at
                    .map(|max| proposed.min(max))
                    .unwrap_or(proposed);
                if expires_at <= now {
                    return Err(denied());
                }
                token.expires_at = Some(expires_at);
                Ok(AuthResponse {
                    unwrapped_json: None,
                    approle_secret_consumption: None,
                    pending_batch: None,
                    pending_service: None,
                    login_identity: None,
                    external_groups: None,
                    status: 200,
                    mutated: true,
                    body: json!({"auth": {
                        "accessor": token.accessor, "policies": token.policies, "token_policies": token.policies,
                        "entity_id": token.entity_id.as_deref().unwrap_or(""),
                        "lease_duration": expires_at - now, "renewable": true, "token_type": "service"
                    }}),
                })
            }
            _ => Err(err(404, "unsupported token operation")),
        }
    }

    fn target_token_observed(
        &self,
        namespace: &str,
        body: &Value,
        accessor: bool,
        time: AuthorityTime,
    ) -> Result<String, AuthError> {
        let id = if accessor {
            let wanted = string_field(body, "accessor")?;
            if wanted.is_empty() {
                return Err(bad("missing accessor"));
            }
            self.tokens
                .iter()
                .find(|(_, t)| t.namespace == namespace && t.accessor == wanted)
                .map(|(id, _)| id.clone())
                .ok_or_else(denied)?
        } else {
            let raw = string_field(body, "token")?;
            if raw.starts_with("hvb.") {
                self.inspect_raw_target_observed(raw, namespace, time)?;
                return Err(bad("batch tokens cannot be renewed"));
            }
            hash(raw)
        };
        if self
            .tokens
            .get(&id)
            .is_none_or(|token| token.namespace != namespace)
        {
            return Err(denied());
        }
        Ok(id)
    }

    fn cert_renewal_limits(
        &self,
        id: &str,
        time: AuthorityTime,
        peer_certificates: Option<&[Vec<u8>]>,
    ) -> Result<Option<(String, u64, u64, u64)>, AuthError> {
        let token = self.tokens.get(id).ok_or_else(denied)?;
        // Token-API children have their own renewal authority. Older snapshots
        // incorrectly copied certificate fields into children; a persisted
        // TokenApi marker (including orphans), or an unmarked non-orphan child,
        // distinguishes those from direct certificate logins. An unmarked
        // parentless token remains ambiguous and retains the binding.
        if matches!(
            token.auth_provenance,
            Some(TokenAuthProvenance::TokenApi { .. })
        ) || (token.auth_provenance.is_none() && token.parent.is_some())
        {
            return Ok(None);
        }
        let Some(role_name) = token.auth_cert_role.as_deref() else {
            return Ok(None);
        };
        let mount = token.auth_mount.as_deref().ok_or_else(denied)?;
        let digest = token.auth_cert_sha256.as_deref().ok_or_else(denied)?;
        let role = self
            .cert_roles
            .get(&token.namespace)
            .and_then(|mounts| mounts.get(mount))
            .and_then(|roles| roles.get(role_name))
            .ok_or_else(denied)?;
        let presented = parse_presented_certificate(
            peer_certificates.ok_or_else(|| bad("TLS client certificate required for renewal"))?,
            time,
        )?;
        if presented.sha256 != digest {
            return Err(denied());
        }
        let attributes = peer_certificates
            .and_then(|chain| chain.first())
            .and_then(|leaf| parse_certificate_attributes(leaf));
        if role.certificate_sha256 != digest
            || role.policies != token.policies
            || !matches_cert_role(&presented, attributes.as_ref(), role)
        {
            return Err(denied());
        }
        Ok(Some((
            mount.into(),
            role.token_ttl,
            role.token_max_ttl,
            role.token_period,
        )))
    }

    fn create_token(
        &mut self,
        actor: &Principal,
        namespace: &str,
        path: &str,
        body: &Value,
        now: u64,
        force_orphan: bool,
    ) -> Result<AuthResponse, AuthError> {
        self.create_token_observed(
            actor,
            namespace,
            path,
            body,
            AuthorityTime::Coarse(now),
            None,
            force_orphan,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_token_observed(
        &mut self,
        actor: &Principal,
        namespace: &str,
        path: &str,
        body: &Value,
        time: AuthorityTime,
        clock: Option<RequestClock>,
        force_orphan: bool,
    ) -> Result<AuthResponse, AuthError> {
        if clock.is_none() && self.has_token_api_precision_state() {
            return Err(err(
                503,
                "trusted precise token issuer clock is unavailable",
            ));
        }
        let now = time.seconds();
        // Framework metadata is parsed only after bearer and parameter ACL admission.
        let metadata = public_origin::MetadataInput::parse(body)?;
        let mut fields = vec![
            "policies",
            "ttl",
            "explicit_max_ttl",
            "period",
            "num_uses",
            "renewable",
            "no_parent",
            "no_default_policy",
            "display_name",
            "type",
            "entity_alias",
            "meta",
        ];
        if token_precise_issuance::ENABLED && clock.is_some() {
            fields.push("lease");
        }
        reject_unknown(body, &fields)?;
        let requested_no_parent = token_policies::weak_boolean(body.get("no_parent"), "no_parent")?;
        let requested_renewable = if body.get("renewable").is_some() {
            token_policies::weak_boolean(body.get("renewable"), "renewable")?
        } else {
            true
        };
        let selected_role = self.selected_token_role(namespace, path)?;
        let role = selected_role.as_ref().map(|(_, role)| role);
        let batch = if let Some(role) = role {
            role.batch(body)?
        } else {
            match body.get("type") {
                None | Some(Value::Null) => false,
                Some(Value::String(value)) if value.is_empty() || value == "service" => false,
                Some(Value::String(value)) if value == "batch" => true,
                _ => return Err(bad("invalid token type")),
            }
        };
        actor.require_service("batch tokens cannot create more tokens")?;
        let parent = self
            .check_principal_observed(actor, namespace, time)?
            .service()?
            .clone();
        if let Some(remaining) = parent.uses_remaining {
            return Err(bad(if remaining == 0 {
                "parent token lookup failed: no parent found"
            } else {
                "restricted use token cannot generate child tokens"
            }));
        }
        let is_sudo = parent.root
            || self
                .authorize_request_observed(actor, namespace, path, "sudo", time)
                .is_ok();
        if namespace != parent.namespace && !is_sudo {
            return Err(bad(
                "root or sudo privileges required to directly generate a token in a child namespace",
            ));
        }
        let requested = token_policies::resolve(body, &parent, namespace, is_sudo, role)?;
        let root = requested.contains("root");
        if root && (requested.len() != 1 || !namespace.is_empty()) {
            return Err(bad("root policy must be exclusive and in root namespace"));
        }
        let no_parent = if let Some(role) = role {
            role.orphan()
        } else {
            force_orphan || requested_no_parent
        };
        let entity_alias = if let Some(role) = role {
            role.alias(body)?
        } else {
            if body
                .get("entity_alias")
                .is_some_and(|value| value.as_str().is_some_and(|value| !value.is_empty()))
            {
                return Err(bad(
                    "'entity_alias' is only allowed in combination with token role",
                ));
            }
            None
        };
        let issued_role = selected_role
            .as_ref()
            .map(|(name, role)| role.issued(name, path));
        let creation_path = issued_role
            .as_ref()
            .map_or_else(|| path.to_owned(), |role| role.path.clone());
        if token_precise_issuance::ENABLED
            && let Some(clock) = clock
        {
            return self.finish_precise_token_creation(
                token_precise_issuance::PreparedCreation {
                    actor,
                    namespace,
                    request_path: path,
                    creation_seconds: now,
                    parent,
                    policies: requested,
                    role: role.cloned(),
                    issued_role,
                    root,
                    batch,
                    no_parent,
                    entity_alias,
                    creation_path,
                    metadata,
                    requested_renewable,
                    is_sudo,
                    requested_no_parent,
                },
                body,
                clock,
            );
        }
        let period = duration(body, "period", 0)?;
        if requested_no_parent && role.is_none() && !is_sudo {
            return Err(bad(
                "root or sudo privileges required to create orphan token",
            ));
        }
        if period > 0 && !is_sudo {
            return Err(bad(
                "root or sudo privileges required to create periodic token",
            ));
        }
        if period > MAX_TTL {
            return Err(bad("period exceeds maximum TTL"));
        }
        let requested_ttl = duration(body, "ttl", 0)?;
        if requested_ttl > MAX_TTL {
            return Err(bad("TTL exceeds maximum"));
        }
        let explicit_max = duration(body, "explicit_max_ttl", 0)?;
        if explicit_max > MAX_TTL {
            return Err(bad("explicit maximum TTL exceeds service maximum"));
        }
        let requested_uses = number(body, "num_uses", 0)?;
        let num_uses = role.map_or(requested_uses, |role| role.uses(requested_uses));
        let effective_period = if batch {
            period
        } else {
            role.map_or(period, |role| {
                token_roles::lesser_nonzero(period, role.effective_period())
            })
        };
        let effective_max = if batch {
            explicit_max
        } else {
            role.map_or(explicit_max, |role| {
                token_roles::lesser_nonzero(explicit_max, role.explicit_max())
            })
        };
        let effective_max_expires_at = (effective_max > 0)
            .then(|| checked_expiry(now, effective_max))
            .transpose()?;
        let mut role_warnings = Vec::new();
        if let Some(role) = role {
            if explicit_max > 0 && role.explicit_max() > 0 {
                role_warnings.push(format!("Explicit max TTL specified both during creation call and in role; using the lesser value of {effective_max} seconds"));
            }
            if period > 0 && role.effective_period() > 0 {
                role_warnings.push(format!("Period specified both during creation call and in role; using the lesser value of {effective_period} seconds"));
            }
        }
        if batch {
            let problem = if explicit_max != 0 {
                Some("explicit_max_ttl")
            } else if requested_uses != 0 {
                Some("num_uses")
            } else if period != 0 {
                Some("period")
            } else {
                None
            };
            if let Some(problem) = problem {
                return Err(bad(&format!("batch tokens cannot have {problem:?} set")));
            }
        }
        if batch && root {
            return Err(bad("batch tokens cannot have root policy"));
        }
        let max_expires_at = (explicit_max > 0)
            .then(|| checked_expiry(now, explicit_max))
            .transpose()?;
        let expires_at = if root && effective_period == 0 && requested_ttl == 0 {
            if parent.expires_at.is_some() && explicit_max == 0 {
                return Err(bad(
                    "expiring root tokens cannot create non-expiring root tokens",
                ));
            }
            effective_max_expires_at
        } else {
            Some(self.native_token_expiry(
                AuthScope {
                    namespace,
                    mount: "token",
                },
                NativeTokenLimits {
                    ttl: requested_ttl,
                    max_ttl: 0,
                    period: effective_period,
                },
                now,
                effective_max_expires_at,
                0,
                now,
            )?)
        };
        // A successful publication pins the legacy inherited default without
        // rewriting old issued caps or changing read-only state.
        let system_defaults = self.system_lease_defaults()?;
        let display_name = body
            .get("display_name")
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| bad("display name must be a string"))
            })
            .transpose()?
            .unwrap_or("token");
        if display_name.len() > 128 {
            return Err(bad("display name too long"));
        }
        let mut warnings: Vec<String> = requested
            .iter()
            .filter(|name| {
                name.as_str() != "root"
                    && name.as_str() != "default"
                    && !self
                        .policies
                        .get(namespace)
                        .is_some_and(|entries| entries.contains_key(*name))
            })
            .map(|name| {
                format!(
                    "Policy {} does not exist",
                    token_policies::quote_policy(name)
                )
            })
            .collect();
        role_warnings.append(&mut warnings);
        let warnings = role_warnings;
        if batch {
            // This marker is issuer-owned authenticated claim data, never a client
            // field or a policy grant inferred from an arbitrary path. Roles have
            // their own authenticated marker; ordinary ASCII grants remain byte
            // compatible with historical batch claims.
            let token_api_policy_names =
                issued_role.is_none() && requested.iter().any(|name| !valid_name(name));
            if token_api_policy_names {
                self.token_api_batch_policy_state = true;
            }
            let claims = batch::BatchClaims {
                namespace_binding: None,
                token_role: issued_role,
                token_api_precision: None,
                token_api_policy_names,
                public_origin: Some(metadata.batch_origin()),
                namespace: namespace.into(),
                policies: requested,
                metadata: metadata.map(),
                display_name: display_name.into(),
                path: creation_path,
                bound_cidrs: if let Some(role) = role {
                    role.bound_cidrs()
                } else if no_parent {
                    Vec::new()
                } else {
                    parent.bound_cidrs.clone()
                },
                issued_at: now,
                expires_at: expires_at.ok_or_else(|| bad("batch token requires TTL"))?,
                parent: (!no_parent).then(|| actor.digest.clone()),
                entity_id: if no_parent || entity_alias.is_some() {
                    None
                } else {
                    parent.entity_id.clone()
                },
            };
            self.system_lease_defaults.get_or_insert(system_defaults);
            let mut response = batch_issuance::PendingBatchGrant::response(
                claims,
                entity_alias.as_ref().map(|_| "token".into()),
            );
            // Reference applies the role's use limit after validating batch
            // request fields. It is an issuance response value; authenticated
            // stateless batch lookup continues reporting zero remaining uses.
            response.body["auth"]["num_uses"] = json!(num_uses);
            if !warnings.is_empty() {
                response.body["warnings"] = json!(warnings);
            }
            if let Some(alias) = entity_alias {
                response.login_identity = Some(LoginIdentity {
                    token_api_alias: true,
                    mount: "token".into(),
                    alias,
                    metadata: None,
                });
            }
            return Ok(response);
        }
        let mut response = self.issue(
            Token {
                token_api_precision: None,
                public_origin: Some(public_origin::TokenApiOrigin::new(
                    metadata,
                    &creation_path,
                )?),
                issue_stamp: None,
                token_api_lease_ttl: expires_at.map(|expiry| expiry - now),
                token_role: issued_role,
                bound_cidrs: if expires_at.is_none() {
                    Vec::new()
                } else if let Some(role) = role {
                    role.bound_cidrs()
                } else if no_parent {
                    Vec::new()
                } else {
                    parent.bound_cidrs.clone()
                },
                wrapping: None,
                raw_wrapped_reply_custody: None,
                entity_id: if no_parent || entity_alias.is_some() {
                    None
                } else {
                    parent.entity_id.clone()
                },
                cubbyhole: cubbyhole::TokenCubbyhole::default(),
                accessor: random_id("a.")?,
                namespace: namespace.into(),
                policies: requested,
                root,
                parent: if no_parent {
                    None
                } else {
                    Some(actor.digest.clone())
                },
                created_at: now,
                expires_at,
                max_expires_at,
                period,
                renewable: requested_renewable
                    && role.is_none_or(|role| role.renewable())
                    && expires_at.is_some(),
                uses_remaining: unlimited_zero(num_uses),
                display_name: display_name.into(),
                auth_mount: if entity_alias.is_some() {
                    Some("token".into())
                } else if no_parent {
                    None
                } else {
                    parent.auth_mount.clone()
                },
                auth_origin_known: no_parent || parent.root || parent.auth_origin_known,
                auth_cert_role: None,
                auth_cert_sha256: None,
                // Children, including orphans, have their own issuer and do
                // not inherit a direct login's provider credential.
                auth_provenance: Some(TokenAuthProvenance::TokenApi {
                    issued_creation_ttl: Some(expires_at.map_or(0, |expiry| expiry - now)),
                }),
            },
            now,
        )?;
        self.system_lease_defaults.get_or_insert(system_defaults);
        if !warnings.is_empty() {
            response.body["warnings"] = json!(warnings);
        }
        if let Some(alias) = entity_alias {
            response.login_identity = Some(LoginIdentity {
                token_api_alias: true,
                mount: "token".into(),
                alias,
                metadata: None,
            });
        }
        Ok(response)
    }

    fn policy_route(
        &mut self,
        principal: Option<&Principal>,
        namespace: &str,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let legacy = path == "sys/policy" || path.starts_with("sys/policy/");
        let suffix = path
            .strip_prefix("sys/policies/acl")
            .or_else(|| path.strip_prefix("sys/policy"))
            .ok_or_else(|| bad("invalid policy route"))?;
        let name = suffix.strip_prefix('/').unwrap_or(suffix);
        let capability = match method {
            "GET" if name.is_empty() && legacy => "list",
            "GET" => "read",
            "LIST" => "list",
            "DELETE" => "delete",
            "POST" | "PUT" => "update",
            "PATCH" if !legacy => "patch",
            _ => return Err(err(405, "method not allowed")),
        };
        let actor = self.permission(principal, namespace, path, capability, now)?;
        let time = actor.request_authority_time(AuthorityTime::Coarse(now))?;
        if name.is_empty() {
            if method == "GET" && !legacy {
                return Err(err(405, "1 error occurred:\n\t* unsupported operation\n\n"));
            }
            if capability != "list" {
                return Err(bad("policy name required"));
            }
            let mut keys: BTreeSet<String> = self
                .policies
                .get(namespace)
                .map(|policies| {
                    policies
                        .iter()
                        .filter(|(_, policy)| !policy.expired_default)
                        .map(|(name, _)| name.clone())
                        .collect()
                })
                .unwrap_or_default();
            if !self
                .policies
                .get(namespace)
                .and_then(|entries| entries.get("default"))
                .is_some_and(|policy| policy.expired_default)
            {
                keys.insert("default".into());
            }
            keys.remove("root");
            let mut keys: Vec<String> = keys.into_iter().collect();
            if namespace.is_empty() {
                keys.push("root".into());
            }
            let data = if legacy {
                json!({"keys": keys, "policies": keys})
            } else {
                json!({"keys": keys})
            };
            return Ok(response(data, false));
        }
        if !valid_name(name) {
            return Err(bad("invalid policy name"));
        }
        if name == "root" {
            return Err(bad("root policy cannot be read, changed, or deleted"));
        }
        // GetPolicy lazily deletes a whole expired policy. PATCH calls it
        // before reading CAS; POST goes directly to SetPolicy and therefore
        // still observes an untouched expired entry's version and CAS flag.
        if capability == "read" || capability == "patch" {
            let old = self
                .policies
                .get(namespace)
                .and_then(|entries| entries.get(name));
            let retired = old.is_some_and(|policy| policy.expired_default);
            let expired = match old {
                Some(policy) if !retired => !policy.live(time)?,
                _ => false,
            };
            if retired || expired {
                if expired {
                    let entries = self
                        .policies
                        .get_mut(namespace)
                        .ok_or_else(|| err(503, "policy owner disappeared"))?;
                    entries.remove(name);
                    if name == "default" {
                        // Absence historically means the built-in default in
                        // this owner format. A typed empty tombstone prevents
                        // this read from immediately restoring its privileges.
                        entries.insert(name.into(), Policy::expired_default());
                    }
                }
                return Ok(AuthResponse {
                    status: 404,
                    body: if capability == "patch" {
                        json!({"errors":["policy not found"]})
                    } else {
                        json!({"errors":[]})
                    },
                    ..empty(expired)
                });
            }
        }
        if capability == "read" {
            let policy = match self
                .policies
                .get(namespace)
                .and_then(|entries| entries.get(name))
            {
                Some(policy) => policy.clone(),
                None if name == "default" => parse_policy(&json!(default_policy_source()))?,
                None => {
                    return Ok(AuthResponse {
                        status: 404,
                        body: json!({"errors": []}),
                        ..empty(false)
                    });
                }
            };
            return Ok(response(policy.read_security_data(name, legacy)?, false));
        }
        self.authorize_request(actor, namespace, path, "sudo", now)?;
        if capability == "delete" {
            if name == "default" {
                return Err(bad("default policy cannot be deleted"));
            }
            if let Some(entries) = self.policies.get_mut(namespace) {
                entries.remove(name);
            }
            return Ok(empty(true));
        }
        if !matches!(capability, "update" | "patch") {
            return Err(err(405, "method not allowed"));
        }
        let previous = self
            .policies
            .get(namespace)
            .and_then(|entries| entries.get(name))
            .filter(|policy| !policy.expired_default)
            .cloned();
        let previous = match previous {
            None if name == "default"
                && !self
                    .policies
                    .get(namespace)
                    .is_some_and(|entries| entries.contains_key(name)) =>
            {
                Some(parse_policy(&json!(default_policy_source()))?)
            }
            value => value,
        };
        let policy = security_contract::prepare_policy(
            previous.as_ref(),
            body,
            method == "PATCH",
            legacy,
            time,
        )?;
        self.observe_control_group_policy(&policy);
        self.policies
            .entry(namespace.into())
            .or_default()
            .insert(name.into(), policy);
        Ok(if method == "PATCH" {
            AuthResponse {
                status: 200,
                body: json!({}),
                ..empty(true)
            }
        } else {
            empty(true)
        })
    }

    fn user_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let native_userpass = self.online_mount_enabled(namespace, mount, "userpass");
        let suffix = path
            .strip_prefix(&format!("auth/{mount}/users"))
            .ok_or_else(|| bad("invalid user route"))?
            .trim_start_matches('/');
        let (name, subpath) = suffix.split_once('/').unwrap_or((suffix, ""));
        let capability = route_capability(method, suffix.is_empty())?;
        let actor = self.permission(principal, namespace, path, capability, now)?;
        if name.is_empty() && capability == "list" {
            let keys: Vec<&str> = self
                .users_at(scope)
                .map(|users| users.keys().map(String::as_str).collect())
                .unwrap_or_default();
            if native_userpass && keys.is_empty() {
                return Ok(AuthResponse {
                    status: 404,
                    body: json!({"errors": []}),
                    ..empty(false)
                });
            }
            return Ok(response(json!({"keys": keys}), false));
        }
        if !valid_name(name) || !["", "password", "policies", "mfa"].contains(&subpath) {
            return Err(bad("invalid user route"));
        }
        let account_key = self.userpass_account_key(scope, name);
        let name = account_key.as_ref();
        let existing = self
            .users_at(scope)
            .and_then(|users| users.get(name))
            .cloned();
        if subpath == "mfa" {
            let mut user = existing.ok_or_else(|| err(404, "user not found"))?;
            match capability {
                "read" => {
                    reject_unknown(body, &[])?;
                    let enrollment = user
                        .mfa
                        .as_ref()
                        .ok_or_else(|| err(404, "MFA enrollment not found"))?;
                    return Ok(response(
                        json!({
                            "enabled": true,
                            "type": "totp",
                            "algorithm": "SHA256",
                            "digits": enrollment.digits,
                            "period": enrollment.period_seconds,
                            "last_counter_present": enrollment.last_accepted_counter.is_some()
                        }),
                        false,
                    ));
                }
                "delete" => {
                    reject_unknown(body, &[])?;
                    self.authorize_request(actor, namespace, path, "sudo", now)?;
                    let changed = user.mfa.take().is_some();
                    self.users_at_mut(scope).insert(name.into(), user);
                    return Ok(empty(changed));
                }
                "update" => {
                    reject_unknown(body, &["regenerate"])?;
                    self.authorize_request(actor, namespace, path, "sudo", now)?;
                    let regenerate = boolean(body, "regenerate", false)?;
                    if user.mfa.is_some() && !regenerate {
                        return Err(bad(
                            "MFA is already enrolled; explicit regenerate=true is required",
                        ));
                    }
                    let secret = random_bytes(MFA_SEED_BYTES)?;
                    let secret_base32 = Zeroizing::new(base32_no_padding(&secret));
                    user.mfa = Some(TotpEnrollment {
                        secret,
                        period_seconds: MFA_PERIOD_SECONDS,
                        digits: u8::try_from(MFA_DIGITS)
                            .map_err(|_| err(500, "invalid MFA digit configuration"))?,
                        last_accepted_counter: None,
                    });
                    self.users_at_mut(scope).insert(name.into(), user);
                    return Ok(response(
                        json!({
                            "enabled": true,
                            "type": "totp",
                            "algorithm": "SHA256",
                            "digits": MFA_DIGITS,
                            "period": MFA_PERIOD_SECONDS,
                            "secret_base32": secret_base32.as_str()
                        }),
                        true,
                    ));
                }
                _ => return Err(err(405, "method not allowed")),
            }
        }
        if capability == "read" && subpath.is_empty() {
            let user = existing.ok_or_else(|| err(404, "user not found"))?;
            let mut data = json!({"policies": user.policies, "token_policies": user.policies, "token_ttl": user.token_ttl, "token_max_ttl": user.token_max_ttl, "token_num_uses": user.token_num_uses});
            if native_userpass {
                data["token_type"] = json!(user.token_type.unwrap_or_default().name());
                data["token_bound_cidrs"] = json!(user.token_bound_cidrs);
                if !user.bound_cidrs.is_empty() {
                    data["bound_cidrs"] = json!(user.bound_cidrs);
                }
                data["token_no_default_policy"] = json!(user.token_no_default_policy);
                data["token_period"] = json!(user.token_period);
                data["token_explicit_max_ttl"] = json!(user.token_explicit_max_ttl);
            }
            return Ok(response(data, false));
        }
        if capability == "delete" && subpath.is_empty() {
            self.users_at_mut(scope).remove(name);
            return Ok(empty(true));
        }
        if capability != "update" {
            return Err(err(405, "method not allowed"));
        }
        reject_unknown(
            body,
            &[
                "password",
                "password_hash",
                "username",
                "policies",
                "token_policies",
                "ttl",
                "max_ttl",
                "token_ttl",
                "token_max_ttl",
                "token_num_uses",
                "token_period",
                "token_explicit_max_ttl",
                "token_no_default_policy",
                "token_type",
                "token_bound_cidrs",
                "bound_cidrs",
            ],
        )?;
        if !native_userpass && body.get("token_type").is_some() {
            return Err(bad("token_type requires a userpass mount"));
        }
        if !native_userpass && body.get("token_no_default_policy").is_some() {
            return Err(bad("default policy option requires a userpass mount"));
        }
        if !native_userpass
            && (body.get("token_bound_cidrs").is_some() || body.get("bound_cidrs").is_some())
        {
            return Err(bad("user source constraints require a userpass mount"));
        }
        // The userpass framework captures username from the path before
        // field validation; a body value never redirects the account route.
        if !native_userpass && body.get("password_hash").is_some() {
            return Err(bad("password_hash requires a userpass mount"));
        }
        if !native_userpass && body.get("username").is_some() {
            return Err(bad("username body field requires a userpass mount"));
        }
        if !native_userpass
            && (body.get("token_period").is_some() || body.get("token_explicit_max_ttl").is_some())
        {
            return Err(bad(
                "native userpass token parameters require a userpass mount",
            ));
        }
        if native_userpass && subpath == "password" && existing.is_none() {
            return Err(err(500, "username does not exist"));
        }
        if subpath == "password"
            && (body.as_object().is_none_or(|o| {
                o.keys().any(|k| {
                    k != "password"
                        && !(native_userpass && matches!(k.as_str(), "username" | "password_hash"))
                })
            }) || (body.get("password").is_none()
                && (!native_userpass || body.get("password_hash").is_none())))
        {
            return Err(bad("password endpoint accepts only password"));
        }
        if subpath == "policies"
            && body.as_object().is_some_and(|o| {
                o.keys().any(|k| {
                    k != "policies"
                        && k != "token_policies"
                        && !(native_userpass && k == "username")
                })
            })
        {
            return Err(bad("policies endpoint accepts only policy fields"));
        }
        let (mount_default_ttl, mount_max_ttl) = self.auth_mount_token_limits(scope, 0, 0)?;
        let mut user = existing.clone().unwrap_or(User {
            token_type: None,
            salt: vec![],
            verifier: vec![],
            rounds: PASSWORD_ROUNDS,
            password_semantics: None,
            imported_bcrypt: None,
            token_bound_cidrs: Vec::new(),
            bound_cidrs: Vec::new(),
            token_no_default_policy: false,
            token_policies_configured: native_userpass.then_some(false),
            policies: if native_userpass {
                BTreeSet::new()
            } else {
                BTreeSet::from(["default".into()])
            },
            token_ttl: if native_userpass {
                0
            } else {
                mount_default_ttl
            },
            token_max_ttl: if native_userpass { 0 } else { mount_max_ttl },
            token_num_uses: 0,
            token_period: 0,
            token_explicit_max_ttl: 0,
            mfa: None,
            failed_login_count: 0,
            failed_login_last_at: 0,
            locked_until: 0,
        });
        // Native userpass treats empty/null password in a general update as
        // an omitted replacement. Creation and the dedicated reset endpoint
        // still require a nonempty password. Bounded LDAP keeps its own rule.
        let password = match body.get("password") {
            None => None,
            Some(Value::Null) if native_userpass => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| bad("password must be a string"))?,
            ),
        };
        let password = password.filter(|value| !native_userpass || !value.is_empty());
        let password_hash = if native_userpass {
            match body.get("password_hash") {
                None | Some(Value::Null) => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .ok_or_else(|| bad("password_hash must be a string"))?,
                ),
            }
            .filter(|value| !value.is_empty())
        } else {
            None
        };
        if password.is_some() && password_hash.is_some() {
            return Err(bad("only one of password or password_hash may be provided"));
        }
        if let Some(hash) = password_hash {
            let imported = userpass_bcrypt::ImportedBcrypt::new(hash)?;
            user.salt.zeroize();
            user.salt.clear();
            user.verifier.zeroize();
            user.verifier.clear();
            user.rounds = 0;
            user.password_semantics = None;
            user.imported_bcrypt = Some(imported);
        } else if let Some(password) = password {
            if native_userpass && password.len() > 72 {
                // Match the upstream bcrypt write boundary without changing
                // our KDF or invalidating previously issued long credentials.
                return Err(err(500, "password exceeds 72 bytes"));
            }
            if !native_userpass && (password.len() < 12 || password.len() > 1024) {
                return Err(bad("password must be 12 to 1024 bytes"));
            }
            user.salt.zeroize();
            user.verifier.zeroize();
            user.salt = random_bytes(32)?;
            user.verifier = vec![0; digest::SHA256_OUTPUT_LEN];
            user.rounds = PASSWORD_ROUNDS;
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(PASSWORD_ROUNDS)
                    .ok_or_else(|| err(500, "invalid password parameters"))?,
                &user.salt,
                password.as_bytes(),
                &mut user.verifier,
            );
            if native_userpass {
                user.imported_bcrypt = None;
                user.password_semantics = Some(PasswordSemantics::Bcrypt72);
            }
        } else if existing.is_none() || (native_userpass && subpath == "password") {
            return Err(bad("a nonempty password is required"));
        }
        if !native_userpass {
            reject_alias_pair(body, "policies", "token_policies")?;
            reject_alias_pair(body, "ttl", "token_ttl")?;
            reject_alias_pair(body, "max_ttl", "token_max_ttl")?;
        }
        let policy_field = if body.get("token_policies").is_some() {
            "token_policies"
        } else {
            "policies"
        };
        user.policies = if native_userpass && body.get(policy_field).is_some_and(Value::is_null) {
            BTreeSet::new()
        } else {
            policies(body, policy_field, &user.policies, !native_userpass)?
        };
        // A native userpass configuration route delegates account management
        // through its ACL. Its administrator need not hold the account's login
        // policies. Bounded LDAP retains its existing assignment restriction.
        if !native_userpass {
            self.validate_assignment(actor, &user.policies)?;
        }
        if native_userpass {
            userpass_renewal::update_token_limits(&mut user, body)?;
            userpass_cidrs::update(&mut user, body)?;
            userpass_no_default::update(&mut user, body)?;
        } else {
            user.token_ttl = duration(
                body,
                if body.get("token_ttl").is_some() {
                    "token_ttl"
                } else {
                    "ttl"
                },
                user.token_ttl,
            )?;
            user.token_max_ttl = duration(
                body,
                if body.get("token_max_ttl").is_some() {
                    "token_max_ttl"
                } else {
                    "max_ttl"
                },
                user.token_max_ttl,
            )?;
            normalize_ttl(
                &mut user.token_ttl,
                &mut user.token_max_ttl,
                mount_default_ttl,
                mount_max_ttl,
            )?;
            user.token_num_uses = number(body, "token_num_uses", user.token_num_uses)?;
        }
        if native_userpass {
            batch_issuance::update_user_type(&mut user, body)?;
        }
        self.users_at_mut(scope).insert(name.into(), user);
        Ok(empty(true))
    }

    fn auth_mount_token_limits(
        &self,
        scope: AuthScope<'_>,
        ttl: u64,
        max_ttl: u64,
    ) -> Result<(u64, u64), AuthError> {
        let (mount_default, mount_max) = self.auth_mount_lease_defaults(scope)?;
        let mut effective_ttl = if ttl == 0 { mount_default } else { ttl };
        let mut effective_max = if max_ttl == 0 { mount_max } else { max_ttl };
        effective_max = effective_max.min(mount_max);
        effective_ttl = effective_ttl.min(effective_max);
        if effective_ttl == 0 || effective_ttl > effective_max {
            return Err(bad("invalid effective auth token TTL limits"));
        }
        Ok((effective_ttl, effective_max))
    }

    fn validate_assignment(
        &self,
        actor: &Principal,
        requested: &BTreeSet<String>,
    ) -> Result<(), AuthError> {
        if requested.contains("root") || !actor.is_root() && !requested.is_subset(actor.policies())
        {
            return Err(denied());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn userpass_login_failure(
        &mut self,
        scope: AuthScope<'_>,
        name: &str,
        mut user: User,
        now: u64,
        status: u16,
        message: &str,
    ) -> Result<AuthResponse, AuthError> {
        let mounts = self.effective_auth_mounts(scope.namespace);
        let mount = mounts
            .get(scope.mount)
            .ok_or_else(|| err(503, "userpass auth mount disappeared"))?;
        if mount.kind != "userpass" || mount.user_lockout_disable {
            return Err(err(status, message));
        }
        if now == 0 {
            return Err(err(503, "userpass lockout requires a trusted clock"));
        }
        if user.failed_login_last_at > 0
            && now.saturating_sub(user.failed_login_last_at)
                >= mount.user_lockout_counter_reset_duration
        {
            user.failed_login_count = 0;
            user.locked_until = 0;
        }
        user.failed_login_count = user.failed_login_count.saturating_add(1);
        user.failed_login_last_at = now;
        if user.failed_login_count >= mount.user_lockout_threshold {
            user.locked_until = now
                .checked_add(mount.user_lockout_duration)
                .ok_or_else(|| err(503, "userpass lockout time overflow"))?;
        }
        self.users_at_mut(scope).insert(name.into(), user);
        Ok(AuthResponse {
            unwrapped_json: None,
            approle_secret_consumption: None,
            pending_batch: None,
            pending_service: None,
            login_identity: None,
            external_groups: None,
            status,
            body: json!({"errors":[message]}),
            mutated: true,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn login_userpass(
        &mut self,
        scope: AuthScope<'_>,
        method: &str,
        name: &str,
        body: &Value,
        time: AuthorityTime,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let now = time.seconds();
        if !matches!(method, "POST" | "PUT") {
            return Err(err(405, "method not allowed"));
        }
        if !valid_name(name) {
            return Err(denied());
        }
        let account_key = self.userpass_account_key(scope, name);
        let name = account_key.as_ref();
        reject_unknown(body, &["password", "totp_code", "username"])?;
        let password = match body.get("password") {
            None | Some(Value::Null) => return Err(err(500, "missing password")),
            Some(value) => value
                .as_str()
                .ok_or_else(|| bad("password must be a string"))?,
        };
        if password.is_empty() {
            return Err(err(500, "missing password"));
        }
        let user = self
            .users_at(scope)
            .and_then(|users| users.get(name))
            .cloned();
        let lockout_enabled = self
            .effective_auth_mounts(namespace)
            .get(mount)
            .is_some_and(|entry| entry.kind == "userpass" && !entry.user_lockout_disable);
        if lockout_enabled && user.as_ref().is_some_and(|user| user.locked_until > now) {
            return Err(err(403, "userpass account is temporarily locked"));
        }
        let password_bytes = userpass_password_semantics::password_bytes(user.as_ref(), password)?;
        let verified =
            if let Some(user) = user.as_ref().filter(|user| user.imported_bcrypt.is_some()) {
                userpass_bcrypt::validate_user(user)?;
                user.imported_bcrypt
                    .as_ref()
                    .is_some_and(|imported| imported.verify(password_bytes))
            } else {
                // A nonexistent account still performs the same password KDF.
                let dummy_salt = [0u8; 32];
                let dummy_verifier = [0u8; 32];
                let (rounds, salt, verifier) = user
                    .as_ref()
                    .map(|u| (u.rounds, u.salt.as_slice(), u.verifier.as_slice()))
                    .unwrap_or((PASSWORD_ROUNDS, &dummy_salt, &dummy_verifier));
                let rounds = NonZeroU32::new(rounds).ok_or_else(denied)?;
                pbkdf2::verify(
                    pbkdf2::PBKDF2_HMAC_SHA256,
                    rounds,
                    salt,
                    password_bytes,
                    verifier,
                )
                .is_ok()
            };
        let mut user = match user {
            Some(user) if verified => user,
            Some(user) => {
                return self.userpass_login_failure(
                    scope,
                    name,
                    user,
                    now,
                    400,
                    "invalid username or password",
                );
            }
            None => return Err(bad("invalid username or password")),
        };
        token_cidrs::check(&user.token_bound_cidrs, origin_peer)?;
        let accepted_counter = match user.mfa.as_ref() {
            Some(enrollment) => match body.get("totp_code").and_then(Value::as_str) {
                Some(code) => match verify_totp(enrollment, code, now) {
                    Ok(counter) => Some(counter),
                    Err(error) => {
                        return self.userpass_login_failure(
                            scope,
                            name,
                            user,
                            now,
                            error.status,
                            &error.message,
                        );
                    }
                },
                None => {
                    return self.userpass_login_failure(
                        scope,
                        name,
                        user,
                        now,
                        403,
                        "permission denied",
                    );
                }
            },
            None => {
                if body.get("totp_code").is_some() {
                    return self.userpass_login_failure(
                        scope,
                        name,
                        user,
                        now,
                        400,
                        "MFA is not configured for this user",
                    );
                }
                None
            }
        };
        if self.online_mount_enabled(namespace, mount, "userpass") && user.policies.contains("root")
        {
            return Err(bad("auth methods cannot create root tokens"));
        }
        let (token_ttl, token_max_ttl) =
            self.auth_mount_token_limits(scope, user.token_ttl, user.token_max_ttl)?;
        let mut token_policies = user.policies.clone();
        if !user.token_no_default_policy {
            token_policies.insert("default".into());
        }
        let (issued_service, mut response) = if self.userpass_uses_batch(scope, &user) {
            if self.mfa_might_enforce(namespace, mount, "userpass") {
                return Err(err(503, "MFA batch login custody is not yet admitted"));
            }
            let explicit = (user.token_explicit_max_ttl > 0)
                .then(|| checked_expiry(now, user.token_explicit_max_ttl))
                .transpose()?;
            let claims = batch::BatchClaims {
                namespace_binding: None,
                token_role: None,
                token_api_precision: None,
                token_api_policy_names: false,
                public_origin: None,
                namespace: namespace.into(),
                policies: token_policies,
                metadata: BTreeMap::from([("username".into(), name.into())]),
                display_name: format!("userpass-{name}"),
                path: format!("auth/{mount}/login/{name}"),
                bound_cidrs: user.token_bound_cidrs.clone(),
                issued_at: now,
                expires_at: self.userpass_token_expiry(scope, &user, now, explicit, 0, now)?,
                parent: None,
                entity_id: None,
            };
            (
                None,
                batch_issuance::PendingBatchGrant::response(claims, Some(mount.into())),
            )
        } else {
            let mut token = login_token(
                namespace,
                token_policies,
                token_ttl,
                token_max_ttl,
                user.token_num_uses,
                format!("userpass-{name}"),
                now,
            )?;
            token.bound_cidrs = user.token_bound_cidrs.clone();
            token.auth_mount = Some(mount.into());
            token.auth_provenance = Some(TokenAuthProvenance::Userpass {
                username: name.into(),
                issued_creation_ttl: None,
            });
            token.period = user.token_period;
            token.max_expires_at = (user.token_explicit_max_ttl > 0)
                .then(|| checked_expiry(now, user.token_explicit_max_ttl))
                .transpose()?;
            token.expires_at = Some(self.userpass_token_expiry(
                scope,
                &user,
                now,
                token.max_expires_at,
                0,
                now,
            )?);
            if self.mfa_might_enforce(namespace, mount, "userpass") {
                let (mount_revision, binding) = self.mfa_userpass_binding(scope, &user)?;
                (
                    None,
                    mfa::PendingServiceGrant::response(
                        token,
                        mount_revision,
                        binding,
                        time,
                        origin_peer,
                    )?,
                )
            } else {
                let (token_id, token, response) = Self::prepare_issue(token, now)?;
                (Some((token_id, token)), response)
            }
        };
        userpass_no_default::omit_empty_token_policies(&mut response);
        response.body["auth"]["metadata"] = json!({"username":name});
        response.login_identity = Some(LoginIdentity {
            token_api_alias: false,
            metadata: None,
            mount: mount.into(),
            alias: name.into(),
        });
        if let Some(counter) = accepted_counter {
            let enrollment = user
                .mfa
                .as_mut()
                .ok_or_else(|| err(500, "MFA enrollment disappeared during login"))?;
            enrollment.last_accepted_counter = Some(counter);
        }
        user.failed_login_count = 0;
        user.failed_login_last_at = 0;
        user.locked_until = 0;
        self.users_at_mut(scope).insert(name.into(), user);
        if let Some((token_id, token)) = issued_service {
            self.store_token(token_id, token);
        }
        Ok(response)
    }

    #[allow(clippy::too_many_arguments)]
    fn role_route(
        &mut self,
        principal: Option<&Principal>,
        scope: AuthScope<'_>,
        method: &str,
        path: &str,
        body: &Value,
        now: u64,
        cluster_id: Option<&str>,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        let suffix = path
            .strip_prefix(&format!("auth/{mount}/role"))
            .ok_or_else(|| bad("invalid role route"))?
            .trim_start_matches('/');
        let (name, operation) = suffix.split_once('/').unwrap_or((suffix, ""));
        let capability = route_capability(
            method,
            suffix.is_empty() || operation == "secret-id" && method == "LIST",
        )?;
        let actor = self.permission(principal, namespace, path, capability, now)?;
        if name.is_empty() && capability == "list" {
            let keys: Vec<&str> = self
                .roles_at(scope)
                .map(|roles| roles.keys().map(String::as_str).collect())
                .unwrap_or_default();
            return Ok(response(json!({"keys": keys}), false));
        }
        if !valid_name(name) {
            return Err(bad("invalid role name"));
        }
        if capability == "update"
            && matches!(operation, "secret-id/lookup" | "secret-id-accessor/lookup")
        {
            return self.approle_secret_lookup_response(scope, name, operation, body);
        }
        let existing = self
            .roles_at(scope)
            .and_then(|roles| roles.get(name))
            .cloned();
        if operation == "token-bound-cidrs" {
            return self.approle_token_cidrs_route(scope, name, capability, body, existing);
        }
        if matches!(operation, "secret-id-bound-cidrs" | "bound-cidr-list") {
            return self.approle_secret_cidrs_route(
                scope,
                name,
                capability,
                body,
                existing,
                operation == "bound-cidr-list",
            );
        }
        if operation.is_empty() {
            if capability == "read" {
                let Some(role) = existing else {
                    return Ok(AuthResponse {
                        status: 404,
                        body: json!({"errors": []}),
                        ..empty(false)
                    });
                };
                return Ok(response(
                    json!({"local_secret_ids":security_contract::role_local_secret_ids(&role), "token_strictly_bind_ip":security_contract::role_strictly_bind_ip(&role), "secret_id_bound_cidrs":role.secret_id_bound_cidrs, "token_bound_cidrs":role.token_bound_cidrs.as_deref().unwrap_or_default(), "token_type": role.token_type.unwrap_or_default().name(), "bind_secret_id": role.bind_secret_id, "token_no_default_policy": role.token_no_default_policy.unwrap_or(false), "token_policies": role.policies, "token_ttl": role.token_ttl,
                    "token_max_ttl": role.token_max_ttl, "token_period": role.token_period,
                    "token_explicit_max_ttl": role.token_explicit_max_ttl,
                    "token_num_uses": role.token_num_uses, "secret_id_ttl": role.secret_id_ttl, "secret_id_num_uses": role.secret_id_num_uses}),
                    false,
                ));
            }
            if capability == "delete" {
                self.roles_at_mut(scope).remove(name);
                return Ok(empty(true));
            }
            if capability != "update" {
                return Err(err(405, "method not allowed"));
            }
            reject_unknown(
                body,
                &[
                    "token_type",
                    "local_secret_ids",
                    "token_strictly_bind_ip",
                    "token_bound_cidrs",
                    "secret_id_bound_cidrs",
                    "bound_cidr_list",
                    "bind_secret_id",
                    "policies",
                    "token_policies",
                    "token_no_default_policy",
                    "token_ttl",
                    "token_max_ttl",
                    "token_period",
                    "token_explicit_max_ttl",
                    "token_num_uses",
                    "secret_id_ttl",
                    "secret_id_num_uses",
                ],
            )?;
            reject_alias_pair(body, "policies", "token_policies")?;
            let is_new_role = existing.is_none();
            let mut role = existing.unwrap_or(Role {
                security: None,
                secret_id_bound_cidrs: None,
                token_bound_cidrs: None,
                token_type: None,
                role_id: random_id("role.")?,
                bind_secret_id: true,
                token_no_default_policy: Some(false),
                policies: BTreeSet::new(),
                token_ttl: 0,
                token_max_ttl: 0,
                token_period: 0,
                token_explicit_max_ttl: 0,
                token_num_uses: 0,
                secret_id_ttl: 0,
                secret_id_num_uses: 0,
                secret_ids: BTreeMap::new(),
                local_secret_ids: None,
            });
            role.bind_secret_id = boolean(body, "bind_secret_id", role.bind_secret_id)?;
            approle_no_default::update(&mut role, body)?;
            self.validate_assignment(actor, &approle_no_default::issued_policies(&role))?;
            role.token_ttl = approle_renewal::role_duration(body, "token_ttl", role.token_ttl)?;
            role.token_max_ttl =
                approle_renewal::role_duration(body, "token_max_ttl", role.token_max_ttl)?;
            role.token_period =
                approle_renewal::role_duration(body, "token_period", role.token_period)?;
            role.token_explicit_max_ttl = approle_renewal::role_duration(
                body,
                "token_explicit_max_ttl",
                role.token_explicit_max_ttl,
            )?;
            role.token_num_uses =
                approle_renewal::role_count(body, "token_num_uses", role.token_num_uses)?;
            role.secret_id_ttl =
                approle_renewal::role_duration(body, "secret_id_ttl", role.secret_id_ttl)?;
            role.secret_id_num_uses =
                approle_renewal::role_count(body, "secret_id_num_uses", role.secret_id_num_uses)?;
            approle_renewal::validate_role_limits(&role)?;
            let type_warning = approle_batch::update_role_type(&mut role, body)?;
            approle_secret_cidrs::update(&mut role, body)?;
            security_contract::update_role(&mut role, body, is_new_role)?;
            if is_new_role {
                approle_local::initialize_role(&mut role, cluster_id)?;
            }
            approle_cidrs::update(&mut role, body)?;
            self.roles_at_mut(scope).insert(name.into(), role);
            return Ok(match type_warning {
                Some(warning) => AuthResponse {
                    status: 200,
                    body: json!({"warnings":[warning]}),
                    ..empty(true)
                },
                None => empty(true),
            });
        }
        let mut role = existing.ok_or_else(|| err(404, "role not found"))?;
        match (operation, capability) {
            ("role-id", "read") => Ok(response(json!({"role_id": role.role_id}), false)),
            ("role-id", "update") => {
                reject_unknown(body, &["role_id"])?;
                let value = string_field(body, "role_id")?;
                if value.is_empty()
                    || value.len() > 256
                    || self.roles_at(scope).is_some_and(|roles| {
                        roles
                            .iter()
                            .any(|(other, role)| other != name && role.role_id == value)
                    })
                {
                    return Err(bad("invalid or duplicate role_id"));
                }
                role.role_id = value.into();
                approle_cidrs::validate_constraints(&role)?;
                self.roles_at_mut(scope).insert(name.into(), role);
                Ok(empty(true))
            }
            ("secret-id", "list") => {
                let keys: Vec<&str> = role
                    .approle_secrets()?
                    .values()
                    .filter(|secret| {
                        !secret.expires_at.is_some_and(|t| t <= now)
                            && secret.uses_remaining != Some(0)
                    })
                    .map(|secret| secret.accessor.as_str())
                    .collect();
                Ok(response(json!({"keys": keys}), false))
            }
            ("secret-id", "update") | ("custom-secret-id", "update") => {
                if !role.bind_secret_id {
                    return Err(bad("bind_secret_id is not set on the role"));
                }
                let custom = operation == "custom-secret-id";
                if custom {
                    reject_unknown(
                        body,
                        &[
                            "secret_id",
                            "metadata",
                            "ttl",
                            "num_uses",
                            "cidr_list",
                            "token_bound_cidrs",
                        ],
                    )?;
                } else {
                    reject_unknown(
                        body,
                        &[
                            "metadata",
                            "ttl",
                            "num_uses",
                            "cidr_list",
                            "token_bound_cidrs",
                        ],
                    )?;
                }
                let constraints = approle_secret_id_cidrs::issue(&role, body)?;
                let parsed_metadata = approle_metadata::parse(body)?;
                let metadata_present = parsed_metadata.is_some();
                let mut metadata =
                    approle_metadata::Metadata::new(parsed_metadata.unwrap_or_default());
                let ttl = approle_renewal::role_duration(body, "ttl", role.secret_id_ttl)?;
                let num_uses =
                    approle_renewal::role_count(body, "num_uses", role.secret_id_num_uses)?;
                if ttl > MAX_TTL
                    || role.secret_id_ttl > 0 && (ttl == 0 || ttl > role.secret_id_ttl)
                    || role.secret_id_num_uses > 0
                        && (num_uses == 0 || num_uses > role.secret_id_num_uses)
                {
                    return Err(bad("secret_id constraints exceed role limits"));
                }
                // Zero explicitly means no expiration, including when the
                // mount has a finite maximum. Positive credentials are capped
                // once at issue; future role/tune changes never rewrite them.
                let requested_ttl = ttl;
                let ttl = if ttl == 0 {
                    0
                } else {
                    ttl.min(self.auth_mount_lease_defaults(scope)?.1)
                };
                let raw = if custom {
                    let value = string_field(body, "secret_id")?;
                    if value.is_empty() || value.len() > 256 {
                        return Err(bad("secret_id must be 1 to 256 bytes"));
                    }
                    Zeroizing::new(value.to_owned())
                } else {
                    Zeroizing::new(random_id("secret.")?)
                };
                let secret_hash = hash(&raw);
                if role.approle_secrets()?.contains_key(&secret_hash) {
                    return Err(bad("secret_id already exists"));
                }
                let accessor = random_id("sa.")?;
                let expires_at = if ttl == 0 {
                    None
                } else {
                    Some(checked_expiry(now, ttl)?)
                };
                role.approle_secrets_mut()?.insert(
                    secret_hash,
                    SecretId {
                        metadata: metadata_present.then(|| metadata.take()),
                        cidr_list: constraints.source,
                        token_bound_cidrs: constraints.token,
                        issuance: Some(approle_renewal::SecretIdIssuance::new(requested_ttl, now)),
                        accessor: accessor.clone(),
                        expires_at,
                        uses_remaining: unlimited_zero(num_uses),
                    },
                );
                self.roles_at_mut(scope).insert(name.into(), role);
                Ok(response(
                    json!({"secret_id": raw.as_str(), "secret_id_accessor": accessor, "secret_id_ttl": ttl, "secret_id_num_uses": num_uses}),
                    true,
                ))
            }
            ("secret-id/destroy", "update") | ("secret-id-accessor/destroy", "update") => {
                let by_accessor = operation.starts_with("secret-id-accessor/");
                reject_unknown(
                    body,
                    if by_accessor {
                        &["secret_id_accessor"]
                    } else {
                        &["secret_id"]
                    },
                )?;
                let id = if by_accessor {
                    let wanted = string_field(body, "secret_id_accessor")?;
                    if wanted.is_empty() {
                        return Err(bad("missing secret_id_accessor"));
                    }
                    let found = role
                        .approle_secrets()?
                        .iter()
                        .find(|(_, secret)| secret.accessor == wanted)
                        .map(|(id, _)| id.clone());
                    match found {
                        Some(id) => id,
                        None => return Err(err(404, "secret_id not found")),
                    }
                } else {
                    hash(string_field(body, "secret_id")?)
                };
                if !role.approle_secrets()?.contains_key(&id) {
                    return Err(err(404, "secret_id not found"));
                }
                if let Some((mut stored_id, _)) = role.approle_secrets_mut()?.remove_entry(&id) {
                    stored_id.zeroize();
                }
                self.roles_at_mut(scope).insert(name.into(), role);
                Ok(empty(true))
            }
            _ => Err(err(404, "unsupported AppRole operation")),
        }
    }

    fn login_approle(
        &mut self,
        scope: AuthScope<'_>,
        method: &str,
        body: &Value,
        now: u64,
        origin_peer: Option<std::net::IpAddr>,
    ) -> Result<AuthResponse, AuthError> {
        let AuthScope { namespace, mount } = scope;
        if !matches!(method, "POST" | "PUT") {
            return Err(err(405, "method not allowed"));
        }
        reject_unknown(body, &["role_id", "secret_id"])?;
        // OpenBao 2.7.1 normalizes both login identifiers with Go
        // strings.TrimSpace. Preserve their interior bytes, and derive
        // consumption and identity only from the matched canonical records.
        let role_id = string_field(body, "role_id")?.trim();
        let secret_id = body.get("secret_id").and_then(Value::as_str).map(str::trim);
        if role_id.len() > 256 || secret_id.is_some_and(|value| value.len() > 256) {
            return Err(bad("invalid role or secret ID"));
        }
        let (name, mut role) = self
            .roles_at(scope)
            .and_then(|roles| roles.iter().find(|(_, role)| role.role_id == role_id))
            .map(|(name, role)| (name.clone(), role.clone()))
            .ok_or_else(|| bad("invalid role or secret ID"))?;
        let mut credential_consumption = None;
        let mut secret_constraints = None;
        let mut metadata = approle_metadata::Metadata::default();
        if role.bind_secret_id {
            let secret_id = secret_id.ok_or_else(|| bad("invalid role or secret ID"))?;
            let id = hash(secret_id);
            let secret = role
                .approle_secrets_mut()?
                .get_mut(&id)
                .ok_or_else(|| bad("invalid role or secret ID"))?;
            if secret.expires_at.is_some_and(|expiry| now >= expiry) {
                // OpenBao 2.7.1 reports an expired SecretID as an invalid
                // AppRole credential (HTTP 400), even before tidy runs.
                // Reject before consuming the SecretID or creating a token.
                return Err(bad("invalid role or secret ID"));
            }
            if secret.uses_remaining == Some(0) {
                return Err(bad("invalid role or secret ID"));
            }
            metadata = approle_metadata::Metadata::new(secret.metadata.clone().unwrap_or_default());
            let previous_secret = secret.clone();
            secret_constraints = Some(approle_secret_id_cidrs::Constraints::from_secret(secret));
            let exhausted = if let Some(remaining) = &mut secret.uses_remaining {
                *remaining -= 1;
                if *remaining > 0
                    && let Some(issuance) = secret.issuance.as_mut()
                {
                    issuance.record_use(now);
                }
                *remaining == 0
            } else {
                false
            };
            if exhausted
                && let Some((mut stored_id, _)) = role.approle_secrets_mut()?.remove_entry(&id)
            {
                stored_id.zeroize();
            }
            if previous_secret.uses_remaining.is_some() {
                credential_consumption = Some(self.approle_secret_id_consumption(
                    scope,
                    &name,
                    &role.role_id,
                    &id,
                    previous_secret,
                    role.approle_secrets()?.get(&id).cloned(),
                    now,
                )?);
            }
        }
        // Finite SID consumption is authenticated before source/subset checks.
        // A failed check carries only the existing affine consumption capsule.
        let constraints =
            approle_secret_id_cidrs::login(&role, secret_constraints.as_ref(), origin_peer)
                .and_then(|cidrs| security_contract::bind_login_ip(&role, cidrs, origin_peer));
        let bound_cidrs = match constraints {
            Ok(cidrs) => cidrs,
            Err(error) => {
                // Backend CIDR rejection consumes an authenticated finite SecretID,
                // but never publishes this failed auth candidate or a credential.
                // Service applies only the checked capsule to its admitted state.
                return Ok(AuthResponse {
                    status: error.status,
                    body: json!({"errors":[error.message]}),
                    unwrapped_json: None,
                    approle_secret_consumption: credential_consumption.map(Box::new),
                    ..empty(false)
                });
            }
        };
        metadata.insert("role_name".into(), name.clone());
        let (token_ttl, token_max_ttl) =
            self.auth_mount_token_limits(scope, role.token_ttl, role.token_max_ttl)?;
        let explicit = (role.token_explicit_max_ttl > 0)
            .then(|| checked_expiry(now, role.token_explicit_max_ttl))
            .transpose()?;
        let expiry = self.approle_token_expiry(scope, &role, now, explicit, 0, now)?;
        let issued_policies = approle_no_default::issued_policies(&role);
        let mut issued = if self.approle_uses_batch(scope, &role) {
            batch_issuance::PendingBatchGrant::response(
                batch::BatchClaims {
                    namespace_binding: None,
                    token_role: None,
                    token_api_precision: None,
                    token_api_policy_names: false,
                    public_origin: None,
                    namespace: namespace.into(),
                    policies: issued_policies.clone(),
                    metadata: metadata.0.clone(),
                    display_name: format!("approle-{name}"),
                    path: format!("auth/{mount}/login"),
                    bound_cidrs: bound_cidrs.clone(),
                    issued_at: now,
                    expires_at: expiry,
                    parent: None,
                    entity_id: None,
                },
                Some(mount.into()),
            )
        } else {
            let mut token = login_token(
                namespace,
                issued_policies,
                token_ttl,
                token_max_ttl,
                role.token_num_uses,
                format!("approle-{name}"),
                now,
            )?;
            token.bound_cidrs = bound_cidrs;
            token.period = role.token_period;
            token.max_expires_at = explicit;
            token.expires_at = Some(expiry);
            token.auth_mount = Some(mount.into());
            token.auth_provenance = Some(TokenAuthProvenance::AppRole {
                role_name: name.clone(),
                issued_metadata: Some(metadata.0.clone()),
            });
            self.issue(token, now)?
        };
        if let Some(warning) =
            self.native_issuance_warning(scope, role.token_ttl, role.token_period, expiry - now)?
        {
            issued.body["warnings"] = json!([warning]);
        }
        approle_no_default::omit_empty_token_policies(&mut issued);
        issued.body["auth"]["metadata"] = json!(metadata.0);
        issued.approle_secret_consumption = credential_consumption.map(Box::new);
        issued.login_identity = Some(LoginIdentity {
            token_api_alias: false,
            metadata: Some(metadata.take()),
            mount: mount.into(),
            alias: role_id.into(),
        });
        self.roles_at_mut(scope).insert(name, role);
        Ok(issued)
    }
}

fn base32_no_padding(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = usize::try_from((buffer >> bits) & 0x1f).unwrap_or(0);
            output.push(char::from(ALPHABET[index]));
        }
    }
    if bits > 0 {
        let index = usize::try_from((buffer << (5 - bits)) & 0x1f).unwrap_or(0);
        output.push(char::from(ALPHABET[index]));
    }
    output
}

fn totp_code(secret: &[u8], counter: u64) -> [u8; MFA_DIGITS] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0f);
    let binary = (u32::from(bytes[offset]) & 0x7f) << 24
        | u32::from(bytes[offset + 1]) << 16
        | u32::from(bytes[offset + 2]) << 8
        | u32::from(bytes[offset + 3]);
    let mut value = binary % 1_000_000;
    let mut code = [b'0'; MFA_DIGITS];
    for position in (0..MFA_DIGITS).rev() {
        code[position] = b'0' + u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
    }
    code
}

fn verify_totp(enrollment: &TotpEnrollment, supplied: &str, now: u64) -> Result<u64, AuthError> {
    if enrollment.secret.len() != MFA_SEED_BYTES
        || enrollment.period_seconds != MFA_PERIOD_SECONDS
        || usize::from(enrollment.digits) != MFA_DIGITS
        || supplied.len() != MFA_DIGITS
        || !supplied.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(denied());
    }
    let current = now / enrollment.period_seconds;
    let start = current.saturating_sub(MFA_DRIFT_STEPS);
    let end = current.saturating_add(MFA_DRIFT_STEPS);
    let mut accepted = None;
    for counter in start..=end {
        if enrollment
            .last_accepted_counter
            .is_some_and(|last| counter <= last)
        {
            continue;
        }
        let expected = totp_code(&enrollment.secret, counter);
        let comparison_key = hmac::Key::new(hmac::HMAC_SHA256, &enrollment.secret);
        let expected_tag = hmac::sign(&comparison_key, &expected);
        if hmac::verify(&comparison_key, supplied.as_bytes(), expected_tag.as_ref()).is_ok() {
            accepted = Some(accepted.map_or(counter, |found: u64| found.max(counter)));
        }
    }
    accepted.ok_or_else(denied)
}

fn route_capability(method: &str, collection: bool) -> Result<&'static str, AuthError> {
    match method {
        "GET" if collection => Ok("list"),
        "GET" => Ok("read"),
        "LIST" => Ok("list"),
        "POST" | "PUT" => Ok("update"),
        "DELETE" => Ok("delete"),
        _ => Err(err(405, "method not allowed")),
    }
}
fn reject_alias_pair(body: &Value, a: &str, b: &str) -> Result<(), AuthError> {
    if body.get(a).is_some() && body.get(b).is_some() {
        return Err(bad("conflicting aliases"));
    }
    Ok(())
}
fn normalize_ttl(
    ttl: &mut u64,
    max_ttl: &mut u64,
    default: u64,
    maximum: u64,
) -> Result<(), AuthError> {
    if *ttl == 0 {
        *ttl = default;
    }
    if *max_ttl == 0 {
        *max_ttl = maximum;
    }
    if *ttl > *max_ttl || *max_ttl > MAX_TTL {
        return Err(bad("invalid token TTL limits"));
    }
    Ok(())
}
fn login_token(
    namespace: &str,
    policies: BTreeSet<String>,
    ttl: u64,
    max_ttl: u64,
    uses: u64,
    display_name: String,
    now: u64,
) -> Result<Token, AuthError> {
    if policies.contains("root") {
        return Err(denied());
    }
    Ok(Token {
        token_api_precision: None,
        public_origin: None,
        issue_stamp: None,
        token_api_lease_ttl: None,
        token_role: None,
        bound_cidrs: Vec::new(),
        wrapping: None,
        raw_wrapped_reply_custody: None,
        entity_id: None,
        cubbyhole: cubbyhole::TokenCubbyhole::default(),
        accessor: random_id("a.")?,
        namespace: namespace.into(),
        policies,
        root: false,
        parent: None,
        created_at: now,
        expires_at: Some(checked_expiry(now, ttl)?),
        max_expires_at: Some(checked_expiry(now, max_ttl)?),
        period: 0,
        renewable: true,
        uses_remaining: unlimited_zero(uses),
        display_name,
        auth_mount: None,
        auth_origin_known: true,
        auth_cert_role: None,
        auth_cert_sha256: None,
        auth_provenance: None,
    })
}
fn token_info_observed(token: &Token, time: AuthorityTime) -> Result<Value, AuthError> {
    let mut info = token_info(token, time.seconds());
    if let Some(TokenAuthProvenance::Sdk { origin }) = &token.auth_provenance {
        origin.project_lookup(&mut info, time)?;
    }
    if let Some(lease) = &token.token_api_precision {
        let now = time.exact().ok_or_else(denied)?;
        info["issue_time"] = json!(lease.issued_at.local_rfc3339()?);
        info["ttl"] = json!(
            lease
                .expires_at
                .map(|end| end.lookup_remaining_seconds(now))
                .transpose()
                .map_err(|_| denied())?
                .unwrap_or(0)
        );
        info["expire_time"] = json!(lease.expires_at.map(Timestamp::local_rfc3339).transpose()?);
        info["creation_ttl"] = json!(lease.creation_grant.public_seconds());
        info["explicit_max_ttl"] = json!(lease.requested_explicit_max.public_seconds());
        if !lease.requested_period.is_zero() {
            info["period"] = json!(lease.requested_period.public_seconds());
        }
        if let Some(last) = lease.last_renewed_at {
            info["last_renewal"] = json!(last.local_rfc3339()?);
            info["last_renewal_time"] = json!(last.seconds());
        }
    }
    Ok(info)
}

fn token_info(token: &Token, now: u64) -> Value {
    let mut info = json!({"accessor": token.accessor, "policies": token.policies, "display_name": token.display_name,
        "creation_time": token.created_at, "ttl": token.expires_at.map(|t| t.saturating_sub(now)).unwrap_or(0),
        "expire_time": token.expires_at.map(crate::engines::timestamp),
        "expire_time_unix": token.expires_at, "explicit_max_ttl": token.max_expires_at.map(|t| t.saturating_sub(token.created_at)).unwrap_or(0),
        "num_uses": token.uses_remaining.unwrap_or(0), "renewable": token.renewable,
        "orphan": token.parent.is_none(), "type": "service", "namespace": token.namespace,
        "entity_id": token.entity_id.as_deref().unwrap_or("")});
    if let Some(TokenAuthProvenance::TokenApi {
        issued_creation_ttl: Some(ttl),
    }) = &token.auth_provenance
    {
        info["creation_ttl"] = json!(ttl);
    }
    if let Some(role) = &token.token_role {
        info["role"] = json!(role.name);
        info["path"] = json!(role.path);
    }
    if !token.bound_cidrs.is_empty() {
        info["bound_cidrs"] = json!(token.bound_cidrs);
    }
    if token.period > 0 {
        info["period"] = json!(token.period);
    }
    if let Some(metadata) = cert_metadata::snapshot(token) {
        info["meta"] = json!(metadata);
    }
    if let Some(ttl) = cert_metadata::creation_ttl(token) {
        info["creation_ttl"] = json!(ttl);
    }
    if let Some(metadata) = approle_metadata::token_metadata(token) {
        info["meta"] = json!(metadata);
    }
    if let Some(TokenAuthProvenance::Jwt { role_name }) = &token.auth_provenance {
        info["meta"] = json!({"role":role_name});
        if let Some(mount) = &token.auth_mount {
            info["path"] = json!(format!("auth/{mount}/login"));
        }
    }
    if let Some(TokenAuthProvenance::Userpass {
        username,
        issued_creation_ttl,
    }) = &token.auth_provenance
    {
        info["meta"] = json!({"username":username});
        if let Some(ttl) = issued_creation_ttl {
            info["creation_ttl"] = json!(ttl);
        }
    }
    if let Some(TokenAuthProvenance::Kerberos {
        provider,
        service_account,
        realm,
        service,
        mount_revision,
        config_revision,
    }) = &token.auth_provenance
    {
        info["meta"] = json!({
            "provider": provider,
            "service_account": service_account,
            "realm": realm,
            "service": service,
            "mount_revision": mount_revision,
            "config_revision": config_revision,
        });
    }
    if let Some(TokenAuthProvenance::RadiusNative {
        username,
        policy_metadata,
        ..
    }) = &token.auth_provenance
    {
        info["meta"] = json!({"username": username, "policies": policy_metadata});
    }
    if let Some(origin) = &token.public_origin {
        origin.project_lookup(&mut info);
        if !token.namespace.is_empty() {
            info["namespace_path"] = json!(format!("{}/", token.namespace));
        }
    }
    if let Some(stamp) = &token.issue_stamp
        && let Ok(time) = stamp.render()
    {
        info["issue_time"] = json!(time);
    }
    info
}

fn default_policy_source() -> String {
    default_policy::SOURCE.to_owned()
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let prefix = pattern.strip_suffix('*');
    let pattern = prefix.unwrap_or(pattern);
    let pattern_parts: Vec<&str> = pattern.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    if prefix.is_none() && pattern_parts.len() != path_parts.len() {
        return false;
    }
    if path_parts.len() < pattern_parts.len() {
        return false;
    }
    for (index, segment) in pattern_parts.iter().enumerate() {
        let Some(actual) = path_parts.get(index) else {
            return false;
        };
        if prefix.is_some() && index + 1 == pattern_parts.len() {
            if *segment == "+" {
                return !actual.is_empty();
            }
            return actual.starts_with(segment);
        }
        if *segment == "+" {
            if actual.is_empty() {
                return false;
            }
        } else if segment != actual {
            return false;
        }
    }
    true
}

/// Decode JSON without permitting duplicate object keys at any depth. The
/// caller owns clearing a successful Value; partial values clear on parse errors.
pub(crate) fn parse_strict_json(bytes: &[u8]) -> Result<Value, AuthError> {
    let mut parsed = serde_json::from_slice::<StrictJson>(bytes)
        .map_err(|_| bad("invalid JSON or duplicate object key"))?;
    fn finite_numbers(value: &Value) -> bool {
        match value {
            Value::Number(number) => number.as_f64().is_some_and(f64::is_finite),
            Value::Array(values) => values.iter().all(finite_numbers),
            Value::Object(values) => values.values().all(finite_numbers),
            _ => true,
        }
    }
    if !finite_numbers(&parsed.0) {
        return Err(bad("invalid JSON number"));
    }
    Ok(std::mem::take(&mut parsed.0))
}

struct StrictJson(Value);
impl Drop for StrictJson {
    fn drop(&mut self) {
        erase_parsed_json(&mut self.0);
    }
}
fn erase_parsed_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => {
            for value in values {
                erase_parsed_json(value);
            }
        }
        Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                key.zeroize();
                erase_parsed_json(&mut value);
            }
        }
        _ => {}
    }
    *value = Value::Null;
}
impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Capture actual text tokens before number or magic-map projection.
        // The public RawValue newtype also reserializes an internal Value
        // deserializer without interpreting user map keys as numeric tags.
        crate::engines::deserialize_lossless_json(deserializer).map(Self)
    }
}

fn parse_policy(input: &Value) -> Result<Policy, AuthError> {
    parse_policy_observed(input, None)
}

fn parse_policy_observed(input: &Value, at: Option<Timestamp>) -> Result<Policy, AuthError> {
    let source = if let Some(source) = input.as_str() {
        source.to_owned()
    } else {
        serde_json::to_string(input).map_err(|_| bad("invalid policy"))?
    };
    if source.len() > 256 * 1024 {
        return Err(bad("policy too large"));
    }
    let trimmed = source.trim();
    let (rules, timed_paths) = if trimmed.starts_with('{') {
        parse_json_policy(trimmed, at)?
    } else {
        parse_hcl_policy(trimmed, at)?
    };
    if rules.len() > 4096 {
        return Err(bad("too many policy rules"));
    }
    let path_compiled_at = if timed_paths { at } else { None };
    let control_groups = control_groups::collect_observed(&source, &rules, path_compiled_at)?;
    Ok(Policy {
        namespace_factory: None,
        security: None,
        expiration: None,
        path_compiled_at,
        expired_default: false,
        source,
        rules,
        control_groups,
    })
}

fn parse_json_policy(source: &str, at: Option<Timestamp>) -> Result<(Vec<Rule>, bool), AuthError> {
    let parsed = parse_strict_json(source.as_bytes())?;
    reject_unknown(&parsed, &["path"])?;
    let paths = parsed
        .get("path")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("policy path object is required"))?;
    let mut rules = Vec::new();
    let mut timed_paths = false;
    for (path, config) in paths {
        reject_unknown(
            config,
            &[
                "capabilities",
                "allowed_parameters",
                "denied_parameters",
                "required_parameters",
                "min_wrapping_ttl",
                "max_wrapping_ttl",
                "control_group",
                "expiration",
            ],
        )?;
        // The pinned parser checks template syntax and decodes typed fields
        // before expiration; only later path/capability/wrapping semantics are
        // skipped. Preserve all existing parameter validation at this stage.
        let _ = acl_template::selectors(path)?;
        let capabilities = config
            .get("capabilities")
            .map(parse_capability_array)
            .transpose()?;
        let allowed = parse_parameter_map(config.get("allowed_parameters"))?;
        let denied = parse_parameter_map(config.get("denied_parameters"))?;
        let required = parse_required_parameters(config.get("required_parameters"))?;
        let expiration = policy_expiration::path(config.get("expiration"))?;
        timed_paths |= config.get("expiration").is_some();
        if policy_expiration::expired_at_compile(expiration, at)? {
            continue;
        }
        rules.push(rule(
            path.clone(),
            capabilities.ok_or_else(|| bad("capabilities array is required"))?,
            allowed,
            denied,
            required,
            acl_wrapping::Bounds::parse(config)?,
            expiration,
        )?);
    }
    Ok((rules, timed_paths))
}

fn parse_hcl_policy(source: &str, at: Option<Timestamp>) -> Result<(Vec<Rule>, bool), AuthError> {
    let tokens = lex_hcl(source)?;
    let mut cursor = 0;
    let mut rules = Vec::new();
    let mut timed_paths = false;
    while cursor < tokens.len() {
        take(&tokens, &mut cursor, Lex::Word("path".into()))?;
        let path = take_string(&tokens, &mut cursor)?;
        let _ = acl_template::selectors(&path)?;
        take(&tokens, &mut cursor, Lex::Symbol('{'))?;
        let mut capabilities = None;
        let mut allowed = acl::ParameterMap::new();
        let mut denied = acl::ParameterMap::new();
        let mut required = BTreeSet::new();
        let mut wrapping = serde_json::Map::new();
        let mut expiration = None;
        let mut seen = BTreeSet::new();
        while tokens.get(cursor) != Some(&Lex::Symbol('}')) {
            let field = take_word(&tokens, &mut cursor)?;
            if !seen.insert(field.clone()) {
                return Err(bad("duplicate ACL rule field"));
            }
            take(&tokens, &mut cursor, Lex::Symbol('='))?;
            match field.as_str() {
                "capabilities" => {
                    capabilities = Some(parse_hcl_capabilities(&tokens, &mut cursor)?);
                }
                "allowed_parameters" => {
                    allowed = parse_hcl_parameter_map(&tokens, &mut cursor)?;
                }
                "denied_parameters" => {
                    denied = parse_hcl_parameter_map(&tokens, &mut cursor)?;
                }
                "required_parameters" => {
                    required = parse_hcl_required_parameters(&tokens, &mut cursor)?;
                }
                "min_wrapping_ttl" | "max_wrapping_ttl" => {
                    wrapping.insert(field, parse_hcl_value_at_depth(&tokens, &mut cursor, 0)?);
                }
                "control_group" => {
                    let _ = control_groups::hcl_value(&tokens, &mut cursor)?;
                }
                "expiration" => {
                    timed_paths = true;
                    let value = parse_hcl_value_at_depth(&tokens, &mut cursor, 0)?;
                    expiration = policy_expiration::path(Some(&value))?;
                }
                _ => return Err(bad("unsupported ACL rule field")),
            }
        }
        take(&tokens, &mut cursor, Lex::Symbol('}'))?;
        if policy_expiration::expired_at_compile(expiration, at)? {
            continue;
        }
        rules.push(rule(
            path,
            capabilities.ok_or_else(|| bad("capabilities array is required"))?,
            allowed,
            denied,
            required,
            acl_wrapping::Bounds::parse(&Value::Object(wrapping))?,
            expiration,
        )?);
    }
    Ok((rules, timed_paths))
}

fn parse_capability_array(value: &Value) -> Result<BTreeSet<String>, AuthError> {
    value
        .as_array()
        .ok_or_else(|| bad("capabilities array is required"))?
        .iter()
        .map(|value| match value {
            Value::String(value) => Ok(value.clone()),
            Value::Number(value) => {
                let spelling = value.to_string();
                // HCL's string decoder accepts NUMBER, but rejects FLOAT
                // before a path's expiration can cause that stanza to skip.
                if spelling
                    .bytes()
                    .any(|byte| matches!(byte, b'.' | b'e' | b'E'))
                {
                    return Err(bad("capability cannot be a floating-point number"));
                }
                Ok(spelling)
            }
            _ => Err(bad("capability must be a string")),
        })
        .collect()
}

fn parse_parameter_map(value: Option<&Value>) -> Result<acl::ParameterMap, AuthError> {
    let Some(value) = value else {
        return Ok(acl::ParameterMap::new());
    };
    let object = value
        .as_object()
        .ok_or_else(|| bad("ACL parameter rules must be an object"))?;
    if object.len() > MAX_POLICY_PARAMETER_KEYS {
        return Err(bad("too many ACL parameter rules"));
    }
    let mut result = acl::ParameterMap::new();
    for (name, values) in object {
        let name = normalize_parameter_name(name)?;
        if result.contains_key(&name) {
            return Err(bad("duplicate case-insensitive ACL parameter"));
        }
        let values = values
            .as_array()
            .ok_or_else(|| bad("ACL parameter values must be arrays"))?;
        if values.len() > MAX_POLICY_PARAMETER_VALUES {
            return Err(bad("too many ACL parameter values"));
        }
        let values = values.to_vec();
        validate_parameter_values(&values)?;
        result.insert(name, values);
    }
    Ok(result)
}

fn parse_required_parameters(value: Option<&Value>) -> Result<BTreeSet<String>, AuthError> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let values = value
        .as_array()
        .ok_or_else(|| bad("required_parameters must be an array"))?;
    if values.len() > MAX_POLICY_PARAMETER_KEYS {
        return Err(bad("too many required ACL parameters"));
    }
    values
        .iter()
        .map(|value| {
            normalize_parameter_name(
                value
                    .as_str()
                    .ok_or_else(|| bad("required parameter must be a string"))?,
            )
        })
        .collect()
}

fn parse_hcl_capabilities(
    tokens: &[Lex],
    cursor: &mut usize,
) -> Result<BTreeSet<String>, AuthError> {
    let value = parse_hcl_value(tokens, cursor)?;
    parse_capability_array(&value)
}

fn parse_hcl_parameter_map(
    tokens: &[Lex],
    cursor: &mut usize,
) -> Result<acl::ParameterMap, AuthError> {
    let value = parse_hcl_value(tokens, cursor)?;
    parse_parameter_map(Some(&value))
}

fn parse_hcl_required_parameters(
    tokens: &[Lex],
    cursor: &mut usize,
) -> Result<BTreeSet<String>, AuthError> {
    let value = parse_hcl_value(tokens, cursor)?;
    parse_required_parameters(Some(&value))
}

pub(crate) fn parse_hcl_value(tokens: &[Lex], cursor: &mut usize) -> Result<Value, AuthError> {
    parse_hcl_value_at_depth(tokens, cursor, 0)
}

fn parse_hcl_value_at_depth(
    tokens: &[Lex],
    cursor: &mut usize,
    depth: usize,
) -> Result<Value, AuthError> {
    // Bound recursion before constructing a child, not after serializing it.
    // The policy byte limit alone still permits thousands of nested arrays.
    if depth > MAX_POLICY_HCL_VALUE_DEPTH {
        return Err(bad("HCL policy value nesting exceeds bound"));
    }
    match tokens.get(*cursor).cloned() {
        Some(Lex::String(value)) => {
            *cursor += 1;
            Ok(Value::String(value))
        }
        Some(Lex::Number(value)) => {
            *cursor += 1;
            Ok(Value::Number(value.into()))
        }
        Some(Lex::SignedNumber(value)) => {
            *cursor += 1;
            Ok(Value::Number(value.into()))
        }
        Some(Lex::Word(value)) if matches!(value.as_str(), "true" | "false" | "null") => {
            *cursor += 1;
            Ok(match value.as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                _ => Value::Null,
            })
        }
        Some(Lex::Symbol('[')) => {
            *cursor += 1;
            let mut values = Vec::new();
            while tokens.get(*cursor) != Some(&Lex::Symbol(']')) {
                values.push(parse_hcl_value_at_depth(tokens, cursor, depth + 1)?);
                if tokens.get(*cursor) == Some(&Lex::Symbol(',')) {
                    *cursor += 1;
                } else if tokens.get(*cursor) != Some(&Lex::Symbol(']')) {
                    return Err(bad("malformed HCL value array"));
                }
            }
            *cursor += 1;
            Ok(Value::Array(values))
        }
        Some(Lex::Symbol('{')) => {
            *cursor += 1;
            let mut values = serde_json::Map::new();
            while tokens.get(*cursor) != Some(&Lex::Symbol('}')) {
                let key = take_hcl_key(tokens, cursor)?;
                if values.contains_key(&key) {
                    return Err(bad("duplicate HCL object key"));
                }
                take(tokens, cursor, Lex::Symbol('='))?;
                values.insert(key, parse_hcl_value_at_depth(tokens, cursor, depth + 1)?);
                if tokens.get(*cursor) == Some(&Lex::Symbol(',')) {
                    *cursor += 1;
                }
            }
            *cursor += 1;
            Ok(Value::Object(values))
        }
        _ => Err(bad("unsupported HCL policy value")),
    }
}

fn take_hcl_key(tokens: &[Lex], cursor: &mut usize) -> Result<String, AuthError> {
    match tokens.get(*cursor) {
        Some(Lex::String(value)) | Some(Lex::Word(value)) => {
            *cursor += 1;
            Ok(value.clone())
        }
        _ => Err(bad("HCL object key must be a string or identifier")),
    }
}

fn take_word(tokens: &[Lex], cursor: &mut usize) -> Result<String, AuthError> {
    if let Some(Lex::Word(value)) = tokens.get(*cursor) {
        *cursor += 1;
        Ok(value.clone())
    } else {
        Err(bad("HCL identifier required"))
    }
}

fn normalize_parameter_name(value: &str) -> Result<String, AuthError> {
    if value.is_empty()
        || value.len() > 128
        || value.chars().any(char::is_control)
        || !value.is_ascii()
    {
        return Err(bad("invalid ACL parameter name"));
    }
    Ok(value.to_ascii_lowercase())
}

fn validate_parameter_values(values: &[Value]) -> Result<(), AuthError> {
    for value in values {
        let encoded = serde_json::to_vec(value).map_err(|_| bad("invalid ACL parameter value"))?;
        if encoded.len() > MAX_POLICY_PARAMETER_VALUE_BYTES {
            return Err(bad("ACL parameter value exceeds bound"));
        }
    }
    Ok(())
}

fn validate_parameter_map(values: &acl::ParameterMap) -> Result<(), AuthError> {
    if values.len() > MAX_POLICY_PARAMETER_KEYS {
        return Err(bad("too many ACL parameter rules"));
    }
    for (name, entries) in values {
        if normalize_parameter_name(name)? != *name || entries.len() > MAX_POLICY_PARAMETER_VALUES {
            return Err(bad("invalid persisted ACL parameter rule"));
        }
        validate_parameter_values(entries)?;
    }
    Ok(())
}

fn rule(
    path: String,
    capabilities: BTreeSet<String>,
    allowed_parameters: acl::ParameterMap,
    denied_parameters: acl::ParameterMap,
    required_parameters: BTreeSet<String>,
    wrapping: acl_wrapping::Bounds,
    expiration: Option<policy_expiration::Deadline>,
) -> Result<Rule, AuthError> {
    acl_template::validate_policy_path(&path)?;
    wrapping.validate()?;
    if capabilities
        .iter()
        .any(|capability| !CAPABILITIES.contains(&capability.as_str()))
    {
        return Err(bad("unsupported ACL capability"));
    }
    validate_parameter_map(&allowed_parameters)?;
    validate_parameter_map(&denied_parameters)?;
    if required_parameters.len() > MAX_POLICY_PARAMETER_KEYS
        || required_parameters
            .iter()
            .any(|name| normalize_parameter_name(name).is_err())
    {
        return Err(bad("invalid required ACL parameter"));
    }
    Ok(Rule {
        expiration,
        path,
        capabilities,
        allowed_parameters,
        denied_parameters,
        required_parameters,
        min_wrapping_ttl: wrapping.min,
        max_wrapping_ttl: wrapping.max,
    })
}

#[derive(Clone, PartialEq)]
pub(crate) enum Lex {
    Word(String),
    String(String),
    Number(u64),
    SignedNumber(i64),
    Symbol(char),
}
fn take(tokens: &[Lex], cursor: &mut usize, wanted: Lex) -> Result<(), AuthError> {
    if tokens.get(*cursor) != Some(&wanted) {
        return Err(bad("unsupported or malformed HCL policy"));
    }
    *cursor += 1;
    Ok(())
}
fn take_string(tokens: &[Lex], cursor: &mut usize) -> Result<String, AuthError> {
    if let Some(Lex::String(value)) = tokens.get(*cursor) {
        *cursor += 1;
        Ok(value.clone())
    } else {
        Err(bad("quoted string required in HCL policy"))
    }
}
pub(crate) fn lex_hcl(source: &str) -> Result<Vec<Lex>, AuthError> {
    let bytes = source.as_bytes();
    let mut index = 0;
    let mut result = Vec::new();
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index] == b'#' || bytes[index..].starts_with(b"//") {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if bytes[index..].starts_with(b"/*") {
            index += 2;
            while index + 1 < bytes.len() && !bytes[index..].starts_with(b"*/") {
                index += 1;
            }
            if index + 1 >= bytes.len() {
                return Err(bad("unterminated HCL comment"));
            }
            index += 2;
            continue;
        }
        if b"{}[]=,".contains(&bytes[index]) {
            result.push(Lex::Symbol(bytes[index] as char));
            index += 1;
            continue;
        }
        if bytes[index] == b'"' {
            let start = index;
            index += 1;
            let mut escaped = false;
            while index < bytes.len() {
                if bytes[index] == b'"' && !escaped {
                    break;
                }
                escaped = bytes[index] == b'\\' && !escaped;
                index += 1;
            }
            if index >= bytes.len() {
                return Err(bad("unterminated HCL string"));
            }
            index += 1;
            let value: String = serde_json::from_str(&source[start..index])
                .map_err(|_| bad("invalid HCL string escape"))?;
            result.push(Lex::String(value));
            continue;
        }
        if bytes[index].is_ascii_alphabetic() || bytes[index] == b'_' {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'_' | b'-'))
            {
                index += 1;
            }
            result.push(Lex::Word(source[start..index].into()));
            continue;
        }
        if matches!(bytes[index], b'-' | b'+')
            && bytes.get(index + 1).is_some_and(u8::is_ascii_digit)
        {
            let start = index;
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            let value = token_duration::signed_int(&source[start..index], false)
                .map_err(|_| bad("HCL signed integer exceeds supported range"))?;
            result.push(Lex::SignedNumber(value));
            continue;
        }
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            let value = source[start..index]
                .parse::<u64>()
                .map_err(|_| bad("HCL integer exceeds supported range"))?;
            result.push(Lex::Number(value));
            continue;
        }
        return Err(bad("unsupported character in HCL policy"));
    }
    Ok(result)
}

#[path = "auth_password_policy.rs"]
mod password_policy;

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;

// A bounded issuer reference is metadata, not a reusable execution Principal.
pub(crate) struct LeaseIssuer {
    pub(crate) expires_at: Option<u64>,
    pub(crate) precise_expires_at: Option<Timestamp>,
    pub(crate) entity_id: Option<String>,
}
impl AuthState {
    #[cfg(test)]
    pub(crate) fn lease_issuer_by_digest(
        &self,
        id: &str,
        namespace: &str,
        now: u64,
    ) -> Option<LeaseIssuer> {
        self.lease_issuer_by_digest_observed(id, namespace, AuthorityTime::Coarse(now))
    }

    pub(crate) fn lease_issuer_by_digest_observed(
        &self,
        id: &str,
        namespace: &str,
        time: AuthorityTime,
    ) -> Option<LeaseIssuer> {
        self.require_active_namespace(namespace).ok()?;
        let token = self.active_token_observed(id, time, true).ok()?;
        if !token.root && token.namespace != namespace {
            return None;
        }
        let mut expires = token.expires_at;
        let mut precise_expires = token
            .token_api_precision
            .as_ref()
            .and_then(|lease| lease.expires_at);
        let mut parent = token.parent.as_deref();
        // active_token already rejected cycles, missing or expired ancestors.
        while let Some(id) = parent {
            let ancestor = self.tokens.get(id)?;
            if let Some(limit) = ancestor.expires_at {
                expires = Some(expires.map_or(limit, |current| current.min(limit)));
            }
            if let Some(limit) = ancestor
                .token_api_precision
                .as_ref()
                .and_then(|lease| lease.expires_at)
            {
                precise_expires = Some(precise_expires.map_or(limit, |current| current.min(limit)));
            }
            parent = ancestor.parent.as_deref();
        }
        if precise_expires.is_some() {
            let mut cursor = Some(token);
            while let Some(current) = cursor {
                if current.token_api_precision.is_none()
                    && let Some(coarse) = current.expires_at
                {
                    let bound = Timestamp::whole(coarse).ok()?;
                    precise_expires = Some(precise_expires?.min(bound));
                }
                cursor = current.parent.as_deref().and_then(|id| self.tokens.get(id));
            }
            time.exact()?;
        }
        Some(LeaseIssuer {
            expires_at: expires,
            precise_expires_at: precise_expires,
            entity_id: token.entity_id.clone(),
        })
    }
}

#[path = "auth_userpass_password_semantics.rs"]
mod userpass_password_semantics;

#[path = "auth_userpass_bcrypt.rs"]
mod userpass_bcrypt;

#[path = "auth_batch.rs"]
mod batch;
#[cfg(feature = "native-v6-storage")]
pub(crate) use batch::NativeBatchIssuerOwner;
#[path = "auth_batch_namespace.rs"]
pub(crate) mod batch_namespace;
#[path = "auth_namespace_deletion.rs"]
pub(crate) mod namespace_deletion;
#[path = "auth_namespace_sdk_cleanup.rs"]
pub(crate) mod namespace_sdk_cleanup;
#[cfg(test)]
pub(crate) use batch::{BatchClaims, BatchKeyAuthority};
#[path = "auth_batch_issuance.rs"]
mod batch_issuance;
#[path = "auth_batch_principal.rs"]
mod batch_principal;
#[path = "auth_forward_actor.rs"]
mod forward_actor;
#[path = "auth_lease_owner.rs"]
mod lease_owner;
pub(crate) use forward_actor::ForwardActorWitness;

pub(crate) use batch_principal::{AcceptedSdkLeaseIssuer, ResolvedLeaseOwner};
pub(crate) use lease_owner::{BatchLeaseClaims, LeaseOwner, ServiceOwnerProfile};
#[cfg(test)]
#[path = "auth_batch_principal_tests.rs"]
mod batch_principal_tests;

#[cfg(test)]
#[path = "auth_batch_issuance_tests.rs"]
mod batch_issuance_tests;

#[path = "auth_approle_batch.rs"]
mod approle_batch;
#[path = "auth_approle_local.rs"]
pub(crate) mod approle_local;
pub(crate) use approle_batch::AppRoleSecretIdConsumption;
#[cfg(test)]
#[path = "auth_approle_batch_tests.rs"]
mod approle_batch_tests;

#[cfg(test)]
#[path = "auth_jwt_batch_tests.rs"]
mod jwt_batch_tests;

#[path = "auth_approle_cidrs.rs"]
mod approle_cidrs;
#[cfg(test)]
#[path = "auth_approle_cidrs_tests.rs"]
mod approle_cidrs_tests;

#[path = "auth_approle_secret_cidrs.rs"]
mod approle_secret_cidrs;
#[cfg(test)]
#[path = "auth_approle_secret_cidrs_tests.rs"]
mod approle_secret_cidrs_tests;

#[path = "auth_approle_secret_id_cidrs.rs"]
mod approle_secret_id_cidrs;
#[cfg(test)]
#[path = "auth_approle_secret_id_cidrs_tests.rs"]
mod approle_secret_id_cidrs_tests;

#[path = "auth_approle_metadata.rs"]
mod approle_metadata;
#[cfg(test)]
#[path = "auth_approle_metadata_tests.rs"]
mod approle_metadata_tests;

#[cfg(test)]
#[path = "auth_cert_batch_tests.rs"]
mod cert_batch_tests;

#[cfg(test)]
#[path = "auth_cert_ttl_tests.rs"]
mod cert_ttl_tests;

#[cfg(test)]
#[path = "auth_cert_metadata_tests.rs"]
mod cert_metadata_tests;

#[cfg(test)]
#[path = "auth_cert_validity_tests.rs"]
mod cert_validity_tests;

#[path = "auth_public_origin.rs"]
mod public_origin;
#[cfg(test)]
#[path = "auth_token_renew_target_tests.rs"]
mod token_renew_target_tests;

#[cfg(test)]
mod sdk_request_path_tests {
    use super::*;
    #[test]
    fn sdk_auth100_literal_request_star_never_becomes_an_acl_pattern() {
        assert!(validate_path("auth/sdk/root*literal", false).is_ok());
        assert!(validate_path("auth/sdk/root/用户", false).is_ok());
        assert!(validate_path("auth/sdk/root*literal", true).is_err());
        assert!(!path_matches(
            "auth/sdk/root-exact",
            "auth/sdk/root*literal"
        ));
        assert!(!path_matches("auth/sdk/private", "auth/sdk/*"));
        assert!(path_matches("auth/sdk/root*", "auth/sdk/root*literal"));
        assert!(path_matches("auth/sdk/root/+", "auth/sdk/root/用户"));
        for path in [
            "auth//sdk",
            "auth/sdk/../private",
            "auth/sdk/%2e",
            "auth/sdk/\\private",
        ] {
            assert!(validate_path(path, false).is_err());
        }
    }
}

#[path = "auth_token_provenance_json.rs"]
mod token_provenance_json;

#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_v6_routes.rs"]
mod native_v6_routes;

#[cfg(feature = "native-v6-storage")]
pub(crate) use native_v6_routes::NativeV6CertLifetime;

#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_userpass.rs"]
mod native_userpass;
#[cfg(feature = "native-v6-storage")]
pub(crate) use native_userpass::NativeUserpassOwner;

#[cfg(feature = "native-v6-storage")]
#[path = "auth_native_jwt.rs"]
mod native_jwt;
#[cfg(feature = "native-v6-storage")]
pub(crate) use native_jwt::NativeJwtOwner;

#[cfg(test)]
#[path = "auth_lossless_json_tests.rs"]
mod lossless_json_tests;

impl AuthState {
    pub(crate) fn has_lossless_json_state(&self) -> bool {
        self.control_groups.has_lossless_json_state()
            || self.policies.values().flat_map(BTreeMap::values).any(|policy| {
                policy.rules.iter().any(|rule| {
                    rule.allowed_parameters.values().chain(rule.denied_parameters.values())
                        .flatten().any(heptabao_domain::json::requires_lossless_format)
                })
            })
            || self.tokens.values().any(|token| {
                token.cubbyhole.has_lossless_json_state()
                    || token.wrapping.as_ref().is_some_and(wrapping::WrappedResponse::has_lossless_json_state)
                    || matches!(&token.auth_provenance, Some(TokenAuthProvenance::Sdk { origin }) if origin.has_lossless_json_state())
            })
    }
}

#[cfg(feature = "native-v6-storage")]
impl AuthState {
    /// Validate the exact delta generated by actual finite-use authentication.
    /// The original affine Principal retains the post-decrement token snapshot;
    /// no bearer is parsed again, no Principal is minted and no ACL is granted.
    pub(super) fn validate_native_consumed_auth_candidate(
        &self,
        principal: &Principal,
        candidate: &AuthState,
        time: AuthorityTime,
    ) -> Result<(), AuthError> {
        if !principal.consumed_use() || principal.original_request_clock().is_none() {
            return Err(err(503, "original consumed authentication is unavailable"));
        }
        let time = principal.request_authority_time(time)?;
        let source = self.active_token_observed(&principal.digest, time, true)?;
        token_cidrs::check(&source.bound_cidrs, principal.origin_peer)?;
        let snapshot = principal.service_token().ok_or_else(denied)?;
        let remaining = source.uses_remaining.ok_or_else(denied)?;
        if remaining == 0 {
            return Err(denied());
        }
        let mut expected = self.clone();
        let token = expected
            .tokens
            .get_mut(&principal.digest)
            .ok_or_else(denied)?;
        token.uses_remaining = Some(remaining - 1);
        let bytes = crate::secret_serde::to_vec(token, crate::MAX_APPLICATION_STATE_BYTES)
            .map_err(|_| err(503, "authentication consumption snapshot rejected"))?;
        let original = crate::secret_serde::to_vec(snapshot, crate::MAX_APPLICATION_STATE_BYTES)
            .map_err(|_| err(503, "authentication consumption snapshot rejected"))?;
        if bytes.as_slice() != original.as_slice() {
            return Err(denied());
        }
        if token.uses_remaining == Some(0) {
            token.cubbyhole = cubbyhole::TokenCubbyhole::default();
            token.wrapping = None;
            if let Some(custody) = &mut token.raw_wrapped_reply_custody {
                custody.consume();
            }
        }
        let expected = crate::secret_serde::to_vec(&expected, crate::MAX_APPLICATION_STATE_BYTES)
            .map_err(|_| err(503, "authentication consumption owner rejected"))?;
        let actual = crate::secret_serde::to_vec(candidate, crate::MAX_APPLICATION_STATE_BYTES)
            .map_err(|_| err(503, "authentication consumption owner rejected"))?;
        if expected.as_slice() != actual.as_slice() {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "auth_security_contract_tests.rs"]
mod security_contract_tests;
