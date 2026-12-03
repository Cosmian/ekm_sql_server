//! Cosmian KMS client integration for the EKM provider.
//!
//! This module handles:
//! - Constructing a [`KmsClient`] with mTLS authentication (cached per username)
//! - Validating that the SQL Server username matches the client certificate's
//!   Subject CN or Subject Alternative Name
//! - Creating symmetric (AES) and asymmetric (RSA) keys on the Cosmian KMS
//! - Converting KMS unique identifiers to/from SQL Server key thumbprints
//! - Encrypting / decrypting data entirely server-side via KMIP
//!
//! RSA operations use the Cosmian KMS KMIP `Encrypt`/`Decrypt` endpoints with
//! RSA-OAEP-SHA256 parameters.  The public key is addressed as
//! `<private_key_uuid>_pk`; the private key UUID is used for decryption.
//!
//! All KMIP operations are **async** internally; this module drives them on
//! a shared process-wide `tokio::runtime::Runtime` so the synchronous EKM entry points
//! in `lib.rs` can call them directly.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use crate::config::{ClientCertEntry, KmsConfig};
use cosmian_kms_client::{
    KmsClient, KmsClientConfig,
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, CreateKeyPair},
        kmip_types::{CryptographicAlgorithm, Name, NameType},
    },
    reexport::cosmian_http_client::{AuthVerifierLoginStep, HttpClientConfig, auth_verifier_login},
};
use tracing::info;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors that can occur during KMS operations.
#[derive(Debug)]
pub enum KmsError {
    /// No `[[kms.certificates]]` entry found for this SQL login.
    NoCertForUser(String),
    /// Could not read or parse the client certificate PEM file.
    CertReadError(String),
    /// The certificate's Subject CN / SAN does not match the SQL login.
    CnMismatch { expected: String, found: String },
    /// `KmsClient` construction failed (network / TLS error).
    ClientBuildError(String),
    /// KMIP Create / CreateKeyPair failed.
    CreateKeyError(String),
    /// The unique identifier returned by the KMS is not a valid UUID.
    InvalidUniqueId(String),
    /// A required configuration value is missing.
    ConfigError(String),
    /// KMIP Destroy / Revoke failed.
    DestroyKeyError(String),
    /// KMIP GetAttributes / Get failed.
    GetKeyError(String),
    /// KMIP Encrypt failed.
    EncryptError(String),
    /// KMIP Decrypt failed.
    DecryptError(String),
    /// KMIP Export failed.
    ExportError(String),
    /// Auth Verifier login failed (wrong credentials, TOTP required, network error).
    AuthFailed(String),
}

impl std::fmt::Display for KmsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCertForUser(u) => {
                write!(f, "no client certificate configured for user '{u}'")
            }
            Self::CertReadError(e) => write!(f, "failed to read client certificate: {e}"),
            Self::CnMismatch { expected, found } => {
                write!(
                    f,
                    "certificate CN/SAN mismatch: expected '{expected}', found '{found}'"
                )
            }
            Self::ClientBuildError(e) => write!(f, "failed to build KMS client: {e}"),
            Self::CreateKeyError(e) => write!(f, "key creation failed on KMS: {e}"),
            Self::InvalidUniqueId(e) => write!(f, "invalid unique identifier from KMS: {e}"),
            Self::ConfigError(e) => write!(f, "KMS configuration error: {e}"),
            Self::DestroyKeyError(e) => write!(f, "key destruction failed on KMS: {e}"),
            Self::GetKeyError(e) => write!(f, "get key info failed on KMS: {e}"),
            Self::EncryptError(e) => write!(f, "encryption failed on KMS: {e}"),
            Self::DecryptError(e) => write!(f, "decryption failed on KMS: {e}"),
            Self::ExportError(e) => write!(f, "key export failed on KMS: {e}"),
            Self::AuthFailed(e) => write!(f, "Auth Verifier authentication failed: {e}"),
        }
    }
}

impl std::error::Error for KmsError {}

// ---------------------------------------------------------------------------
// Certificate identity validation
// ---------------------------------------------------------------------------

/// Validates that the client certificate's Subject CN or Subject Alternative
/// Names contain the expected `username` (case-insensitive comparison).
fn validate_cert_identity(cert_path: &str, expected_username: &str) -> Result<(), KmsError> {
    use x509_cert::Certificate;
    use x509_cert::der::DecodePem;

    let pem_data = std::fs::read_to_string(cert_path)
        .map_err(|e| KmsError::CertReadError(format!("{cert_path}: {e}")))?;

    let cert = Certificate::from_pem(pem_data.as_bytes())
        .map_err(|e| KmsError::CertReadError(format!("PEM parse error for {cert_path}: {e}")))?;

    // ---- Check Subject CN (OID 2.5.4.3) ----
    for rdn in cert.tbs_certificate.subject.0.iter() {
        for atv in rdn.0.iter() {
            // CN OID = 2.5.4.3
            if atv.oid.to_string() == "2.5.4.3" {
                // DER value octets for UTF8String / PrintableString are the
                // raw string bytes — safe to interpret as UTF-8.
                if let Ok(cn) = std::str::from_utf8(atv.value.value())
                    && cn.eq_ignore_ascii_case(expected_username)
                {
                    info!(cert_path, cn, "certificate CN matches username");
                    return Ok(());
                }
            }
        }
    }

    // ---- Check Subject Alternative Names (OID 2.5.29.17) ----
    // Best-effort: scan the raw DER extension value for the username as an
    // ASCII substring.  DNS names and email addresses are IA5String-encoded
    // inside DER GeneralName entries, so an ASCII username will appear
    // verbatim in the byte stream.
    if let Some(extensions) = &cert.tbs_certificate.extensions {
        for ext in extensions.iter() {
            if ext.extn_id.to_string() == "2.5.29.17" {
                let san_text = String::from_utf8_lossy(ext.extn_value.as_bytes());
                if san_text
                    .to_lowercase()
                    .contains(&expected_username.to_lowercase())
                {
                    info!(
                        cert_path,
                        expected_username, "certificate SAN contains username"
                    );
                    return Ok(());
                }
            }
        }
    }

    // Collect CNs found for a helpful error message.
    let found_cns: Vec<String> = cert
        .tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|atv| atv.oid.to_string() == "2.5.4.3")
        .filter_map(|atv| {
            std::str::from_utf8(atv.value.value())
                .ok()
                .map(String::from)
        })
        .collect();

    Err(KmsError::CnMismatch {
        expected: expected_username.to_string(),
        found: if found_cns.is_empty() {
            "(no CN found in certificate)".to_string()
        } else {
            found_cns.join(", ")
        },
    })
}

// ---------------------------------------------------------------------------
// Shared tokio runtime
// ---------------------------------------------------------------------------

/// Process-wide runtime that drives every KMS call.
///
/// The `KmsClient`s are cached and keep HTTP connections alive in their pool; the task that
/// serves such a connection runs on the runtime that opened it. A runtime created and dropped
/// per call killed those tasks, and the next call reusing the pooled connection failed with
/// `DispatchGone` ("runtime dropped the dispatch task").
fn runtime() -> std::io::Result<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let rt = tokio::runtime::Runtime::new()?;
    Ok(RUNTIME.get_or_init(|| rt))
}

// ---------------------------------------------------------------------------
// KMS client construction and caching
// ---------------------------------------------------------------------------

/// Per-username KMS client cache.  Each entry is an `Arc<KmsClient>` so
/// callers can cheaply clone the reference without rebuilding the HTTP stack.
static KMS_CLIENT_CACHE: OnceLock<RwLock<HashMap<String, Arc<KmsClient>>>> = OnceLock::new();

/// The process-wide per-username client cache.
fn client_cache() -> &'static RwLock<HashMap<String, Arc<KmsClient>>> {
    KMS_CLIENT_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Return a cached `Arc<KmsClient>` for the given username, building one if
/// this is the first use.
fn get_kms_client(
    kms_config: &KmsConfig,
    cert_entry: &ClientCertEntry,
) -> Result<Arc<KmsClient>, KmsError> {
    let cache = client_cache();
    let key = cert_entry.username.clone();

    // Fast path: already cached.
    {
        let guard = cache
            .read()
            .map_err(|_| KmsError::ClientBuildError("client cache lock poisoned".into()))?;
        if let Some(client) = guard.get(&key) {
            return Ok(Arc::clone(client));
        }
    }

    // Slow path: build, then insert.
    let client = Arc::new(build_kms_client(kms_config, cert_entry)?);
    {
        let mut guard = cache
            .write()
            .map_err(|_| KmsError::ClientBuildError("client cache lock poisoned".into()))?;
        guard.insert(key, Arc::clone(&client));
    }
    Ok(client)
}

/// Build a `KmsClient` configured for mTLS using the given certificate entry.
fn build_kms_client(
    kms_config: &KmsConfig,
    cert_entry: &ClientCertEntry,
) -> Result<KmsClient, KmsError> {
    let server_url = kms_config
        .server_url
        .as_deref()
        .ok_or_else(|| KmsError::ConfigError("kms.server_url not set in config.toml".into()))?;

    let http_config = HttpClientConfig {
        server_url: server_url.to_string(),
        accept_invalid_certs: kms_config.accept_invalid_certs,
        tls_client_pem_cert_path: Some(cert_entry.client_cert.clone()),
        tls_client_pem_key_path: Some(cert_entry.client_key.clone()),
        ..Default::default()
    };

    new_kms_client(http_config)
}

/// Build a `KmsClient` from an HTTP configuration.
fn new_kms_client(http_config: HttpClientConfig) -> Result<KmsClient, KmsError> {
    let config = KmsClientConfig {
        http_config,
        print_json: Some(false),
        ..Default::default()
    };

    KmsClient::new_with_config(config).map_err(|e| KmsError::ClientBuildError(e.to_string()))
}

/// The `[[kms.certificates]]` entry of a SQL login (case-insensitive), if any.
fn find_cert_entry<'a>(kms_config: &'a KmsConfig, username: &str) -> Option<&'a ClientCertEntry> {
    kms_config
        .certificates
        .iter()
        .find(|c| c.username.eq_ignore_ascii_case(username))
}

/// Return the KMS client of a SQL login.
///
/// A login with a `[[kms.certificates]]` entry gets an mTLS client, after checking that the
/// certificate identity matches the login. Any other login must have signed in with
/// [`login_with_password`] when its session was opened; that call cached its client.
pub fn client_for_user(kms_config: &KmsConfig, username: &str) -> Result<Arc<KmsClient>, KmsError> {
    if let Some(cert_entry) = find_cert_entry(kms_config, username) {
        validate_cert_identity(&cert_entry.client_cert, username)?;
        return get_kms_client(kms_config, cert_entry);
    }
    client_cache()
        .read()
        .map_err(|_| KmsError::ClientBuildError("client cache lock poisoned".into()))?
        .get(username)
        .cloned()
        .ok_or_else(|| KmsError::NoCertForUser(username.to_string()))
}

/// Authenticate a SQL login with the `IDENTITY` / `SECRET` of its credential.
///
/// - A login with a `[[kms.certificates]]` entry authenticates with mTLS; the password is ignored.
/// - Otherwise the user and password are checked by the Auth Verifier of `[kms.auth_verifier]`.
///   On success the JWT it returns is used toward the KMS, in a client cached for the login
///   (replacing the previous one, so each session open refreshes the token).
pub fn login_with_password(
    kms_config: &KmsConfig,
    username: &str,
    password: &str,
) -> Result<(), KmsError> {
    if find_cert_entry(kms_config, username).is_some() {
        return Ok(());
    }
    let auth_verifier = kms_config
        .auth_verifier
        .as_ref()
        .ok_or_else(|| KmsError::NoCertForUser(username.to_string()))?;
    let server_url = kms_config
        .server_url
        .as_deref()
        .ok_or_else(|| KmsError::ConfigError("kms.server_url not set in config.toml".into()))?;

    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| KmsError::AuthFailed(format!("tokio runtime: {e}")))?;
    let step = rt
        .block_on(auth_verifier_login(
            auth_verifier,
            username,
            password,
            kms_config.accept_invalid_certs,
            None,
        ))
        .map_err(|e| KmsError::AuthFailed(e.to_string()))?;
    let jwt = match step {
        AuthVerifierLoginStep::Authenticated(jwt) => jwt,
        AuthVerifierLoginStep::TotpRequired => {
            return Err(KmsError::AuthFailed("TOTP not supported".into()));
        }
    };

    let client = Arc::new(new_kms_client(HttpClientConfig {
        server_url: server_url.to_string(),
        accept_invalid_certs: kms_config.accept_invalid_certs,
        access_token: Some(jwt),
        ..Default::default()
    })?);
    client_cache()
        .write()
        .map_err(|_| KmsError::ClientBuildError("client cache lock poisoned".into()))?
        .insert(username.to_string(), client);
    info!(username, "Auth Verifier login succeeded");
    Ok(())
}

// ---------------------------------------------------------------------------
// UUID ↔ thumbprint byte conversion
// ---------------------------------------------------------------------------

/// Parse a UUID string (with or without hyphens) into 16 raw bytes.
///
/// The Cosmian KMS returns object unique identifiers as UUID strings;
/// SQL Server expects a 16-byte opaque thumbprint.
pub fn uuid_str_to_bytes(uuid_str: &str) -> Result<[u8; 16], KmsError> {
    let hex: String = uuid_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return Err(KmsError::InvalidUniqueId(format!(
            "expected 32 hex digits, got {} from '{uuid_str}'",
            hex.len()
        )));
    }
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| KmsError::InvalidUniqueId(e.to_string()))?;
    }
    Ok(bytes)
}

/// Convert 16 thumbprint bytes back to a UUID string (for KMS
/// operations such as Encrypt/Decrypt/Destroy).
pub fn thumbprint_to_uuid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 {
        return None;
    }
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

// ---------------------------------------------------------------------------
// Key creation
// ---------------------------------------------------------------------------

/// Create a key on the Cosmian KMS.
///
/// For symmetric algorithms (AES), uses KMIP `Create` with
/// `ObjectType::SymmetricKey`.  For asymmetric algorithms (RSA), uses KMIP
/// `CreateKeyPair` and returns the **private key** unique identifier as the
/// thumbprint.
///
/// Returns a 16-byte thumbprint derived from the KMS unique identifier.
pub fn create_key(
    kms_config: &KmsConfig,
    username: &str,
    key_name: &str,
    is_symmetric: bool,
    bit_len: u32,
) -> Result<[u8; 16], KmsError> {
    // 1. KMS client for this SQL login (mTLS, or the Auth Verifier JWT; cached per username)
    let kms_client = client_for_user(kms_config, username)?;

    // 2. Create key via KMIP (sync wrapper around async operations)
    let rt = runtime()
        .map_err(|e| KmsError::CreateKeyError(format!("tokio runtime: {e}")))?;

    let unique_id = if is_symmetric {
        rt.block_on(create_symmetric_key(&kms_client, key_name, bit_len))?
    } else {
        rt.block_on(create_asymmetric_key_pair(&kms_client, key_name, bit_len))?
    };

    info!(
        unique_id = %unique_id,
        key_name,
        username,
        is_symmetric,
        bit_len,
        "Key created on Cosmian KMS"
    );

    // 3. Convert the KMIP unique-ID (UUID string) to a 16-byte thumbprint
    uuid_str_to_bytes(&unique_id)
}

// ---------------------------------------------------------------------------
// KMIP async helpers
// ---------------------------------------------------------------------------

/// KMIP `Name` attribute holding a `PROVIDER_KEY_NAME`.
fn key_names(name: String) -> Option<Vec<Name>> {
    Some(vec![Name {
        name_value: name,
        name_type: NameType::UninterpretedTextString,
    }])
}

/// KMIP `Create` request of a symmetric (AES) key. The `PROVIDER_KEY_NAME` is its KMIP `Name`
/// and also a tag (older providers set only the tag).
pub(crate) fn symmetric_create_request(key_name: &str, bit_len: u32) -> Result<Create, KmsError> {
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(bit_len as i32),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        object_type: Some(ObjectType::SymmetricKey),
        name: key_names(key_name.to_owned()),
        ..Default::default()
    };
    attributes
        .set_tags(VENDOR_ID_COSMIAN, [key_name])
        .map_err(|e| KmsError::CreateKeyError(e.to_string()))?;

    Ok(Create {
        object_type: ObjectType::SymmetricKey,
        attributes,
        protection_storage_masks: None,
    })
}

/// KMIP `CreateKeyPair` request of an RSA key pair. The private key is named
/// `PROVIDER_KEY_NAME`, the public key `<PROVIDER_KEY_NAME>_pk`; the tag goes on both. The
/// usage masks are per key: the KMS ignores a mask in the common attributes, and a FIPS KMS
/// refuses a key pair without one.
pub(crate) fn rsa_create_key_pair_request(
    key_name: &str,
    bit_len: u32,
) -> Result<CreateKeyPair, KmsError> {
    let mut common_attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(bit_len as i32),
        ..Default::default()
    };
    common_attributes
        .set_tags(VENDOR_ID_COSMIAN, [key_name])
        .map_err(|e| KmsError::CreateKeyError(e.to_string()))?;

    Ok(CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes: Some(Attributes {
            name: key_names(key_name.to_owned()),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey,
            ),
            ..Default::default()
        }),
        public_key_attributes: Some(Attributes {
            name: key_names(format!("{key_name}_pk")),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey,
            ),
            ..Default::default()
        }),
        common_protection_storage_masks: None,
        private_protection_storage_masks: None,
        public_protection_storage_masks: None,
    })
}

/// Create a symmetric key (AES) via the KMIP `Create` operation.
/// The KMS generates the key material server-side.
async fn create_symmetric_key(
    client: &KmsClient,
    key_name: &str,
    bit_len: u32,
) -> Result<String, KmsError> {
    let response = client
        .create(symmetric_create_request(key_name, bit_len)?)
        .await
        .map_err(|e| KmsError::CreateKeyError(e.to_string()))?;

    Ok(response.unique_identifier.to_string())
}

/// Create an asymmetric key pair (RSA) via the KMIP `CreateKeyPair` operation.
/// Returns the **private key** unique identifier.
async fn create_asymmetric_key_pair(
    client: &KmsClient,
    key_name: &str,
    bit_len: u32,
) -> Result<String, KmsError> {
    let response = client
        .create_key_pair(rsa_create_key_pair_request(key_name, bit_len)?)
        .await
        .map_err(|e| KmsError::CreateKeyError(e.to_string()))?;

    // Return the private-key unique identifier as the canonical key ID.
    Ok(response.private_key_unique_identifier.to_string())
}

// ---------------------------------------------------------------------------
// Key destruction
// ---------------------------------------------------------------------------

/// Revoke and destroy a key on the Cosmian KMS identified by its thumbprint.
pub fn destroy_key(
    kms_config: &KmsConfig,
    username: &str,
    thumb_bytes: &[u8],
) -> Result<(), KmsError> {
    let uuid = thumbprint_to_uuid(thumb_bytes)
        .ok_or_else(|| KmsError::InvalidUniqueId("thumbprint too short".into()))?;

    let kms_client = client_for_user(kms_config, username)?;

    let rt = runtime()
        .map_err(|e| KmsError::DestroyKeyError(format!("tokio runtime: {e}")))?;

    rt.block_on(async {
        use cosmian_kms_client::kmip_0::kmip_types::{RevocationReason, RevocationReasonCode};
        use cosmian_kms_client::kmip_2_1::{kmip_operations::Revoke, kmip_types::UniqueIdentifier};

        // Revoke first (required before Destroy on most KMIP servers)
        let revoke_req = Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(uuid.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: Some("Dropped by SQL Server EKM".into()),
            },
            compromise_occurrence_date: None,
            cascade: true,
        };
        let _ = kms_client.revoke(revoke_req).await; // best-effort; may already be revoked

        use cosmian_kms_client::kmip_2_1::kmip_operations::Destroy;
        let destroy_req = Destroy {
            unique_identifier: Some(UniqueIdentifier::TextString(uuid.clone())),
            remove: false,
            cascade: true,
            expected_object_type: None,
        };
        kms_client
            .destroy(destroy_req)
            .await
            .map_err(|e| KmsError::DestroyKeyError(e.to_string()))?;
        Ok(())
    })?;

    info!(uuid = %uuid, username, "Key destroyed on Cosmian KMS");
    Ok(())
}

// ---------------------------------------------------------------------------
// Key info retrieval
// ---------------------------------------------------------------------------

/// Metadata about a key returned by the KMS.
pub struct KeyInfo {
    #[allow(unused)]
    pub unique_id: String,
    /// The provider key name (the original PROVIDER_KEY_NAME from SQL Server).
    pub key_name: String,
    #[allow(unused)]
    pub algorithm_name: String,
    pub bit_len: u32,
    pub is_symmetric: bool,
}

/// Get key attributes from the KMS by unique identifier (UUID string).
pub fn get_key_info_by_id(
    kms_config: &KmsConfig,
    username: &str,
    uuid: &str,
) -> Result<KeyInfo, KmsError> {
    let kms_client = client_for_user(kms_config, username)?;

    let rt = runtime()
        .map_err(|e| KmsError::GetKeyError(format!("tokio runtime: {e}")))?;

    rt.block_on(get_key_info_async(&kms_client, uuid))
}

/// Get key attributes from the KMS by thumbprint bytes.
pub fn get_key_info_by_thumb(
    kms_config: &KmsConfig,
    username: &str,
    thumb_bytes: &[u8],
) -> Result<KeyInfo, KmsError> {
    let uuid = thumbprint_to_uuid(thumb_bytes)
        .ok_or_else(|| KmsError::InvalidUniqueId("thumbprint too short".into()))?;
    get_key_info_by_id(kms_config, username, &uuid)
}

async fn get_key_info_async(client: &KmsClient, uuid: &str) -> Result<KeyInfo, KmsError> {
    use cosmian_kms_client::kmip_2_1::{
        kmip_operations::GetAttributes, kmip_types::UniqueIdentifier,
    };

    let request = GetAttributes {
        unique_identifier: Some(UniqueIdentifier::TextString(uuid.to_string())),
        attribute_reference: None,
    };

    let response = client
        .get_attributes(request)
        .await
        .map_err(|e| KmsError::GetKeyError(e.to_string()))?;

    let attrs = &response.attributes;

    let algorithm_name = attrs
        .cryptographic_algorithm
        .as_ref()
        .map(|a| format!("{a:?}"))
        .unwrap_or_default();

    let bit_len = attrs.cryptographic_length.unwrap_or(0) as u32;

    let is_symmetric = attrs
        .object_type
        .as_ref()
        .map(|ot| {
            use cosmian_kms_client::kmip_2_1::kmip_objects::ObjectType;
            *ot == ObjectType::SymmetricKey
        })
        .unwrap_or(false);

    // Retrieve the PROVIDER_KEY_NAME stored as a tag during creation.
    let tags = attrs.get_tags(VENDOR_ID_COSMIAN);
    info!(
        uuid,
        tags = ?tags,
        vendor_attrs = ?attrs.vendor_attributes,
        "get_key_info_async: retrieved tags"
    );
    // Filter out system tags (start with "_") to get the user-supplied name.
    let key_name = tags
        .iter()
        .find(|t| !t.starts_with('_'))
        .cloned()
        .unwrap_or_else(|| response.unique_identifier.to_string());

    Ok(KeyInfo {
        unique_id: response.unique_identifier.to_string(),
        key_name,
        algorithm_name,
        bit_len,
        is_symmetric,
    })
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

/// Encrypt data on the Cosmian KMS.
///
/// Returns `(ciphertext, iv)`.  For AES the KMS generates the IV server-side.
/// For RSA, no IV is returned.
pub fn encrypt(
    kms_config: &KmsConfig,
    username: &str,
    thumb_bytes: &[u8],
    plaintext: &[u8],
    iv: Option<&[u8]>,
    is_symmetric: bool,
) -> Result<(Vec<u8>, Option<Vec<u8>>), KmsError> {
    let uuid = thumbprint_to_uuid(thumb_bytes)
        .ok_or_else(|| KmsError::InvalidUniqueId("thumbprint too short".into()))?;

    let kms_client = client_for_user(kms_config, username)?;

    let rt = runtime()
        .map_err(|e| KmsError::EncryptError(format!("tokio runtime: {e}")))?;

    rt.block_on(encrypt_async(
        &kms_client,
        &uuid,
        plaintext,
        iv,
        is_symmetric,
    ))
}

async fn encrypt_async(
    client: &KmsClient,
    uuid: &str,
    plaintext: &[u8],
    iv: Option<&[u8]>,
    is_symmetric: bool,
) -> Result<(Vec<u8>, Option<Vec<u8>>), KmsError> {
    if is_symmetric {
        // Symmetric (AES): delegate to KMS server.
        encrypt_symmetric_async(client, uuid, plaintext, iv).await
    } else {
        // Asymmetric (RSA): encrypt on the KMS using the public key.
        // The public key UUID is the private key UUID with a "_pk" suffix.
        let pk_uuid = format!("{uuid}_pk");
        encrypt_rsa_async(client, &pk_uuid, plaintext).await
    }
}

/// RSA-OAEP-SHA256 encryption via the KMS Encrypt KMIP endpoint.
///
/// Uses the public key UUID (`<private_uuid>_pk`) so the KMS performs the
/// encryption server-side — the private key material never leaves the server.
async fn encrypt_rsa_async(
    client: &KmsClient,
    pk_uuid: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>), KmsError> {
    use cosmian_kms_client::cosmian_kmip::SensitiveBytes;
    use cosmian_kms_client::kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod};
    use cosmian_kms_client::kmip_2_1::{
        kmip_operations::Encrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    };

    let crypto_params = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::OAEP),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..Default::default()
    };

    let request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(pk_uuid.to_string())),
        cryptographic_parameters: Some(crypto_params),
        data: Some(SensitiveBytes::from(plaintext)),
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    };

    let response = client
        .encrypt(request)
        .await
        .map_err(|e| KmsError::EncryptError(e.to_string()))?;

    let ciphertext = response
        .data
        .ok_or_else(|| KmsError::EncryptError("no ciphertext in KMS response".into()))?;

    Ok((ciphertext.to_vec(), None))
}

/// AES encryption via the KMS Encrypt KMIP endpoint.
async fn encrypt_symmetric_async(
    client: &KmsClient,
    uuid: &str,
    plaintext: &[u8],
    iv: Option<&[u8]>,
) -> Result<(Vec<u8>, Option<Vec<u8>>), KmsError> {
    use cosmian_kms_client::cosmian_kmip::SensitiveBytes;
    use cosmian_kms_client::kmip_0::kmip_types::BlockCipherMode;
    use cosmian_kms_client::kmip_2_1::{
        kmip_operations::Encrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    };

    let crypto_params = Some(CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::CBC),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        ..Default::default()
    });

    let request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uuid.to_string())),
        cryptographic_parameters: crypto_params,
        data: Some(SensitiveBytes::from(plaintext)),
        i_v_counter_nonce: iv.map(SensitiveBytes::from),
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
    };

    let response = client
        .encrypt(request)
        .await
        .map_err(|e| KmsError::EncryptError(e.to_string()))?;

    let ciphertext = response
        .data
        .ok_or_else(|| KmsError::EncryptError("no ciphertext in response".into()))?;

    Ok((
        ciphertext.to_vec(),
        response.i_v_counter_nonce.map(|nonce| nonce.to_vec()),
    ))
}

// ---------------------------------------------------------------------------
// Decryption
// ---------------------------------------------------------------------------

/// Decrypt data on the Cosmian KMS.
///
/// Returns the plaintext bytes.
pub fn decrypt(
    kms_config: &KmsConfig,
    username: &str,
    thumb_bytes: &[u8],
    ciphertext: &[u8],
    iv: Option<&[u8]>,
    is_symmetric: bool,
) -> Result<Vec<u8>, KmsError> {
    let uuid = thumbprint_to_uuid(thumb_bytes)
        .ok_or_else(|| KmsError::InvalidUniqueId("thumbprint too short".into()))?;

    let kms_client = client_for_user(kms_config, username)?;

    let rt = runtime()
        .map_err(|e| KmsError::DecryptError(format!("tokio runtime: {e}")))?;

    rt.block_on(decrypt_async(
        &kms_client,
        &uuid,
        ciphertext,
        iv,
        is_symmetric,
    ))
}

async fn decrypt_async(
    client: &KmsClient,
    uuid: &str,
    ciphertext: &[u8],
    iv: Option<&[u8]>,
    is_symmetric: bool,
) -> Result<Vec<u8>, KmsError> {
    if is_symmetric {
        // Symmetric (AES): delegate to KMS server.
        decrypt_symmetric_async(client, uuid, ciphertext, iv).await
    } else {
        // Asymmetric (RSA): decrypt on the KMS using the private key UUID directly.
        decrypt_rsa_async(client, uuid, ciphertext).await
    }
}

/// RSA-OAEP-SHA256 decryption via the KMS Decrypt KMIP endpoint.
///
/// Uses the private key UUID so the KMS performs the decryption server-side —
/// the private key material never leaves the server.
async fn decrypt_rsa_async(
    client: &KmsClient,
    sk_uuid: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, KmsError> {
    use cosmian_kms_client::kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod};
    use cosmian_kms_client::kmip_2_1::{
        kmip_operations::Decrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    };

    let crypto_params = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::OAEP),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..Default::default()
    };

    let request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(sk_uuid.to_string())),
        cryptographic_parameters: Some(crypto_params),
        data: Some(ciphertext.to_vec()),
        i_v_counter_nonce: None,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
        authenticated_encryption_tag: None,
    };

    let response = client
        .decrypt(request)
        .await
        .map_err(|e| KmsError::DecryptError(e.to_string()))?;

    let plaintext = response
        .data
        .ok_or_else(|| KmsError::DecryptError("no plaintext in KMS response".into()))?;

    Ok(plaintext.to_vec())
}

/// AES decryption via the KMS Decrypt KMIP endpoint.
async fn decrypt_symmetric_async(
    client: &KmsClient,
    uuid: &str,
    ciphertext: &[u8],
    iv: Option<&[u8]>,
) -> Result<Vec<u8>, KmsError> {
    use cosmian_kms_client::cosmian_kmip::SensitiveBytes;
    use cosmian_kms_client::kmip_0::kmip_types::BlockCipherMode;
    use cosmian_kms_client::kmip_2_1::{
        kmip_operations::Decrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    };

    let crypto_params = Some(CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::CBC),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        ..Default::default()
    });

    let request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uuid.to_string())),
        cryptographic_parameters: crypto_params,
        data: Some(ciphertext.to_vec()),
        i_v_counter_nonce: iv.map(SensitiveBytes::from),
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
        authenticated_encryption_additional_data: None,
        authenticated_encryption_tag: None,
    };

    let response = client
        .decrypt(request)
        .await
        .map_err(|e| KmsError::DecryptError(e.to_string()))?;

    let plaintext = response
        .data
        .ok_or_else(|| KmsError::DecryptError("no plaintext in response".into()))?;

    Ok(plaintext.to_vec())
}

// ---------------------------------------------------------------------------
// Key export
// ---------------------------------------------------------------------------

/// Export the public key portion of an asymmetric key from the KMS.
///
/// Returns the DER-encoded public key blob.
pub fn export_public_key(
    kms_config: &KmsConfig,
    username: &str,
    thumb_bytes: &[u8],
) -> Result<Vec<u8>, KmsError> {
    let uuid = thumbprint_to_uuid(thumb_bytes)
        .ok_or_else(|| KmsError::InvalidUniqueId("thumbprint too short".into()))?;

    let kms_client = client_for_user(kms_config, username)?;

    let rt = runtime()
        .map_err(|e| KmsError::ExportError(format!("tokio runtime: {e}")))?;

    rt.block_on(export_public_key_async(&kms_client, &uuid))
}

async fn export_public_key_async(client: &KmsClient, uuid: &str) -> Result<Vec<u8>, KmsError> {
    use cosmian_kms_client::kmip_2_1::{
        kmip_objects::Object,
        kmip_operations::Get,
        kmip_types::{KeyFormatType, UniqueIdentifier},
    };

    // The thumbprint stores the private key UUID.
    // The Cosmian KMS exposes the corresponding public key under the
    // virtual identifier "<private_uuid>_pk".
    let pk_uuid = format!("{uuid}_pk");

    let get_req = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(pk_uuid)),
        key_format_type: Some(KeyFormatType::PKCS1),
        key_wrap_type: None,
        key_compression_type: None,
        key_wrapping_specification: None,
    };

    let response = client
        .get(get_req)
        .await
        .map_err(|e| KmsError::ExportError(e.to_string()))?;

    // Extract the key material bytes from the KMIP Object.
    let key_block = match &response.object {
        Object::PublicKey(pk) => &pk.key_block,
        _ => {
            return Err(KmsError::ExportError(
                "unexpected object type returned by KMS (expected PublicKey)".into(),
            ));
        }
    };

    let key_bytes = key_block
        .key_bytes()
        .map_err(|e| KmsError::ExportError(format!("cannot extract key bytes: {e}")))?;
    let key_bytes = key_bytes.to_vec();

    Ok(key_bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read as _, Write as _},
        net::TcpListener,
        thread::JoinHandle,
    };

    use cosmian_kms_client::reexport::cosmian_http_client::AuthVerifierLoginConfig;

    use super::*;

    fn names(names: &Option<Vec<Name>>) -> Vec<&str> {
        names
            .iter()
            .flatten()
            .map(|n| n.name_value.as_str())
            .collect()
    }

    #[test]
    fn symmetric_request_has_name_and_tag() {
        let request = symmetric_create_request("my-aes-key", 256).expect("request");
        assert_eq!(names(&request.attributes.name), ["my-aes-key"]);
        assert!(
            request
                .attributes
                .get_tags(VENDOR_ID_COSMIAN)
                .contains("my-aes-key")
        );
    }

    #[test]
    fn rsa_request_names_private_and_public_key_and_tags_both() {
        let request = rsa_create_key_pair_request("my-rsa-key", 2048).expect("request");
        // The KMS reads the usage mask of each key, never the common one.
        let private = request.private_key_attributes.as_ref().expect("private");
        assert_eq!(
            private.cryptographic_usage_mask,
            Some(CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey)
        );
        let public = request.public_key_attributes.as_ref().expect("public");
        assert_eq!(
            public.cryptographic_usage_mask,
            Some(CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey)
        );
        assert_eq!(
            names(&request.private_key_attributes.expect("private").name),
            ["my-rsa-key"]
        );
        assert_eq!(
            names(&request.public_key_attributes.expect("public").name),
            ["my-rsa-key_pk"]
        );
        assert!(
            request
                .common_attributes
                .expect("common")
                .get_tags(VENDOR_ID_COSMIAN)
                .contains("my-rsa-key")
        );
    }

    /// One-shot HTTP server on a loopback port standing in for the Auth Verifier: answers the
    /// first request with `status_line` and the `_ea_` session cookie, and returns the raw
    /// request it received.
    fn mock_auth_verifier(status_line: &'static str) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            loop {
                let read = stream.read(&mut chunk).expect("read");
                assert!(
                    read > 0,
                    "connection closed before the request was complete"
                );
                request.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(str::to_owned)
                        })
                        .map_or(0, |v| v.trim().parse().expect("content-length"));
                    if body.len() >= length {
                        break;
                    }
                }
            }
            let body = r#"{"next_step":"Authenticated"}"#;
            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\n\
                 Set-Cookie: _ea_=test-jwt; Path=/; HttpOnly\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).expect("write");
            String::from_utf8_lossy(&request).into_owned()
        });
        (url, handle)
    }

    fn config_with_auth_verifier(auth_verifier_url: String) -> KmsConfig {
        KmsConfig {
            server_url: Some("http://127.0.0.1:9998".to_owned()),
            auth_verifier: Some(AuthVerifierLoginConfig {
                server_url: auth_verifier_url,
                realm: "kms".to_owned(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn login_of_certificate_user_ignores_password_and_network() {
        let config = KmsConfig {
            certificates: vec![ClientCertEntry {
                username: "Admin".to_owned(),
                client_cert: "unused.pem".to_owned(),
                client_key: "unused.key".to_owned(),
            }],
            ..Default::default()
        };
        login_with_password(&config, "admin", "unused").expect("mTLS user");
    }

    #[test]
    fn login_without_certificate_or_auth_verifier_is_refused() {
        let result = login_with_password(&KmsConfig::default(), "sqluser-none", "pw");
        assert!(matches!(result, Err(KmsError::NoCertForUser(_))));
        assert!(matches!(
            client_for_user(&KmsConfig::default(), "sqluser-none"),
            Err(KmsError::NoCertForUser(_))
        ));
    }

    #[test]
    fn login_with_password_authenticates_and_caches_the_client() {
        let (url, request) = mock_auth_verifier("HTTP/1.1 200 OK");
        let config = config_with_auth_verifier(url);
        login_with_password(&config, "sqluser", "P@ss:w0rd").expect("login");
        client_for_user(&config, "sqluser").expect("cached client");

        let request = request.join().expect("mock server");
        assert!(request.starts_with("POST /login?realm=kms"), "{request}");
        // base64("sqluser:P@ss:w0rd"): only the first `:` separates user and password.
        assert!(request.contains("c3FsdXNlcjpQQHNzOncwcmQ="), "{request}");
    }

    #[test]
    fn login_with_wrong_password_is_refused_and_not_cached() {
        let (url, request) = mock_auth_verifier("HTTP/1.1 401 Unauthorized");
        let config = config_with_auth_verifier(url);
        let result = login_with_password(&config, "sqluser-401", "wrong");
        request.join().expect("mock server");
        assert!(matches!(result, Err(KmsError::AuthFailed(_))), "{result:?}");
        assert!(matches!(
            client_for_user(&config, "sqluser-401"),
            Err(KmsError::NoCertForUser(_))
        ));
    }
}
