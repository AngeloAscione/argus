//! Typed STIX 2.1 bundle generation and validation.
//!
//! The bundle is generated deterministically from the bounded report: the
//! malware sample, its SHA-256 indicator, observed network SCOs, ATT&CK
//! techniques referenced by findings, and relationships connecting them. Only
//! IOCs at or above the indicator confidence threshold become `indicator`
//! objects; lower-confidence observations remain SCOs so benign observations
//! are not automatically labeled malicious.

use crate::{Ioc, IocKind, Report};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use time::OffsetDateTime;

/// STIX specification version emitted by this builder.
pub const STIX_SPEC_VERSION: &str = "2.1";
/// Minimum IOC confidence to emit a STIX `indicator`.
pub const STIX_INDICATOR_CONFIDENCE_THRESHOLD: u8 = 70;
const PRODUCER_IDENTITY_NAME: &str = "ARGUS";
const TECHNIQUE_FALLBACK_NAME: &str = "ATT&CK Technique";

mod stix_timestamp {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;
    use time::UtcOffset;
    use time::format_description::well_known::Rfc3339;

    pub fn serialize<S>(value: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = value.to_offset(UtcOffset::UTC);
        let rendered = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            value.year(),
            u8::from(value.month()),
            value.day(),
            value.hour(),
            value.minute(),
            value.second(),
            value.millisecond()
        );
        serializer.serialize_str(&rendered)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&raw, &Rfc3339).map_err(serde::de::Error::custom)
    }
}

/// A STIX 2.1 bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StixBundle {
    /// Object type (`bundle`).
    #[serde(rename = "type")]
    pub type_: String,
    /// Bundle identifier.
    pub id: String,
    /// Bundle objects.
    pub objects: Vec<StixObject>,
}

/// Typed STIX 2.1 objects emitted by ARGUS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum StixObject {
    /// Producer identity.
    #[serde(rename = "identity")]
    Identity(IdentityObject),
    /// Analyzed sample as a malware instance.
    #[serde(rename = "malware")]
    Malware(MalwareObject),
    /// Indicator for a high-confidence IOC.
    #[serde(rename = "indicator")]
    Indicator(IndicatorObject),
    /// MITRE ATT&CK technique referenced by a finding.
    #[serde(rename = "attack-pattern")]
    AttackPattern(AttackPatternObject),
    /// Relationship between STIX objects.
    #[serde(rename = "relationship")]
    Relationship(RelationshipObject),
    /// Sample file SCO.
    #[serde(rename = "file")]
    File(FileObject),
    /// Domain-name SCO.
    #[serde(rename = "domain-name")]
    DomainName(DomainNameObject),
    /// IPv4 address SCO.
    #[serde(rename = "ipv4-addr")]
    Ipv4Addr(Ipv4AddrObject),
    /// URL SCO.
    #[serde(rename = "url")]
    Url(UrlObject),
}

/// STIX identity SDO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Creation timestamp.
    #[serde(with = "stix_timestamp")]
    pub created: OffsetDateTime,
    /// Modification timestamp.
    #[serde(with = "stix_timestamp")]
    pub modified: OffsetDateTime,
    /// Producer name.
    pub name: String,
    /// Producer description.
    pub description: String,
    /// Identity class.
    pub identity_class: String,
}

/// STIX malware SDO representing the analyzed sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MalwareObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Creation timestamp.
    #[serde(with = "stix_timestamp")]
    pub created: OffsetDateTime,
    /// Modification timestamp.
    #[serde(with = "stix_timestamp")]
    pub modified: OffsetDateTime,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// False for an individual sample (not a family).
    pub is_family: bool,
    /// File SCO references for the sample.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_refs: Vec<String>,
}

/// STIX indicator SDO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Creation timestamp.
    #[serde(with = "stix_timestamp")]
    pub created: OffsetDateTime,
    /// Modification timestamp.
    #[serde(with = "stix_timestamp")]
    pub modified: OffsetDateTime,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// STIX pattern.
    pub pattern: String,
    /// Pattern language (`stix`).
    pub pattern_type: String,
    /// Validity start timestamp.
    #[serde(with = "stix_timestamp")]
    pub valid_from: OffsetDateTime,
    /// Confidence 0..=100.
    pub confidence: u8,
    /// Indicator categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indicator_types: Vec<String>,
}

/// STIX attack-pattern SDO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPatternObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Creation timestamp.
    #[serde(with = "stix_timestamp")]
    pub created: OffsetDateTime,
    /// Modification timestamp.
    #[serde(with = "stix_timestamp")]
    pub modified: OffsetDateTime,
    /// Technique name.
    pub name: String,
    /// Technique description.
    pub description: String,
    /// MITRE external references.
    pub external_references: Vec<ExternalReference>,
}

/// STIX external reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalReference {
    /// Source name (`mitre-attack`).
    pub source_name: String,
    /// External identifier (for example `T1071.001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// External URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// STIX relationship SRO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Creation timestamp.
    #[serde(with = "stix_timestamp")]
    pub created: OffsetDateTime,
    /// Modification timestamp.
    #[serde(with = "stix_timestamp")]
    pub modified: OffsetDateTime,
    /// Relationship type.
    pub relationship_type: String,
    /// Source reference.
    pub source_ref: String,
    /// Target reference.
    pub target_ref: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// STIX file SCO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Hash map (`SHA-256` -> lowercase hex).
    pub hashes: BTreeMap<String, String>,
    /// Optional file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// STIX domain-name SCO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainNameObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// Domain value.
    pub value: String,
}

/// STIX IPv4 address SCO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4AddrObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// IPv4 value.
    pub value: String,
}

/// STIX URL SCO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlObject {
    /// STIX spec version.
    pub spec_version: String,
    /// Identifier.
    pub id: String,
    /// URL value.
    pub value: String,
}

impl StixObject {
    /// Returns the STIX type name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Identity(_) => "identity",
            Self::Malware(_) => "malware",
            Self::Indicator(_) => "indicator",
            Self::AttackPattern(_) => "attack-pattern",
            Self::Relationship(_) => "relationship",
            Self::File(_) => "file",
            Self::DomainName(_) => "domain-name",
            Self::Ipv4Addr(_) => "ipv4-addr",
            Self::Url(_) => "url",
        }
    }

    /// Returns the STIX object identifier.
    pub fn id(&self) -> &str {
        match self {
            Self::Identity(object) => &object.id,
            Self::Malware(object) => &object.id,
            Self::Indicator(object) => &object.id,
            Self::AttackPattern(object) => &object.id,
            Self::Relationship(object) => &object.id,
            Self::File(object) => &object.id,
            Self::DomainName(object) => &object.id,
            Self::Ipv4Addr(object) => &object.id,
            Self::Url(object) => &object.id,
        }
    }

    fn spec_version(&self) -> &str {
        match self {
            Self::Identity(object) => &object.spec_version,
            Self::Malware(object) => &object.spec_version,
            Self::Indicator(object) => &object.spec_version,
            Self::AttackPattern(object) => &object.spec_version,
            Self::Relationship(object) => &object.spec_version,
            Self::File(object) => &object.spec_version,
            Self::DomainName(object) => &object.spec_version,
            Self::Ipv4Addr(object) => &object.spec_version,
            Self::Url(object) => &object.spec_version,
        }
    }
}

/// Builds a deterministic STIX 2.1 bundle from a validated report.
pub fn build_stix_bundle(report: &Report, generated_at: OffsetDateTime) -> StixBundle {
    let created = generated_at;
    let valid_from = report.analysis.started_at.unwrap_or(generated_at);
    let mut objects = Vec::new();
    let identity_id = deterministic_stix_id("identity", "argus-producer:v1");
    objects.push(StixObject::Identity(IdentityObject {
        spec_version: STIX_SPEC_VERSION.into(),
        id: identity_id,
        created,
        modified: created,
        name: PRODUCER_IDENTITY_NAME.into(),
        description: "ARGUS dynamic malware behavior analysis sandbox".into(),
        identity_class: "organization".into(),
    }));

    let file_id = deterministic_stix_id("file", report.analysis.sample_sha256.as_str());
    objects.push(StixObject::File(FileObject {
        spec_version: STIX_SPEC_VERSION.into(),
        id: file_id.clone(),
        hashes: BTreeMap::from([(
            "SHA-256".into(),
            report.analysis.sample_sha256.as_str().to_string(),
        )]),
        name: None,
    }));

    let malware_id = deterministic_stix_id("malware", &report.analysis.id.to_string());
    let malware_name = format!(
        "ARGUS analyzed sample {}",
        &report.analysis.sample_sha256.as_str()[..12]
    );
    objects.push(StixObject::Malware(MalwareObject {
        spec_version: STIX_SPEC_VERSION.into(),
        id: malware_id.clone(),
        created,
        modified: created,
        name: malware_name,
        description: "Sample submitted to ARGUS for dynamic analysis".into(),
        is_family: false,
        sample_refs: vec![file_id],
    }));

    // Indicators only for high-confidence IOCs; dedupe by pattern.
    let mut patterns: BTreeMap<String, &Ioc> = BTreeMap::new();
    for ioc in &report.iocs {
        if ioc.confidence < STIX_INDICATOR_CONFIDENCE_THRESHOLD {
            continue;
        }
        if let Some(pattern) = ioc_pattern(ioc) {
            patterns.entry(pattern).or_insert(ioc);
        }
    }
    for (pattern, ioc) in &patterns {
        let indicator_id = deterministic_stix_id("indicator", pattern);
        objects.push(StixObject::Indicator(IndicatorObject {
            spec_version: STIX_SPEC_VERSION.into(),
            id: indicator_id.clone(),
            created,
            modified: created,
            name: format!("ARGUS indicator {}", ioc.value),
            description: format!(
                "High-confidence {} indicator from {}",
                ioc_kind_name(ioc.kind),
                ioc.source
            ),
            pattern: pattern.clone(),
            pattern_type: "stix".into(),
            valid_from,
            confidence: ioc.confidence,
            indicator_types: vec!["malicious-activity".into()],
        }));
        objects.push(relationship(
            "indicates",
            &indicator_id,
            &malware_id,
            created,
            Some("Indicator derived from the analysis report".into()),
        ));
    }

    // Observed network SCOs (even below indicator threshold) are linked with
    // communicates-with so the bundle records behavior without labeling benign
    // observations malicious.
    let mut network_scos: BTreeMap<(String, String), StixObject> = BTreeMap::new();
    for ioc in &report.iocs {
        let (object_type, value) = match ioc.kind {
            IocKind::Domain => ("domain-name", ioc.value.clone()),
            IocKind::Ipv4 => ("ipv4-addr", ioc.value.clone()),
            IocKind::Url => ("url", ioc.value.clone()),
            _ => continue,
        };
        let key = (object_type.to_string(), value.clone());
        network_scos
            .entry(key.clone())
            .or_insert_with(|| match ioc.kind {
                IocKind::Domain => StixObject::DomainName(DomainNameObject {
                    spec_version: STIX_SPEC_VERSION.into(),
                    id: deterministic_stix_id("domain-name", &value),
                    value,
                }),
                IocKind::Ipv4 => StixObject::Ipv4Addr(Ipv4AddrObject {
                    spec_version: STIX_SPEC_VERSION.into(),
                    id: deterministic_stix_id("ipv4-addr", &value),
                    value,
                }),
                IocKind::Url => StixObject::Url(UrlObject {
                    spec_version: STIX_SPEC_VERSION.into(),
                    id: deterministic_stix_id("url", &value),
                    value,
                }),
                _ => unreachable!(),
            });
    }
    for object in network_scos.values() {
        let object_id = object.id().to_string();
        objects.push(object.clone());
        objects.push(relationship(
            "communicates-with",
            &malware_id,
            &object_id,
            created,
            Some("Observed network communication".into()),
        ));
    }

    // ATT&CK techniques referenced by findings, deduplicated and linked as
    // malware `uses` attack-pattern.
    let mut techniques = BTreeSet::new();
    for finding in &report.findings {
        for technique in &finding.attack_techniques {
            techniques.insert(technique.clone());
        }
    }
    for technique in &techniques {
        let attack_id = deterministic_stix_id("attack-pattern", technique);
        let reference = attack_technique_reference(technique);
        objects.push(StixObject::AttackPattern(AttackPatternObject {
            spec_version: STIX_SPEC_VERSION.into(),
            id: attack_id.clone(),
            created,
            modified: created,
            name: attack_technique_name(technique).into(),
            description: format!(
                "MITRE ATT&CK technique {technique} referenced by an ARGUS finding"
            ),
            external_references: vec![reference],
        }));
        objects.push(relationship(
            "uses",
            &malware_id,
            &attack_id,
            created,
            Some("Technique referenced by a rule finding".into()),
        ));
    }

    let bundle_id = deterministic_stix_id("bundle", report.analysis.id.to_string().as_str());
    StixBundle {
        type_: "bundle".into(),
        id: bundle_id,
        objects,
    }
}

fn relationship(
    relationship_type: &str,
    source_ref: &str,
    target_ref: &str,
    timestamp: OffsetDateTime,
    description: Option<String>,
) -> StixObject {
    let seed = format!("{relationship_type}:{source_ref}:{target_ref}");
    StixObject::Relationship(RelationshipObject {
        spec_version: STIX_SPEC_VERSION.into(),
        id: deterministic_stix_id("relationship", &seed),
        created: timestamp,
        modified: timestamp,
        relationship_type: relationship_type.into(),
        source_ref: source_ref.into(),
        target_ref: target_ref.into(),
        description,
    })
}

fn ioc_pattern(ioc: &Ioc) -> Option<String> {
    let value = escape_stix_string(&ioc.value);
    let pattern = match ioc.kind {
        IocKind::Sha256 => format!("[file:hashes.'SHA-256' = '{value}']"),
        IocKind::Domain => format!("[domain-name:value = '{value}']"),
        IocKind::Ipv4 => format!("[ipv4-addr:value = '{value}']"),
        IocKind::Url => format!("[url:value = '{value}']"),
        IocKind::FilePath => format!("[file:name = '{value}']"),
        IocKind::RegistryKey => format!("[windows-registry-key:key = '{value}']"),
        IocKind::Mutex => format!("[mutex:name = '{value}']"),
    };
    Some(pattern)
}

fn escape_stix_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn ioc_kind_name(kind: IocKind) -> &'static str {
    match kind {
        IocKind::Sha256 => "SHA-256",
        IocKind::Domain => "domain",
        IocKind::Ipv4 => "IPv4",
        IocKind::Url => "URL",
        IocKind::FilePath => "file path",
        IocKind::RegistryKey => "registry key",
        IocKind::Mutex => "mutex",
    }
}

/// Returns a human-readable ATT&CK technique name for known techniques.
pub fn attack_technique_name(technique: &str) -> &'static str {
    match technique {
        "T1071" => "Application Layer Protocol",
        "T1071.001" => "Application Layer Protocol: Web Protocols",
        "T1071.004" => "Application Layer Protocol: DNS",
        "T1106" => "Native API",
        "T1204" => "User Execution",
        "T1204.002" => "User Execution: Malicious File",
        "T1059" => "Command and Scripting Interpreter",
        "T1573" => "Encrypted Channel",
        "T1105" => "Ingress Tool Transfer",
        "T1046" => "Network Service Discovery",
        _ => TECHNIQUE_FALLBACK_NAME,
    }
}

/// Builds a MITRE ATT&CK external reference.
pub fn attack_technique_reference(technique: &str) -> ExternalReference {
    let url = if let Some((base, sub)) = technique.split_once('.') {
        let number = base.strip_prefix('T').unwrap_or(base);
        format!("https://attack.mitre.org/techniques/T{number}/{sub}/")
    } else {
        let number = technique.strip_prefix('T').unwrap_or(technique);
        format!("https://attack.mitre.org/techniques/T{number}/")
    };
    ExternalReference {
        source_name: "mitre-attack".into(),
        external_id: Some(technique.to_string()),
        url: Some(url),
        description: Some("MITRE ATT&CK".into()),
    }
}

/// Generates a deterministic STIX UUIDv4 identifier from a namespace and seed.
pub fn deterministic_stix_id(prefix: &str, seed: &str) -> String {
    let digest =
        Sha256::digest(format!("argus-stix-{STIX_SPEC_VERSION}:{prefix}:{seed}").as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{prefix}--{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Structural STIX 2.1 validation errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StixValidationError {
    /// Bundle-level type/id mismatch.
    #[error("invalid bundle: {0}")]
    InvalidBundle(String),
    /// Object-level type/id/spec mismatch.
    #[error("invalid STIX object {id}: {reason}")]
    InvalidObject {
        /// Object identifier.
        id: String,
        /// Reason.
        reason: String,
    },
    /// Duplicate object identifier.
    #[error("duplicate STIX object id: {0}")]
    DuplicateId(String),
    /// Relationship points to a missing object.
    #[error("STIX relationship {id} references missing object {target}")]
    MissingReference {
        /// Relationship id.
        id: String,
        /// Missing reference.
        target: String,
    },
}

/// Validates the STIX 2.1 structural contract and references of a bundle.
pub fn validate_stix_bundle(bundle: &StixBundle) -> Result<(), StixValidationError> {
    if bundle.type_ != "bundle" {
        return Err(StixValidationError::InvalidBundle(
            "type must be bundle".into(),
        ));
    }
    if !valid_stix_id("bundle", &bundle.id) {
        return Err(StixValidationError::InvalidBundle(
            "id must be bundle--<uuidv4>".into(),
        ));
    }
    if bundle.objects.is_empty() {
        return Err(StixValidationError::InvalidBundle(
            "bundle must contain objects".into(),
        ));
    }
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for object in &bundle.objects {
        let type_name = object.type_name();
        let id = object.id();
        if !valid_stix_id(type_name, id) {
            return Err(StixValidationError::InvalidObject {
                id: id.into(),
                reason: format!("id prefix/UUIDv4 does not match type {type_name}"),
            });
        }
        if object.spec_version() != STIX_SPEC_VERSION {
            return Err(StixValidationError::InvalidObject {
                id: id.into(),
                reason: format!("spec_version must be {STIX_SPEC_VERSION}"),
            });
        }
        if !ids.insert(id.to_string()) {
            return Err(StixValidationError::DuplicateId(id.into()));
        }
    }
    for object in &bundle.objects {
        match object {
            StixObject::Indicator(indicator) => {
                if indicator.pattern_type != "stix"
                    || !indicator.pattern.starts_with('[')
                    || !indicator.pattern.ends_with(']')
                    || !indicator.pattern.contains(" = ")
                {
                    return Err(StixValidationError::InvalidObject {
                        id: indicator.id.clone(),
                        reason: "invalid STIX pattern".into(),
                    });
                }
                if indicator.confidence > 100 {
                    return Err(StixValidationError::InvalidObject {
                        id: indicator.id.clone(),
                        reason: "confidence exceeds 100".into(),
                    });
                }
            }
            StixObject::Malware(malware) => {
                if malware.is_family {
                    return Err(StixValidationError::InvalidObject {
                        id: malware.id.clone(),
                        reason: "sample malware object must have is_family=false".into(),
                    });
                }
                for sample_ref in &malware.sample_refs {
                    if !ids.contains(sample_ref) {
                        return Err(StixValidationError::InvalidObject {
                            id: malware.id.clone(),
                            reason: format!("sample_refs references missing {sample_ref}"),
                        });
                    }
                }
            }
            StixObject::File(file) => {
                if file.hashes.is_empty() {
                    return Err(StixValidationError::InvalidObject {
                        id: file.id.clone(),
                        reason: "file SCO must include hashes".into(),
                    });
                }
            }
            StixObject::AttackPattern(pattern) => {
                if pattern.external_references.is_empty() {
                    return Err(StixValidationError::InvalidObject {
                        id: pattern.id.clone(),
                        reason: "attack-pattern requires external_references".into(),
                    });
                }
            }
            StixObject::Relationship(relationship) => {
                if relationship.relationship_type.is_empty() {
                    return Err(StixValidationError::InvalidObject {
                        id: relationship.id.clone(),
                        reason: "relationship_type is required".into(),
                    });
                }
                if relationship.source_ref == relationship.target_ref {
                    return Err(StixValidationError::InvalidObject {
                        id: relationship.id.clone(),
                        reason: "relationship source_ref and target_ref must differ".into(),
                    });
                }
                for target in [&relationship.source_ref, &relationship.target_ref] {
                    if !ids.contains(target) {
                        return Err(StixValidationError::MissingReference {
                            id: relationship.id.clone(),
                            target: target.clone(),
                        });
                    }
                }
            }
            StixObject::Identity(identity) => {
                if identity.name.trim().is_empty() {
                    return Err(StixValidationError::InvalidObject {
                        id: identity.id.clone(),
                        reason: "identity name is required".into(),
                    });
                }
            }
            StixObject::DomainName(_) | StixObject::Ipv4Addr(_) | StixObject::Url(_) => {}
        }
    }
    Ok(())
}

fn valid_stix_id(prefix: &str, id: &str) -> bool {
    let Some(rest) = id
        .strip_prefix(prefix)
        .and_then(|value| value.strip_prefix("--"))
    else {
        return false;
    };
    if rest.len() != 36 {
        return false;
    }
    let bytes = rest.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        let valid = match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            14 => matches!(byte, b'4'),
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_hexdigit(),
        };
        if !valid {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnalysisInfo, Artifact, Finding, Provenance, ReportSummary};
    use argus_domain::{AnalysisId, AnalysisStatus, SampleSha256};
    use std::collections::BTreeMap;

    fn report_with_finding() -> Report {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
        let sha = SampleSha256::parse(&"ab".repeat(32)).expect("digest");
        Report {
            schema_version: "1.0".into(),
            analysis: AnalysisInfo {
                id: AnalysisId::generate(),
                sample_sha256: sha.clone(),
                status: AnalysisStatus::Completed,
                image_id: Some("image-1".into()),
                network_mode: "simulated".into(),
                started_at: Some(now),
                finished_at: Some(now),
            },
            summary: ReportSummary {
                event_count: 1,
                api_call_count: 1,
                process_count: 0,
                ioc_count: 3,
                finding_count: 1,
                truncated: false,
            },
            iocs: vec![
                Ioc {
                    kind: IocKind::Sha256,
                    value: sha.as_str().to_string(),
                    source: "sample".into(),
                    confidence: 100,
                },
                Ioc {
                    kind: IocKind::Domain,
                    value: "simulated.argus.test".into(),
                    source: "network:http".into(),
                    confidence: 60,
                },
                Ioc {
                    kind: IocKind::Ipv4,
                    value: "10.0.2.100".into(),
                    source: "network:http".into(),
                    confidence: 35,
                },
            ],
            findings: vec![Finding {
                rule_id: "ARGUS-NET-001".into(),
                rule_version: 1,
                title: "HTTP request observed".into(),
                severity: crate::Severity::Low,
                confidence: 60,
                attack_techniques: vec!["T1071.001".into()],
                evidence: vec!["network:http:1".into()],
            }],
            process_tree: Vec::new(),
            artifacts: vec![Artifact {
                kind: "report".into(),
                sha256: "0".repeat(64),
                size_bytes: 1,
                truncated: false,
            }],
            provenance: Provenance {
                config_hash: "0".repeat(64),
                image_sha256: None,
                versions: BTreeMap::from([("argus".into(), "test".into())]),
            },
        }
    }

    #[test]
    fn bundle_is_typed_deterministic_and_structurally_valid() {
        let report = report_with_finding();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_100).expect("timestamp");
        let first = build_stix_bundle(&report, now);
        let second = build_stix_bundle(&report, now);
        assert_eq!(first, second);
        validate_stix_bundle(&first).expect("valid bundle");
        let json = serde_json::to_string(&first).expect("serialize");
        let decoded: StixBundle = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, first);
        assert!(
            first
                .objects
                .iter()
                .any(|object| matches!(object, StixObject::Identity(_)))
        );
        assert!(
            first
                .objects
                .iter()
                .any(|object| matches!(object, StixObject::Malware(_)))
        );
        assert!(
            first
                .objects
                .iter()
                .any(|object| matches!(object, StixObject::Indicator(_)))
        );
        assert!(
            first
                .objects
                .iter()
                .any(|object| matches!(object, StixObject::AttackPattern(_)))
        );
        assert!(
            first
                .objects
                .iter()
                .any(|object| matches!(object, StixObject::DomainName(_)))
        );
        // Low-confidence network observations are SCOs, not indicators.
        let indicators: Vec<_> = first
            .objects
            .iter()
            .filter_map(|object| match object {
                StixObject::Indicator(indicator) => Some(indicator),
                _ => None,
            })
            .collect();
        assert_eq!(indicators.len(), 1);
        assert!(indicators[0].pattern.contains("SHA-256"));
        let attack = first
            .objects
            .iter()
            .find_map(|object| match object {
                StixObject::AttackPattern(attack) => Some(attack),
                _ => None,
            })
            .expect("attack pattern");
        assert_eq!(
            attack.external_references[0].external_id.as_deref(),
            Some("T1071.001")
        );
    }

    fn official_stix_validator() -> jsonschema::Validator {
        let mut builder = jsonschema::Registry::new();
        for (uri, schema) in crate::stix_schema_assets::STIX_SCHEMAS {
            let value: serde_json::Value =
                serde_json::from_str(schema).expect("official STIX schema JSON");
            builder = builder.add(*uri, value).expect("register STIX schema");
        }
        let registry = builder.prepare().expect("prepare STIX schema registry");
        let root: serde_json::Value = serde_json::from_str(
            crate::stix_schema_assets::STIX_SCHEMAS
                .iter()
                .find(|(uri, _)| *uri == crate::stix_schema_assets::STIX_ROOT_SCHEMA_URI)
                .expect("root schema present")
                .1,
        )
        .expect("root schema JSON");
        jsonschema::options()
            .with_registry(&registry)
            .offline()
            .build(&root)
            .expect("compile official STIX bundle schema")
    }

    #[test]
    fn bundle_validates_against_official_stix_2_1_schema() {
        let report = report_with_finding();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_100).expect("timestamp");
        let bundle = build_stix_bundle(&report, now);
        let value = serde_json::to_value(&bundle).expect("bundle JSON");
        let validator = official_stix_validator();
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|error| format!("{} at {}", error, error.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "official STIX schema errors: {errors:#?}"
        );
    }

    #[test]
    fn validator_rejects_duplicate_ids_and_missing_relationship_targets() {
        let report = report_with_finding();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_100).expect("timestamp");
        let mut bundle = build_stix_bundle(&report, now);
        let duplicate = bundle.objects[0].clone();
        bundle.objects.push(duplicate);
        assert!(matches!(
            validate_stix_bundle(&bundle),
            Err(StixValidationError::DuplicateId(_))
        ));

        let mut bundle = build_stix_bundle(&report, now);
        for object in &mut bundle.objects {
            if let StixObject::Relationship(relationship) = object {
                relationship.target_ref = "malware--00000000-0000-4000-8000-000000000000".into();
                break;
            }
        }
        assert!(matches!(
            validate_stix_bundle(&bundle),
            Err(StixValidationError::MissingReference { .. })
        ));
    }
}
