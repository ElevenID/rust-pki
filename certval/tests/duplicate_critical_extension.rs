//! Certificates and trust anchors reject repeated extension OIDs before caching extensions.
//!
//! RFC 5280 4.2 forbids an issuer from including more than one instance of a particular extension.
//! This applies to critical and non-critical extensions, including unknown types. The typed PDV
//! wrappers reject them on construction so a trust-anchor shortcut cannot skip the check.
//!
//! The fixture is the passing PKITS path TrustAnchorRoot -> nameConstraintsDN1CACert ->
//! ValidDNnameConstraintsTest1EE with the CA's critical nameConstraints extension duplicated and the
//! CA re-signed by the trust anchor key (see code_reviews/dup_critical_ext_generate.py). The control
//! case uses the unmodified CA so the only difference between pass and fail is the duplicate.
use certval::*;
use const_oid::db::rfc5912::ID_CE_BASIC_CONSTRAINTS;
use der::asn1::{Any, OctetString};
use der::{Decode, Encode, Tag, TagNumber};
use x509_cert::anchor::TrustAnchorChoice;
use x509_cert::certificate::{CertificateInner, Raw};
use x509_cert::ext::Extension;

/// Builds the TrustAnchor -> CA -> EE path from the fixture bytes and runs RFC 5280 validation.
#[cfg(all(feature = "std", feature = "rsa"))]
fn validate(der_ca: &[u8], der_ee: &[u8]) -> certval::Result<()> {
    let der_ta = include_bytes!("examples/TrustAnchorRootCertificate.crt");

    let mut ta = PDVTrustAnchorChoice::try_from(der_ta.as_slice()).unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);

    let mut ta_source = TaSource::new();
    ta_source.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der_ta.to_vec(),
    });
    ta_source.initialize().unwrap();

    let mut ca = PDVCertificate::try_from(der_ca).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_ee).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_source));

    let cert_path = CertificationPath::new(ta, vec![ca], ee);
    let cps = CertificationPathSettings::new();
    let mut cpr = CertificationPathResults::new();
    pe.validate_path(&pe, &cps, &cert_path, &mut cpr)
}

#[cfg(all(feature = "std", feature = "rsa"))]
const EE: &[u8] =
    include_bytes!("examples/PKITS_data_2048/certs/ValidDNnameConstraintsTest1EE.crt");

// Control: the unmodified CA (a single critical nameConstraints extension) validates.
#[cfg(all(feature = "std", feature = "rsa"))]
#[test]
fn valid_dn_name_constraints_control() {
    let ca = include_bytes!("examples/PKITS_data_2048/certs/nameConstraintsDN1CACert.crt");
    assert!(
        validate(ca, EE).is_ok(),
        "unmodified PKITS DN nameConstraints Test1 path should validate"
    );
}

// This correctly signed fixture is rejected before a validation path can be constructed.
#[test]
fn duplicate_critical_extension_rejected() {
    let ca =
        include_bytes!("examples/dup_critical_ext/nameConstraintsDN1CADuplicateCriticalNcCert.crt");
    assert!(PDVCertificate::try_from(ca.as_slice()).is_err());
    assert!(PDVTrustAnchorChoice::try_from(ca.as_slice()).is_err());
}

/// Replaces the extensions on a fixture for construction tests. This deliberately does not sign
/// the changed bytes: these tests exercise structural rejection, not signature verification.
fn certificate_with_extensions(extensions: &[Extension]) -> Vec<u8> {
    let cert = include_bytes!("examples/PKITS_data_p256/certs/GoodCACert.crt");
    let outer = Vec::<Any>::from_der(cert).unwrap();
    let mut tbs = Vec::<Any>::from_der(&outer[0].to_der().unwrap()).unwrap();
    tbs.pop().unwrap();
    let extensions_tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(3),
    };
    tbs.push(Any::new(extensions_tag, extensions.to_vec().to_der().unwrap()).unwrap());
    let tbs = Any::from_der(&tbs.to_der().unwrap()).unwrap();
    vec![tbs, outer[1].clone(), outer[2].clone()]
        .to_der()
        .unwrap()
}

#[test]
fn duplicate_oids_are_rejected_for_every_criticality_and_constructor() {
    let known = Extension {
        extn_id: ID_CE_BASIC_CONSTRAINTS,
        critical: false,
        extn_value: OctetString::new(vec![0x30, 0x03, 0x01, 0x01, 0xff]).unwrap(),
    };
    let unknown = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1"),
        critical: false,
        extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
    };

    // Distinct OIDs remain acceptable at this boundary, and input bytes are retained verbatim.
    let unique = certificate_with_extensions(&[known.clone(), unknown.clone()]);
    assert_eq!(
        PDVCertificate::try_from(unique.as_slice())
            .unwrap()
            .as_bytes(),
        unique
    );
    assert!(PDVTrustAnchorChoice::try_from(unique.as_slice()).is_ok());

    for extension in [known, unknown] {
        for criticalities in [[false, false], [false, true], [true, false], [true, true]] {
            let mut first = extension.clone();
            first.critical = criticalities[0];
            let mut second = extension.clone();
            second.critical = criticalities[1];
            let encoded = certificate_with_extensions(&[first, second]);
            let cert = CertificateInner::<Raw>::from_der(&encoded).unwrap();

            assert!(PDVCertificate::try_from(encoded.as_slice()).is_err());
            assert!(PDVCertificate::try_from(cert.clone()).is_err());
            assert!(PDVTrustAnchorChoice::try_from(encoded.as_slice()).is_err());
            assert!(PDVTrustAnchorChoice::try_from(TrustAnchorChoice::Certificate(cert)).is_err());
        }
    }
}
