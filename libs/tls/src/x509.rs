//! Minimal strict X.509 (RFC 5280) parser and Ed25519-only chain validation.
//!
//! Parsed: version (v3 required), serial, signature algorithm, issuer and subject (as raw DER),
//! validity, subject public key, and the extensions basicConstraints, keyUsage, extendedKeyUsage and
//! subjectAltName. Other extensions are skipped when non-critical; an unknown **critical**
//! extension (for example policyConstraints) is an error because we cannot enforce it.
//! nameConstraints is an error whether it is marked critical or not: ignoring it would accept
//! names the issuing CA was never allowed to vouch for. Only Ed25519 signatures and keys are verified; any other algorithm yields
//! [`Error::UnsupportedCertificateAlgorithm`] at the point where it would have to be used. No
//! revocation checking is done (no CRL/OCSP).

use crate::Error;
use crate::config::TimeSource;
use crate::der::{self, Der, TAG_BIT_STRING, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE};
use crate::handshake::MAX_CHAIN;

fn bad(rule: &'static str) -> Error {
    Error::BadCertificate(rule)
}

/// id-Ed25519, 1.3.101.112 (RFC 8410).
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
// Non-critical extensions we skip by name: SKI, AKI, certificatePolicies, CRL distribution points.
const SKIPPABLE: &[&[u8]] = &[
    &[0x55, 0x1d, 0x0e],
    &[0x55, 0x1d, 0x23],
    &[0x55, 0x1d, 0x20],
    &[0x55, 0x1d, 0x1f],
];

/// Algorithm of a key or signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Ed25519,
    /// Anything else (ECDSA, RSA, ...): parsed but not verifiable here.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u32>,
}

/// A parsed certificate; every slice borrows from the DER it came from.
#[derive(Debug, Clone, Copy)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    /// The signed region (tbsCertificate with its header).
    pub tbs: &'a [u8],
    /// Raw DER of the issuer Name, compared byte-for-byte with the issuer's subject.
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub key_alg: Algorithm,
    /// The subject public key bits (32 bytes for Ed25519).
    pub public_key: &'a [u8],
    pub sig_alg: Algorithm,
    pub signature: &'a [u8],
    pub basic_constraints: Option<BasicConstraints>,
    /// keyUsage first byte (digitalSignature = 0x80, keyCertSign = 0x04), if present.
    pub key_usage: Option<u8>,
    /// extendedKeyUsage lists serverAuth or anyExtendedKeyUsage; true when the extension is absent.
    pub server_auth_ok: bool,
    san: Option<&'a [u8]>,
}

fn algorithm_identifier<'a>(seq: der::Tlv<'a>) -> Result<(Algorithm, &'a [u8]), Error> {
    if seq.tag != TAG_SEQUENCE {
        return Err(bad("AlgorithmIdentifier is not a SEQUENCE"));
    }
    let mut d = Der::new(seq.value);
    let oid = d.expect(TAG_OID, "algorithm OID")?;
    // Ed25519 must have absent parameters (RFC 8410 section 3); other algorithms are opaque.
    if oid.value == OID_ED25519 {
        d.finish("Ed25519 parameters must be absent")?;
        Ok((Algorithm::Ed25519, seq.raw))
    } else {
        Ok((Algorithm::Unsupported, seq.raw))
    }
}

impl<'a> Certificate<'a> {
    /// Parses one DER certificate. The whole slice must be exactly the certificate.
    pub fn parse(der_bytes: &'a [u8]) -> Result<Certificate<'a>, Error> {
        let mut top = Der::new(der_bytes);
        let cert = top.expect(TAG_SEQUENCE, "Certificate is not a SEQUENCE")?;
        top.finish("data after Certificate")?;
        let mut c = Der::new(cert.value);
        let tbs = c.expect(TAG_SEQUENCE, "tbsCertificate")?;
        let outer_alg = c.expect(TAG_SEQUENCE, "signatureAlgorithm")?;
        let sig = c.expect(TAG_BIT_STRING, "signatureValue")?;
        c.finish("data after signatureValue")?;
        let (sig_alg, outer_raw) = algorithm_identifier(outer_alg)?;
        let signature = der::bit_string_whole_bytes(sig)?;

        let mut t = Der::new(tbs.value);
        // version [0] EXPLICIT INTEGER, required to be v3 (2) because we depend on extensions.
        let v = t.expect(0xa0, "version [0]")?;
        let mut vd = Der::new(v.value);
        let vi = vd.expect(der::TAG_INTEGER, "version INTEGER")?;
        vd.finish("data in version")?;
        if der::small_uint(vi)? != 2 {
            return Err(bad("certificate is not X.509 v3"));
        }
        let serial = der::integer_bytes(t.expect(der::TAG_INTEGER, "serialNumber")?)?;
        if serial[0] & 0x80 != 0 || serial.len() > 20 {
            return Err(bad("serialNumber negative or longer than 20 octets"));
        }
        let (_, inner_raw) = algorithm_identifier(t.expect(TAG_SEQUENCE, "signature")?)?;
        if inner_raw != outer_raw {
            return Err(bad(
                "signature algorithm differs inside and outside tbsCertificate",
            ));
        }
        let issuer = t.expect(TAG_SEQUENCE, "issuer")?;
        let validity = t.expect(TAG_SEQUENCE, "validity")?;
        let subject = t.expect(TAG_SEQUENCE, "subject")?;
        let spki = t.expect(TAG_SEQUENCE, "subjectPublicKeyInfo")?;

        let mut vd = Der::new(validity.value);
        let not_before = der::time(vd.next()?)?;
        let not_after = der::time(vd.next()?)?;
        vd.finish("data in validity")?;
        if not_before > not_after {
            return Err(bad("notBefore after notAfter"));
        }

        let mut sd = Der::new(spki.value);
        let (key_alg, _) = algorithm_identifier(sd.expect(TAG_SEQUENCE, "SPKI algorithm")?)?;
        let public_key = der::bit_string_whole_bytes(sd.expect(TAG_BIT_STRING, "SPKI key")?)?;
        sd.finish("data in SPKI")?;
        if key_alg == Algorithm::Ed25519 && public_key.len() != 32 {
            return Err(bad("Ed25519 public key is not 32 bytes"));
        }

        let mut out = Certificate {
            der: der_bytes,
            tbs: tbs.raw,
            issuer: issuer.raw,
            subject: subject.raw,
            not_before,
            not_after,
            key_alg,
            public_key,
            sig_alg,
            signature,
            basic_constraints: None,
            key_usage: None,
            server_auth_ok: true,
            san: None,
        };

        if matches!(t.peek_tag(), Some(0xa1) | Some(0xa2)) {
            return Err(bad("unique identifiers are not allowed"));
        }
        if t.peek_tag() == Some(0xa3) {
            let ext = t.expect(0xa3, "extensions [3]")?;
            let mut ed = Der::new(ext.value);
            let list = ed.expect(TAG_SEQUENCE, "Extensions")?;
            ed.finish("data after Extensions")?;
            if list.value.is_empty() {
                return Err(bad("empty Extensions"));
            }
            out.parse_extensions(list.value)?;
        }
        t.finish("unexpected field in tbsCertificate")?;
        Ok(out)
    }

    fn parse_extensions(&mut self, list: &'a [u8]) -> Result<(), Error> {
        let mut l = Der::new(list);
        let mut seen: [Option<&[u8]>; 16] = [None; 16];
        let mut n = 0usize;
        while !l.is_empty() {
            let e = l.expect(TAG_SEQUENCE, "Extension")?;
            let mut ed = Der::new(e.value);
            let oid = ed.expect(TAG_OID, "extnID")?.value;
            let critical = if ed.peek_tag() == Some(der::TAG_BOOLEAN) {
                let b = der::boolean(ed.next()?)?;
                if !b {
                    return Err(bad("critical FALSE must be omitted (DER default)"));
                }
                true
            } else {
                false
            };
            let value = ed.expect(TAG_OCTET_STRING, "extnValue")?.value;
            ed.finish("data in Extension")?;
            // Duplicate check over the extensions we track by name.
            let known = oid == OID_BASIC_CONSTRAINTS
                || oid == OID_KEY_USAGE
                || oid == OID_SAN
                || oid == OID_EKU;
            if known {
                if seen.iter().flatten().any(|&s| s == oid) {
                    return Err(bad("duplicate extension"));
                }
                seen[n] = Some(oid);
                n += 1;
            }
            if oid == OID_BASIC_CONSTRAINTS {
                self.basic_constraints = Some(parse_basic_constraints(value)?);
            } else if oid == OID_KEY_USAGE {
                let mut d = Der::new(value);
                let bits = d.expect(TAG_BIT_STRING, "keyUsage")?;
                d.finish("data after keyUsage")?;
                if bits.value.len() < 2 || bits.value[0] > 7 {
                    return Err(bad("malformed keyUsage"));
                }
                self.key_usage = Some(bits.value[1]);
            } else if oid == OID_SAN {
                let mut d = Der::new(value);
                let names = d.expect(TAG_SEQUENCE, "subjectAltName")?;
                d.finish("data after subjectAltName")?;
                if names.value.is_empty() {
                    return Err(bad("empty subjectAltName"));
                }
                // Structural check now so that name iteration cannot fail later.
                let mut nd = Der::new(names.value);
                while !nd.is_empty() {
                    nd.next()?;
                }
                self.san = Some(names.value);
            } else if oid == OID_EKU {
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE, "extKeyUsage")?;
                d.finish("data after extKeyUsage")?;
                let mut sd = Der::new(seq.value);
                let mut ok = false;
                while !sd.is_empty() {
                    let o = sd.expect(TAG_OID, "KeyPurposeId")?.value;
                    if o == OID_EKU_SERVER_AUTH || o == OID_EKU_ANY {
                        ok = true;
                    }
                }
                self.server_auth_ok = ok;
            } else if oid == OID_NAME_CONSTRAINTS {
                return Err(bad("nameConstraints is not enforced"));
            } else if critical && !SKIPPABLE.contains(&oid) {
                return Err(bad("unknown critical extension"));
            }
        }
        Ok(())
    }

    /// True when the certificate is self-issued (subject equals issuer byte for byte).
    pub fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Checks the validity period against `time`. `NoTrustedClockSkipValidity` skips the check.
    pub fn check_validity(&self, time: TimeSource) -> Result<(), Error> {
        match time {
            TimeSource::NoTrustedClockSkipValidity => Ok(()),
            TimeSource::Unix(now) => {
                let now = i64::try_from(now).map_err(|_| Error::CertificateExpired)?;
                if now < self.not_before || now > self.not_after {
                    Err(Error::CertificateExpired)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Verifies that `issuer` signed this certificate (Ed25519 only).
    pub fn verify_signed_by(&self, issuer: &Certificate) -> Result<(), Error> {
        if self.sig_alg != Algorithm::Ed25519 || issuer.key_alg != Algorithm::Ed25519 {
            return Err(Error::UnsupportedCertificateAlgorithm);
        }
        if verify_ed25519(issuer.public_key, self.tbs, self.signature) {
            Ok(())
        } else {
            Err(Error::BadCertificateSignature)
        }
    }

    /// Matches `host` against the dNSName entries of subjectAltName (the Common Name is never
    /// used). Errors when there is no SAN at all.
    pub fn matches_hostname(&self, host: &str) -> Result<(), Error> {
        let san = self.san.ok_or(Error::HostnameMismatch)?;
        let mut d = Der::new(san);
        while !d.is_empty() {
            let n = d.next()?;
            // dNSName is [2] IMPLICIT IA5String.
            if n.tag == 0x82 && dns_name_matches(n.value, host.as_bytes()) {
                return Ok(());
            }
        }
        Err(Error::HostnameMismatch)
    }
}

fn parse_basic_constraints(value: &[u8]) -> Result<BasicConstraints, Error> {
    let mut d = Der::new(value);
    let seq = d.expect(TAG_SEQUENCE, "basicConstraints")?;
    d.finish("data after basicConstraints")?;
    let mut s = Der::new(seq.value);
    let mut ca = false;
    if s.peek_tag() == Some(der::TAG_BOOLEAN) {
        ca = der::boolean(s.next()?)?;
        if !ca {
            return Err(bad("cA FALSE must be omitted (DER default)"));
        }
    }
    let mut path_len = None;
    if s.peek_tag() == Some(der::TAG_INTEGER) {
        if !ca {
            return Err(bad("pathLenConstraint without cA"));
        }
        path_len = Some(der::small_uint(s.next()?)?);
    }
    s.finish("data in basicConstraints")?;
    Ok(BasicConstraints { ca, path_len })
}

/// Host-name matching for one dNSName entry (RFC 6125 section 6.4, tightened): ASCII
/// case-insensitive; the pattern may be a wildcard only as the **whole leftmost label** (`*.example.com`),
/// with at least two further labels, and it matches exactly one non-empty label. A trailing dot or
/// an empty label in either name never matches.
pub fn dns_name_matches(pattern: &[u8], host: &[u8]) -> bool {
    if pattern.is_empty() || host.is_empty() || !pattern.is_ascii() || !host.is_ascii() {
        return false;
    }
    if pattern.ends_with(b".")
        || host.ends_with(b".")
        || pattern.starts_with(b".")
        || host.starts_with(b".")
    {
        return false;
    }
    let (p_first, p_rest) = split_label(pattern);
    if p_first.contains(&b'*') {
        if p_first != b"*" {
            return false;
        }
        let Some(p_rest) = p_rest else { return false };
        if p_rest.contains(&b'*') || !p_rest.contains(&b'.') {
            return false; // "*.com" and "*.*.example.com" are refused
        }
        let (h_first, h_rest) = split_label(host);
        let Some(h_rest) = h_rest else { return false };
        if h_first.is_empty() || h_first.contains(&b'*') {
            return false;
        }
        return eq_ignore_case(p_rest, h_rest) && !h_rest.is_empty() && no_empty_labels(h_rest);
    }
    eq_ignore_case(pattern, host) && no_empty_labels(host) && !pattern.contains(&b'*')
}

fn split_label(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&c| c == b'.') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

fn no_empty_labels(s: &[u8]) -> bool {
    s.split(|&c| c == b'.').all(|l| !l.is_empty())
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Ed25519 verification (implemented by the sibling crypto crate).
pub fn verify_ed25519(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    crate::sig::ed25519_verify(public_key, msg, sig)
}

/// Validates `chain` (DER certificates, leaf first) against `anchors` and returns the parsed
/// leaf. Every chain certificate must be inside its validity period (per `time`), every signature
/// must be Ed25519, intermediates must be CAs with keyCertSign (when keyUsage is present) and
/// respect pathLenConstraint, and the leaf must be usable for server authentication and digital
/// signatures. Validation stops at the first certificate that is byte-identical to an anchor or
/// whose issuer is an anchor that verifies its signature.
pub fn verify_chain<'a>(
    chain: impl Iterator<Item = &'a [u8]>,
    anchors: &[&[u8]],
    time: TimeSource,
) -> Result<Certificate<'a>, Error> {
    let mut certs: [Option<Certificate<'a>>; MAX_CHAIN] = [None; MAX_CHAIN];
    let mut n = 0;
    for der_bytes in chain {
        if n == MAX_CHAIN {
            return Err(Error::ChainTooLong);
        }
        certs[n] = Some(Certificate::parse(der_bytes)?);
        n += 1;
    }
    if n == 0 {
        return Err(Error::NoCertificate);
    }
    let leaf = certs[0].ok_or(Error::NoCertificate)?;
    if !leaf.server_auth_ok {
        return Err(Error::BadChainConstraints);
    }
    if let Some(ku) = leaf.key_usage
        && ku & 0x80 == 0
    {
        return Err(Error::BadChainConstraints);
    }
    for i in 0..n {
        let c = certs[i].ok_or(Error::NoCertificate)?;
        c.check_validity(time)?;
        if i > 0 {
            check_ca(&c, i - 1)?;
        }
        // Anchored here: byte-identical to an anchor.
        if anchors.contains(&c.der) {
            return Ok(leaf);
        }
        // Anchored one step up: an anchor that issued this certificate.
        let mut tried = false;
        let mut last_err = Error::UntrustedIssuer;
        for a in anchors {
            let ac = Certificate::parse(a)?;
            if ac.subject != c.issuer {
                continue;
            }
            tried = true;
            match check_ca(&ac, i).and_then(|_| c.verify_signed_by(&ac)) {
                Ok(()) => return Ok(leaf),
                Err(e) => last_err = e,
            }
        }
        if tried && i + 1 == n {
            return Err(last_err);
        }
        // Otherwise the next chain certificate must have issued this one.
        if i + 1 < n {
            let up = certs[i + 1].ok_or(Error::NoCertificate)?;
            if up.subject != c.issuer {
                return Err(Error::UntrustedIssuer);
            }
            c.verify_signed_by(&up)?;
        }
    }
    Err(Error::UntrustedIssuer)
}

/// A certificate that signs another must be a CA, may sign certificates (keyUsage), and its
/// pathLenConstraint must admit `below` intermediate certificates between it and the leaf.
fn check_ca(c: &Certificate, below: usize) -> Result<(), Error> {
    let bc = c.basic_constraints.ok_or(Error::BadChainConstraints)?;
    if !bc.ca {
        return Err(Error::BadChainConstraints);
    }
    if let Some(ku) = c.key_usage
        && ku & 0x04 == 0
    {
        return Err(Error::BadChainConstraints);
    }
    if let Some(p) = bc.path_len
        && (p as usize) < below
    {
        return Err(Error::BadChainConstraints);
    }
    Ok(())
}
