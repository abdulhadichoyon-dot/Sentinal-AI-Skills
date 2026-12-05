# Security Knowledge Research Notes

Checked on 2026-12-04. This file records release-state facts and canonical pointers only. It does not reproduce the standards' full text.

## OWASP web application references
- OWASP Top 10:2025 is the current released awareness edition surfaced by OWASP. It is a risk taxonomy, not a full verification checklist.
- OWASP ASVS 5.0.0 is the stable release; the automatically generated bleeding-edge branch is not a stable production baseline.
- Use canonical OWASP project pages and their linked repositories; record the exact tag or commit during ingestion.

## NIST secure development
- NIST SP 800-218 / SSDF 1.1 remains the final publication listed by NIST.
- NIST SP 800-218 Rev. 1 / SSDF 1.2 appeared as an Initial Public Draft on 2025-12-17 in the NIST publication index. Do not label it final unless NIST issues a final version.
- NIST's SSDF community profile for generative AI and dual-use foundation models is a separate supplement and should not be conflated with the base SSDF publication.

## Post-quantum transition
- NIST lists FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) as finalized standards.
- NIST IR 8547, October 2026, provides transition guidance and deprecation/disallowance planning for quantum-vulnerable algorithms. Sentinel should use it as migration-planning input, not as a trigger for automatic cryptographic changes.

## Mobile application security
- OWASP announced MASWE 1.0.0 as its first stable Mobile Application Security Weakness Enumeration on 2026-08-17.
- OWASP's MASTG v2.0.0 release notes describe links between tests and MASWE weaknesses. Pin exact release tags and verify current status during ingestion.

## Canonical links
- NIST CSF 2.0: https://www.nist.gov/cyberframework
- NIST SSDF publications: https://csrc.nist.gov/Projects/ssdf/publications
- NIST PQC: https://csrc.nist.gov/Projects/Post-Quantum-Cryptography
- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final
- OWASP Top 10: https://owasp.org/Top10/2025/
- OWASP ASVS downloads: https://asvs.owasp.org/downloads/
- OWASP Mobile Security: https://mas.owasp.org/

Do not treat this snapshot as a live feed. Refresh metadata, release tags, licenses, signatures and supersession state before every production knowledge-bundle release.

## Additional domain baselines checked
- NIST SP 800-63-4 is the final Digital Identity Guidelines publication from July 2025; it supersedes SP 800-63-3.
- NIST SP 800-82 Rev. 3 is the final OT Security guide. Revision 4 was an Initial Public Draft published September 21, 2026, with comments due November 30, 2026. As of this snapshot, the package records Rev. 4 as draft only and keeps Rev. 3 as the final baseline until a final revision is verified.
- NIST SP 800-190 is the final Application Container Security Guide (2017); treat it as background guidance and supplement with current platform documentation.
- NIST SP 800-34 Rev. 1 is the contingency planning reference; verify newer sector-specific guidance where relevant.
- NIST AI 600-1 is the Generative AI Profile for the AI RMF, published July 26, 2024; NIST's page was updated April 8, 2026.
