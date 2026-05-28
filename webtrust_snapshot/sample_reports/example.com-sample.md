# WebTrust Security Snapshot

**Target:** example.com
**Scan ID:** 4b0b57eb-ae2c-4e29-831f-1aa32a891a42
**Timestamp:** 2026-05-28T12:17:29.025715+00:00
**Scan Type:** Full
**Status:** completed
**Score:** 40/100
**Grade:** F

## Authorized Use Notice

This report is intended for authorized defensive review by the domain or website owner. The checks are passive and limited to public DNS, HTTPS, TLS certificate metadata, email authentication records, and HTTP response headers.

## Severity Summary

- **Critical:** 0
- **High:** 1
- **Medium:** 2
- **Low:** 5
- **Info:** 2

## Top Recommended Fixes

- **Missing Strict-Transport-Security** (High): Serve Strict-Transport-Security with an appropriate max-age after HTTPS is stable.
- **Missing Content-Security-Policy** (Medium): Add a Content-Security-Policy tailored to the site's script, style, image, and frame needs.
- **Missing X-Frame-Options** (Medium): Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.

## Findings

### 1. Missing Strict-Transport-Security

- **Severity:** High
- **Category:** HTTP Headers
- **Evidence:** Strict-Transport-Security was not present in the HTTP response.
- **Risk:** Missing HSTS allows browsers to retry insecure HTTP in some situations.
- **Remediation:** Serve Strict-Transport-Security with an appropriate max-age after HTTPS is stable.

### 2. Missing Content-Security-Policy

- **Severity:** Medium
- **Category:** HTTP Headers
- **Evidence:** Content-Security-Policy was not present in the HTTP response.
- **Risk:** Missing CSP increases exposure to cross-site scripting impact.
- **Remediation:** Add a Content-Security-Policy tailored to the site's script, style, image, and frame needs.

### 3. Missing X-Frame-Options

- **Severity:** Medium
- **Category:** HTTP Headers
- **Evidence:** X-Frame-Options was not present in the HTTP response.
- **Risk:** Missing frame protection can increase clickjacking exposure.
- **Remediation:** Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.

### 4. Missing X-Content-Type-Options

- **Severity:** Low
- **Category:** HTTP Headers
- **Evidence:** X-Content-Type-Options was not present in the HTTP response.
- **Risk:** Browsers may MIME-sniff responses without this header.
- **Remediation:** Set X-Content-Type-Options: nosniff.

### 5. Missing Referrer-Policy

- **Severity:** Low
- **Category:** HTTP Headers
- **Evidence:** Referrer-Policy was not present in the HTTP response.
- **Risk:** Referrer data may leak more URL detail than intended.
- **Remediation:** Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin.

### 6. Missing Permissions-Policy

- **Severity:** Low
- **Category:** HTTP Headers
- **Evidence:** Permissions-Policy was not present in the HTTP response.
- **Risk:** Browser features may be available to pages or frames that do not need them.
- **Remediation:** Set Permissions-Policy to explicitly allow only required browser capabilities.

### 7. Information disclosure via Server

- **Severity:** Info
- **Category:** HTTP Headers
- **Evidence:** Server: cloudflare
- **Risk:** Technology banners can help attackers fingerprint software stacks.
- **Remediation:** Reduce or remove Server where supported by the platform.

### 8. DMARC policy is reject

- **Severity:** Info
- **Category:** Email Authentication
- **Evidence:** v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
- **Risk:** Reject is the strongest common DMARC enforcement policy.
- **Remediation:** Continue monitoring aggregate reports for deliverability issues.

### 9. DMARC aggregate reporting is not configured

- **Severity:** Low
- **Category:** Email Authentication
- **Evidence:** v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
- **Risk:** Without rua reporting, owners lose visibility into DMARC alignment failures.
- **Remediation:** Add a rua mailto destination that is monitored by the domain owner or mail provider.

### 10. CAA record is missing

- **Severity:** Low
- **Category:** DNS Security
- **Evidence:** No CAA records were found for example.com.
- **Risk:** Without CAA, any public CA may be able to issue certificates for the domain.
- **Remediation:** Publish CAA records authorizing only the certificate authorities you use.

## Safe Scanning Scope

This audit does not perform exploit checks, brute force, directory enumeration, vulnerability exploitation, default credential testing, or aggressive port scanning.
