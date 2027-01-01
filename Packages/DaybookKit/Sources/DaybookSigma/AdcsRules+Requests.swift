extension AdcsRules {
    static let requests: [(path: String, yaml: String)] = [
        (folder + "adcs_request_san_attribute_identity.yml", #"""
        title: ADCS ESC1/ESC6 - Certificate Request With UPN Or SID In SAN Attribute
        id: 692e7c9f-c45b-4e87-a25c-89b1610df112
        status: experimental
        description: |
            Detects a certificate request whose request attributes carry a subject alternative name with a
            user principal name or a SID ("SAN:upn=..." or "SAN:url=tag:microsoft.com,2022-09-14:sid:...").
            Certipy and Certify add this attribute whenever another identity is requested: with ESC1 (the
            template lets the enrollee supply the subject) the CA takes the name from the CSR, with ESC6
            (EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA) from this attribute. An identity other than the
            Requester's own means a certificate was requested for someone else.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/ly4k/Certipy
            - https://github.com/GhostPack/Certify
            - https://research.splunk.com/endpoint/cbe761fc-d945-4c8c-a71d-e26d12255d32/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                Attributes|contains: 'SAN:'
            selection_identity:
                Attributes|contains:
                    - 'upn='
                    - ':sid:'
            condition: selection and selection_identity
        falsepositives:
            - PKI administrators issuing a certificate for another identity on purpose (certreq -attrib "SAN:upn=...")
        level: high
        """#),
        (folder + "adcs_request_san_attribute_dns.yml", #"""
        title: ADCS ESC6 - Certificate Request With DNS Name In SAN Attribute
        id: 3ce5e942-5df7-4794-9e32-8d5ccadf8695
        status: experimental
        description: |
            Detects a certificate request whose request attributes carry a subject alternative name without a
            user principal name or SID, typically "SAN:dns=host.domain". A CA with
            EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6) puts this name into the certificate: the DNS name of a
            domain controller or another server lets the requester authenticate as that computer (Schannel)
            or impersonate a web server.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/ly4k/Certipy
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                Attributes|contains: 'SAN:'
            filter_identity:
                Attributes|contains:
                    - 'upn='
                    - ':sid:'
            condition: selection and not filter_identity
        falsepositives:
            - Administrators requesting web server certificates with extra DNS names through request attributes
        level: medium
        """#),
        (folder + "adcs_request_csr_san_upn.yml", #"""
        title: ADCS ESC1 - Certificate Request With User Principal Name In The CSR
        id: c0e2d8da-a1ba-4cfe-b057-f591fa8f80be
        status: experimental
        description: |
            Detects a request whose CSR itself carries a subject alternative name with a user principal name
            (SubjectAlternativeName of event 4886). Clients that let the CA build the name from Active
            Directory do not send one; a CSR with a UPN is honoured only by templates that let the enrollee
            supply the subject (ESC1) and is how Certipy and Certify ask for a certificate of another account.
            Compare the UPN with the Requester. The field is written by CAs with the 2025 audit update; on
            older CAs it is absent and the rule cannot fire.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://www.encryptionconsulting.com/powerful-enhancements-to-active-directory-certificate-services/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server with the 2025 audit update: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4886
                SubjectAlternativeName|contains: 'Principal Name='
            condition: selection
        falsepositives:
            - NDES / SCEP and MDM connectors (Intune) that submit user certificates with a UPN in the CSR
            - Manual requests with a prepared CSR
        level: medium
        """#),
        (folder + "adcs_request_on_behalf_of.yml", #"""
        title: ADCS ESC3 - Certificate Requested On Behalf Of Another User
        id: 3b7cc4ad-af90-414e-8379-b565de1ff1c4
        status: experimental
        description: |
            Detects certificate requests that carry the RequesterName attribute: an enrollment agent asks the
            CA for a certificate in the name of another user (enroll on behalf of). With ESC3 (or ESC2, an Any
            Purpose certificate used as an agent certificate) a low-privileged user does this for a privileged
            account. The rule looks for the attribute in the Attributes text of the event; whether the CA lists
            an attribute that is sent only inside a signed CMC / PKCS#7 request there was not verified, so a
            silent rule does not prove there was no such request - compare Requester and Subject of 4887.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/ly4k/Certipy
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                Attributes|contains: 'RequesterName'
            condition: selection
        falsepositives:
            - Smart card enrollment stations and NDES, which use enrollment agent certificates by design
        level: medium
        """#),
        (folder + "adcs_request_application_policies.yml", #"""
        title: ADCS ESC15 - Certificate Request With Application Policies Attribute
        id: 08355b9a-9e41-4fa2-9df6-508ca98099cc
        status: experimental
        description: |
            Detects certificate requests with the ApplicationPolicies request attribute (Certipy
            -application-policies). On CAs without the fix for CVE-2024-49019 ("EKUwu", ESC15) a schema
            version 1 template that lets the enrollee supply the subject copies requested application
            policies into the certificate - Client Authentication or Certificate Request Agent, whatever the
            template's EKU.
        references:
            - https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc
            - https://github.com/ly4k/Certipy
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
            - cve.2024-49019
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                Attributes|contains: 'ApplicationPolicies'
            condition: selection
        falsepositives:
            - Unknown
        level: high
        """#),
        (folder + "adcs_request_machine_ntlm.yml", #"""
        title: ADCS ESC8/ESC11 - Certificate Request By Computer Account Authenticated With NTLM
        id: 3f36a9b4-414e-4055-8950-0d5e5b67e139
        status: experimental
        description: |
            Detects certificate requests of a computer account (Requester ends with $) that the CA received
            with NTLM authentication. Computers enroll with Kerberos; an NTLM-authenticated request of a
            computer account is what an NTLM relay to the web enrollment pages (ESC8) or to the RPC interface
            (ESC11) looks like, usually after coercion of a domain controller (PetitPotam, PrinterBug).
            AuthenticationService is written by CAs with the 2025 audit update; on older CAs the field is
            absent and the rule cannot fire - look for NTLM network logons (4624) of computer accounts on the
            CA and for certificate logons of domain controllers from other addresses (4768).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
            - https://www.encryptionconsulting.com/powerful-enhancements-to-active-directory-certificate-services/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
            - attack.t1557.001
        logsource:
            product: windows
            service: security
            definition: 'CA server with the 2025 audit update: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                Requester|endswith: '$'
                AuthenticationService|contains: 'NTLM'
            condition: selection
        falsepositives:
            - Computers that cannot use Kerberos (not joined to the CA's forest, no line of sight to a domain controller)
        level: high
        """#),
        (folder + "adcs_request_rpc_without_privacy.yml", #"""
        title: ADCS ESC11 - Certificate Request Over RPC Without Packet Privacy
        id: 0e413b00-0084-452a-9a3e-99cd72766222
        status: experimental
        description: |
            Detects a certificate request the CA accepted over its RPC interface (MS-ICPR) with an
            authentication level below Packet Privacy. A CA with IF_ENFORCEENCRYPTICERTREQUEST rejects such
            requests; accepting them is the ESC11 condition and lets an attacker relay the NTLM
            authentication of another account to the CA. DCOMorRPC and AuthenticationLevel are written by CAs
            with the 2025 audit update.
        references:
            - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
            - https://www.encryptionconsulting.com/powerful-enhancements-to-active-directory-certificate-services/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
            - attack.t1557.001
        logsource:
            product: windows
            service: security
            definition: 'CA server with the 2025 audit update: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
                DCOMorRPC: 'RPC'
            filter_privacy:
                AuthenticationLevel|contains: 'Privacy'
            condition: selection and not filter_privacy
        falsepositives:
            - Legacy clients (Windows XP / Server 2003) on a CA that was set up to accept them
        level: high
        """#),
        (folder + "adcs_request_subca_template.yml", #"""
        title: ADCS ESC7 - SubCA Template Certificate Request
        id: 2c63adfc-e815-4ec2-a0e2-e18a6ef4473e
        status: experimental
        description: |
            Detects requests for the built-in SubCA template. Only administrators may enroll in it, so the
            request of anyone else is denied (4888) - and a user with Manage Certificates or Manage CA rights
            (ESC7) then issues the denied request (4869, 4887) and holds a certificate that authenticates as
            any account named in it. The template is taken from the CertificateTemplate field (2025 audit
            update) or from the CertificateTemplate request attribute.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/ly4k/Certipy
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID:
                    - 4886
                    - 4887
                    - 4888
                    - 4889
            selection_template:
                - CertificateTemplate: 'SubCA'
                - Attributes|re|i: 'CertificateTemplate\s*:\s*SubCA\b'
            condition: selection and selection_template
        falsepositives:
            - Administrators issuing certificates for subordinate CAs
        level: high
        """#),
        (folder + "adcs_request_resubmitted.yml", #"""
        title: ADCS ESC7 - Certificate Request Resubmitted By A Certificate Manager
        id: 2faea4cf-3f88-4a31-9ba9-e335b180a9f8
        status: experimental
        description: |
            Detects a certificate manager resubmitting a request (event 4869). Resubmission issues requests
            left pending for manager approval, and also requests the CA had denied: with Manage Certificates
            or Manage CA rights (ESC7; Certipy "ca -issue-request", Certify "manage-ca --issue-id") a user
            issues a request for a template they may not enroll in, typically SubCA. Check the request with
            the same RequestId in 4886, 4888 and 4887.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/GhostPack/Certify
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4869
            condition: selection
        falsepositives:
            - Certificate managers approving pending requests of templates that require manager approval
        level: medium
        """#),
    ]
}
