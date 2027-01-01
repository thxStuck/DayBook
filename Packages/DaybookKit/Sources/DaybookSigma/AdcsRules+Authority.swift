extension AdcsRules {
    static let authority: [(path: String, yaml: String)] = [
        (folder + "adcs_ca_security_changed.yml", #"""
        title: ADCS ESC7 - CA Security Permissions Changed
        id: 8d356675-331e-4f8f-8de3-042592e3bf6a
        status: experimental
        description: |
            Detects a change of the CA's own permissions (event 4882): who may enroll, read, issue and manage
            certificates (Manage Certificates, "officer") and manage the CA (Manage CA). Granting either right
            to an attacker-controlled account is ESC7 (Certipy "ca -add-officer", Certify "manage-ca"); the
            event text holds the new permissions.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4882
            condition: selection
        falsepositives:
            - Planned changes of CA permissions by PKI administrators
        level: high
        """#),
        (folder + "adcs_ca_officer_rights_changed.yml", #"""
        title: ADCS ESC7/ESC3 - CA Certificate Manager Restrictions Changed
        id: 8c055f6b-3bd7-4048-97ab-db3fd5bc020b
        status: experimental
        description: |
            Detects a change of the certificate manager restrictions of the CA (event 4890): which managers
            may issue certificates for which accounts, and - for enrollment agents - on behalf of whom. Turning
            the restrictions off or widening them prepares ESC7 (any manager issues anything) and ESC3
            (an enrollment agent may enroll on behalf of any user).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4890
            condition: selection
        falsepositives:
            - Planned changes of certificate manager or enrollment agent restrictions
        level: high
        """#),
        (folder + "adcs_ca_audit_filter_changed.yml", #"""
        title: ADCS - CA Audit Filter Changed
        id: 57075ec0-c2e4-4fdc-b229-6b68268d91bc
        status: experimental
        description: |
            Detects a change of the CA's audit filter (event 4885). The filter decides which certificate
            events the CA writes at all; lowering it before a request, an issuance or a configuration change
            hides the AD CS abuse that follows.
        references:
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.defense-impairment
            - attack.t1562.002
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4885
            condition: selection
        falsepositives:
            - Audit being set up or tuned by PKI administrators
        level: high
        """#),
        (folder + "adcs_ca_config_editflags.yml", #"""
        title: ADCS ESC6 - CA Policy EditFlags Changed Through The CA Interface
        id: fe0dc364-360d-41a9-bbdd-143f4cf3b1df
        status: experimental
        description: |
            Detects a change of the policy module's EditFlags through the CA's admin interface (event 4891).
            Turning on EDITF_ATTRIBUTESUBJECTALTNAME2 lets every requester put any name into the certificate
            through the SAN request attribute (ESC6); with Manage CA rights (ESC7) Certify "manage-ca --esc6"
            does exactly this. Other EditFlags (e.g. EDITF_AUDITCERTTEMPLATELOAD) change through the same
            entry - read the value.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/GhostPack/Certify
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4891
            keywords:
                - 'EditFlags'
            condition: selection and keywords
        falsepositives:
            - Administrators enabling template auditing (EDITF_AUDITCERTTEMPLATELOAD) or removing EDITF_ATTRIBUTESUBJECTALTNAME2
        level: high
        """#),
        (folder + "adcs_ca_config_interfaceflags.yml", #"""
        title: ADCS ESC11 - CA InterfaceFlags Changed Through The CA Interface
        id: efc4b5a8-8ef4-41f9-ab94-2949f3958fdd
        status: experimental
        description: |
            Detects a change of the CA's InterfaceFlags through its admin interface (event 4891). Removing
            IF_ENFORCEENCRYPTICERTREQUEST makes the CA accept unencrypted RPC requests, so NTLM
            authentication can be relayed to it (ESC11; Certify "manage-ca --esc11").
        references:
            - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
            - https://github.com/GhostPack/Certify
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4891
            keywords:
                - 'InterfaceFlags'
            condition: selection and keywords
        falsepositives:
            - Administrators turning IF_ENFORCEENCRYPTICERTREQUEST on
        level: high
        """#),
        (folder + "adcs_ca_config_disableextensionlist.yml", #"""
        title: ADCS ESC16 - CA DisableExtensionList Changed Through The CA Interface
        id: 59af49ac-fe59-4375-9ea8-ac93b00c9dde
        status: experimental
        description: |
            Detects a change of the policy module's DisableExtensionList through the CA's admin interface
            (event 4891). Adding szOID_NTDS_CA_SECURITY_EXT (1.3.6.1.4.1.311.25.2) removes the SID security
            extension from every certificate the CA issues, so certificates are again mapped by name only
            (ESC16; Certify "manage-ca --esc16").
        references:
            - https://github.com/ly4k/Certipy/wiki
            - https://github.com/GhostPack/Certify
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4891
            keywords:
                - 'DisableExtensionList'
            condition: selection and keywords
        falsepositives:
            - Administrators removing the security extension from the list
        level: high
        """#),
        (folder + "adcs_ca_config_changed.yml", #"""
        title: ADCS - CA Configuration Entry Changed
        id: b9f2c1a7-b971-41a5-b8e6-a2ea72b259a4
        status: experimental
        description: |
            Detects any other change of the CA configuration through its admin interface (event 4891):
            policy and exit modules, CRL and AIA locations, validity periods. EditFlags, InterfaceFlags and
            DisableExtensionList are reported by their own rules.
        references:
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4891
            filter_reported:
                - 'EditFlags'
                - 'InterfaceFlags'
                - 'DisableExtensionList'
            condition: selection and not filter_reported
        falsepositives:
            - Planned configuration changes by PKI administrators
        level: medium
        """#),
        (folder + "adcs_ca_property_changed.yml", #"""
        title: ADCS ESC7 - CA Property Changed (Published Templates, Key Recovery Agents)
        id: 27ad5db5-b121-4b24-a55b-5fd6fb614ae6
        status: experimental
        description: |
            Detects a change of a CA property through its admin interface (event 4892). Certify and Certipy
            publish a template on the CA this way (CR_PROP_TEMPLATES, e.g. enabling SubCA or a vulnerable
            template with Manage CA rights - ESC7); key recovery agent changes are logged the same way.
        references:
            - https://github.com/GhostPack/Certify
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4892
            condition: selection
        falsepositives:
            - Templates published or removed by PKI administrators
        level: medium
        """#),
        (folder + "adcs_ca_database_rows_deleted.yml", #"""
        title: ADCS - Rows Deleted From The CA Database
        id: 027cb21e-93fe-4116-9308-5068b9e8190e
        status: experimental
        description: |
            Detects rows deleted from the CA database (event 4896), e.g. "certutil -deleterow". Requests and
            issued certificates of an attack can be removed this way after the fact.
        references:
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.defense-impairment
            - attack.t1070
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4896
            condition: selection
        falsepositives:
            - Database cleanup of expired certificates and failed requests by PKI administrators
        level: high
        """#),
        (folder + "adcs_ca_backup_started.yml", #"""
        title: ADCS ESC5 - CA Backup Started
        id: a5939ce9-c5d1-4a09-ba94-7518503cc846
        status: experimental
        description: |
            Detects a backup of the CA (event 4876): "certutil -backup", "-backupKey" or the CA console. A
            backup with the key exports the CA private key, which signs certificates for any account outside
            the CA ("golden certificate"); whoever controls the CA server (ESC5) can take it.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.credential-access
            - attack.persistence
            - attack.t1649
            - attack.t1552.004
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4876
            condition: selection
        falsepositives:
            - Scheduled CA backups
        level: medium
        """#),
    ]
}
