extension AdcsRules {
    static let directory: [(path: String, yaml: String)] = [
        (folder + "adcs_ad_template_object_modified.yml", #"""
        title: ADCS ESC4 - Certificate Template Object Modified In Active Directory
        id: 97f604aa-21f2-419a-8d3a-fc9eb494c86a
        status: experimental
        description: |
            Detects a change of a certificate template object (pKICertificateTemplate) in Active Directory:
            name flags, enrollment flags, EKUs, required signatures, permissions. Whoever may write a template
            (ESC4) makes it exploitable this way; the CA reports the same change only later (4899), when it
            loads the template again. AttributeLDAPDisplayName and AttributeValue show what changed.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                ObjectClass: 'pKICertificateTemplate'
            condition: selection
        falsepositives:
            - Templates edited by PKI administrators
        level: medium
        """#),
        (folder + "adcs_ad_template_enrollee_supplies_subject.yml", #"""
        title: ADCS ESC4 - Template Object Set To Let The Enrollee Supply The Subject
        id: 3492d47f-114a-46cc-ac76-a37b0513ee72
        status: experimental
        description: |
            Detects msPKI-Certificate-Name-Flag of a template object written with bit 0x1
            (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT): the enrollee now names the certificate's subject - ESC4 abuse
            that turns the template into an ESC1 template. The value is a signed decimal number; the bit is set
            when it is odd.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://github.com/ly4k/Certipy
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                ObjectClass: 'pKICertificateTemplate'
                AttributeLDAPDisplayName: 'msPKI-Certificate-Name-Flag'
                OperationType: '%%14674'
                AttributeValue|re: '^-?[0-9]*[13579]$'
            condition: selection
        falsepositives:
            - Administrators building a template for web server or offline requests
        level: high
        """#),
        (folder + "adcs_ad_pki_object_permissions_changed.yml", #"""
        title: ADCS ESC4/ESC5 - PKI Object Permissions Changed In Active Directory
        id: 212850fb-b12b-47a6-ae4a-288f2f0a96c4
        status: experimental
        description: |
            Detects a new security descriptor (nTSecurityDescriptor) on an object under Public Key Services:
            a template (ESC4), the CA's enrollment service, NTAuthCertificates, the OID or template containers
            (ESC5). Write or full control for a broad group lets it rewrite templates, publish templates or
            trust its own CA.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
            - attack.t1222.001
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                ObjectDN|contains: 'CN=Public Key Services,CN=Services,CN=Configuration,'
                AttributeLDAPDisplayName: 'nTSecurityDescriptor'
            condition: selection
        falsepositives:
            - Permission changes by PKI administrators
        level: high
        """#),
        (folder + "adcs_ad_ntauthcertificates_modified.yml", #"""
        title: ADCS ESC5 - NTAuthCertificates Modified
        id: 1f974db4-28c0-44c0-87fe-b9aa3555c304
        status: experimental
        description: |
            Detects a change of the CA certificates in NTAuthCertificates. Domain controllers accept
            certificate logons only for certificates of CAs listed there; adding a CA the attacker controls
            lets them sign certificates for any account (ESC5).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.persistence
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1556
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                ObjectDN|startswith: 'CN=NTAuthCertificates,CN=Public Key Services,'
                AttributeLDAPDisplayName: 'cACertificate'
            condition: selection
        falsepositives:
            - Installation or renewal of an enterprise CA (certutil -dspublish ... NTAuthCA)
        level: high
        """#),
        (folder + "adcs_ad_ca_published_templates_changed.yml", #"""
        title: ADCS ESC5/ESC7 - Templates Published On A CA Changed In Active Directory
        id: 571214b8-0c14-494c-b2cd-1b8e239eeb2f
        status: experimental
        description: |
            Detects a change of certificateTemplates on a CA's enrollment service object: a template was
            published on the CA or removed from it. Publishing SubCA or a vulnerable template makes it
            requestable (ESC7 with Manage CA rights, ESC5 with write access to the object).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                ObjectClass: 'pKIEnrollmentService'
                AttributeLDAPDisplayName: 'certificateTemplates'
            condition: selection
        falsepositives:
            - Templates published or removed by PKI administrators
        level: medium
        """#),
        (folder + "adcs_ad_pki_object_created_or_deleted.yml", #"""
        title: ADCS ESC5 - PKI Object Created Or Deleted In Active Directory
        id: 15e7f315-bc44-4520-9ea2-ea098e9047d4
        status: experimental
        description: |
            Detects objects created (5137) or deleted (5141) under Public Key Services: certificate templates,
            enrollment services (CAs), certification authorities, AIA entries, issuance policy OIDs. With
            write access to these containers (ESC5) an attacker adds a template or a CA of their own.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.persistence
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID:
                    - 5137
                    - 5141
                ObjectDN|contains: 'CN=Public Key Services,CN=Services,CN=Configuration,'
            condition: selection
        falsepositives:
            - New templates, CA installation or removal by PKI administrators
        level: medium
        """#),
        (folder + "adcs_ad_oid_group_link.yml", #"""
        title: ADCS ESC13 - Issuance Policy Linked To A Group
        id: 709e5693-d91e-4263-b972-53ec0c41e201
        status: experimental
        description: |
            Detects a change of msDS-OIDToGroupLink on an issuance policy (msPKI-Enterprise-Oid). A
            certificate with that policy makes its holder a member of the linked group at logon; linking a
            privileged group to the policy of a template a low-privileged user may enroll in is ESC13.
        references:
            - https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on CN=Public Key Services,CN=Services,CN=Configuration,<forest root> inherited by its objects'
        detection:
            selection:
                EventID: 5136
                AttributeLDAPDisplayName: 'msDS-OIDToGroupLink'
            condition: selection
        falsepositives:
            - Authentication mechanism assurance configured by administrators
        level: high
        """#),
        (folder + "adcs_ad_alt_security_identities_weak.yml", #"""
        title: ADCS ESC14 - Weak Explicit Certificate Mapping Added
        id: ca761c96-e124-4ed0-8a22-19af0a9c8457
        status: experimental
        description: |
            Detects an altSecurityIdentities value that maps a certificate to the account by subject or e-mail
            (X509:<I>...<S>..., X509:<S>..., X509:<RFC822>...). Such a mapping is weak: any certificate with
            that subject or e-mail logs on as the account. Writing one to a privileged account and enrolling a
            certificate with the matching name is ESC14.
        references:
            - https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9
            - https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.persistence
            - attack.t1649
            - attack.t1556
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on the user and computer objects (e.g. inherited from the domain root)'
        detection:
            selection:
                EventID: 5136
                AttributeLDAPDisplayName: 'altSecurityIdentities'
                OperationType: '%%14674'
                AttributeValue|contains:
                    - '<S>'
                    - '<RFC822>'
            condition: selection
        falsepositives:
            - Legacy smart card mappings by subject
        level: high
        """#),
        (folder + "adcs_ad_alt_security_identities_changed.yml", #"""
        title: ADCS ESC14 - Explicit Certificate Mapping Changed
        id: 7102bb63-f74e-4149-b71d-d97cf5b10502
        status: experimental
        description: |
            Detects other changes of altSecurityIdentities (strong mappings by issuer and serial number, SKI or
            public key hash, and removals). A certificate mapped this way logs on as the account; adding one to
            a privileged account is a persistence and ESC14 path. Weak mappings are reported by their own rule.
        references:
            - https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.persistence
            - attack.t1649
            - attack.t1556
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Directory Service Changes" and a SACL on the user and computer objects (e.g. inherited from the domain root)'
        detection:
            selection:
                EventID: 5136
                AttributeLDAPDisplayName: 'altSecurityIdentities'
            filter_weak:
                OperationType: '%%14674'
                AttributeValue|contains:
                    - '<S>'
                    - '<RFC822>'
            condition: selection and not filter_weak
        falsepositives:
            - Strong certificate mappings added by administrators (KB5014754 migration)
        level: medium
        """#),
        (folder + "adcs_upn_set_to_another_identity.yml", #"""
        title: ADCS ESC9/ESC10 - User Principal Name Set Without Domain Or To A Computer Name
        id: 98c982a8-6228-4594-9dbb-5bc7019a5d8d
        status: experimental
        description: |
            Detects a user principal name written without "@suffix" (e.g. "Administrator") or in the form of a
            computer account ("HOST$@domain"). ESC9 and ESC10 rename the UPN of an account the attacker can
            write to the name of the victim, enroll a certificate with it, and restore the UPN: the domain
            controller then maps the certificate to the victim. Look for the restoring change and a
            certificate request of the same account in between.
        references:
            - https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
            - attack.t1098
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "User Account Management" (4738); for 5136 "Directory Service Changes" and a SACL on the user objects'
        detection:
            selection_4738:
                EventID: 4738
            filter_4738_unchanged:
                UserPrincipalName:
                    - '-'
                    - '%%1793'
                    - ''
            upn_4738:
                - UserPrincipalName|contains: '$@'
                - UserPrincipalName|re: '^[^@]+$'
            selection_5136:
                EventID: 5136
                AttributeLDAPDisplayName: 'userPrincipalName'
                OperationType: '%%14674'
            upn_5136:
                - AttributeValue|contains: '$@'
                - AttributeValue|re: '^[^@]+$'
            condition: (selection_4738 and not filter_4738_unchanged and upn_4738) or (selection_5136 and upn_5136)
        falsepositives:
            - Accounts whose UPN is deliberately set without a suffix
        level: high
        """#),
    ]
}
