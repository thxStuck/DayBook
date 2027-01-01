extension AdcsRules {
    static let templates: [(path: String, yaml: String)] = [
        (folder + "adcs_template_any_purpose_or_no_eku.yml", #"""
        title: ADCS ESC2 - Template With Any Purpose EKU Or Without EKU Loaded Or Updated
        id: ff9b9e11-a5f5-48dc-9afd-73def34d7efb
        status: experimental
        description: |
            Detects a certificate template with the Any Purpose EKU (2.5.29.37.0) or without any EKU
            (empty pKIExtendedKeyUsage) that the CA loaded (4898) or loaded after a change (4899), unless it
            requires manager approval. Such a certificate is usable for client authentication, as an
            enrollment agent certificate (ESC3) and, without EKU, to sign other certificates (ESC2). Check
            the Security Descriptor in the event: enrollment rights of Domain Users, Domain Computers or
            Authenticated Users make it exploitable.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            load:
                EventID: 4898
            load_eku:
                - TemplateContent|contains: '2.5.29.37.0'
                - TemplateContent|re: 'pKIExtendedKeyUsage =[ \t]*\r?\n(?:[ \t]*\r?\n)*[A-Za-z]'
            update:
                EventID: 4899
            update_eku:
                - NewTemplateContent|contains: '2.5.29.37.0'
                - NewTemplateContent|re: 'pKIExtendedKeyUsage =[ \t]*\r?\n(?:[ \t]*\r?\n)*[A-Za-z]'
            filter_approval:
                - TemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
                - NewTemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
            condition: ((load and load_eku) or (update and update_eku)) and not filter_approval
        falsepositives:
            - The SubCA and CA templates (no EKU) when an administrator issues a CA certificate
            - Templates enrollable only by administrators
        level: medium
        """#),
        (folder + "adcs_template_certificate_request_agent.yml", #"""
        title: ADCS ESC3 - Template With Certificate Request Agent Policy Loaded Or Updated
        id: e29826a4-533c-42d3-8241-e011fe7377d7
        status: experimental
        description: |
            Detects a certificate template that carries the Certificate Request Agent OID
            (1.3.6.1.4.1.311.20.2.1) - as its EKU (it issues enrollment agent certificates) or as the
            application policy required in authorized signatures (it accepts requests on behalf of other
            users) - loaded (4898) or loaded after a change (4899) by the CA, unless it requires manager
            approval. Both halves of ESC3; check who may enroll in the Security Descriptor of the event.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            load:
                EventID: 4898
                TemplateContent|contains: '1.3.6.1.4.1.311.20.2.1'
            update:
                EventID: 4899
                NewTemplateContent|contains: '1.3.6.1.4.1.311.20.2.1'
            filter_approval:
                - TemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
                - NewTemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
            condition: (load or update) and not filter_approval
        falsepositives:
            - Smart card enrollment stations and NDES with enrollment agent templates restricted to them
        level: medium
        """#),
        (folder + "adcs_template_no_security_extension.yml", #"""
        title: ADCS ESC9 - Template Without The SID Security Extension Loaded Or Updated
        id: ef3df5de-6b7c-4b3f-97a8-33ca0cded13b
        status: experimental
        description: |
            Detects a certificate template with CT_FLAG_NO_SECURITY_EXTENSION (0x80000 in
            msPKI-Enrollment-Flag) loaded (4898) or loaded after a change (4899) by the CA. Its certificates
            carry no SID of the requester, so the domain controller maps them by the name in the certificate:
            whoever can rewrite the UPN of an account they control to that of a victim gets a certificate for
            the victim (ESC9). The flag is found by name or by its bit in the msPKI-Enrollment-Flag line.
        references:
            - https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
        logsource:
            product: windows
            service: security
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            load:
                EventID: 4898
            load_flag:
                - TemplateContent|contains: 'CT_FLAG_NO_SECURITY_EXTENSION'
                - TemplateContent|re: 'msPKI-Enrollment-Flag = 0x[0-9a-fA-F]*[89a-fA-F][0-9a-fA-F]{4}\b'
            update:
                EventID: 4899
            update_flag:
                - NewTemplateContent|contains: 'CT_FLAG_NO_SECURITY_EXTENSION'
                - NewTemplateContent|re: 'msPKI-Enrollment-Flag = 0x[0-9a-fA-F]*[89a-fA-F][0-9a-fA-F]{4}\b'
            condition: (load and load_flag) or (update and update_flag)
        falsepositives:
            - Templates for devices that cannot handle the security extension
        level: medium
        """#),
        (folder + "adcs_template_enrollee_supplies_subject_enabled.yml", #"""
        title: ADCS ESC4 - Template Changed To Let The Enrollee Supply The Subject
        id: 9a25d281-a43d-4446-9509-30b13ee0ddac
        status: experimental
        description: |
            Detects a template change (4899) after which the enrollee supplies the subject
            (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) while the old content did not allow it. Whoever may write a
            template (ESC4) turns it into an ESC1 template this way - Certipy "template
            -write-default-configuration" - requests a certificate for any account and often restores the
            template afterwards (a second 4899).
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
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4899
                NewTemplateContent|contains: 'CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT'
            filter_before:
                OldTemplateContent|contains: 'CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT'
            condition: selection and not filter_before
        falsepositives:
            - Administrators building a template for web server or offline requests
        level: high
        """#),
        (folder + "adcs_template_weakened.yml", #"""
        title: ADCS ESC4 - Template Changed - Approval Removed Or Risky Usage Added
        id: 70215e8f-115d-48d7-8625-5e2258f351d1
        status: experimental
        description: |
            Detects a template change (4899) that weakens it compared with the old content: manager
            approval (CT_FLAG_PEND_ALL_REQUESTS) removed, or added Any Purpose, Certificate Request Agent,
            client authentication EKUs (Client Authentication, PKINIT, Smart Card Logon) or
            CT_FLAG_NO_SECURITY_EXTENSION. Typical ESC4 abuse: make a template exploitable, enroll, restore.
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
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4899
            approval_old:
                OldTemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
            approval_new:
                NewTemplateContent|contains: 'CT_FLAG_PEND_ALL_REQUESTS'
            anypurpose_new:
                NewTemplateContent|contains: '2.5.29.37.0'
            anypurpose_old:
                OldTemplateContent|contains: '2.5.29.37.0'
            agent_new:
                NewTemplateContent|contains: '1.3.6.1.4.1.311.20.2.1'
            agent_old:
                OldTemplateContent|contains: '1.3.6.1.4.1.311.20.2.1'
            clientauth_new:
                NewTemplateContent|contains:
                    - '1.3.6.1.5.5.7.3.2'
                    - '1.3.6.1.5.2.3.4'
                    - '1.3.6.1.4.1.311.20.2.2'
            clientauth_old:
                OldTemplateContent|contains:
                    - '1.3.6.1.5.5.7.3.2'
                    - '1.3.6.1.5.2.3.4'
                    - '1.3.6.1.4.1.311.20.2.2'
            nosecext_new:
                NewTemplateContent|contains: 'CT_FLAG_NO_SECURITY_EXTENSION'
            nosecext_old:
                OldTemplateContent|contains: 'CT_FLAG_NO_SECURITY_EXTENSION'
            condition: selection and ((approval_old and not approval_new) or (anypurpose_new and not anypurpose_old) or (agent_new and not agent_old) or (clientauth_new and not clientauth_old) or (nosecext_new and not nosecext_old))
        falsepositives:
            - Planned template changes by PKI administrators
        level: high
        """#),
        (folder + "adcs_template_updated.yml", #"""
        title: ADCS ESC4 - Certificate Template Updated
        id: 979b7438-a85d-4088-906f-5e2da9371cb3
        status: experimental
        description: |
            Lists every template change the CA noticed (4899) with old and new content, for the timeline of
            an ESC4 investigation. Changes that weaken a template are reported with a higher level by their
            own rules.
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
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4899
            condition: selection
        falsepositives:
            - Planned template changes by PKI administrators
        level: low
        """#),
        (folder + "adcs_template_security_updated.yml", #"""
        title: ADCS ESC4 - Certificate Template Permissions Updated
        id: 09c63f03-4e2f-49b5-b015-ae57b8531370
        status: experimental
        description: |
            Detects a change of a template's permissions noticed by the CA (4900), with old and new security
            descriptor. Granting enrollment or write rights on a template to a broad group makes it
            exploitable (ESC1-ESC3) or rewritable (ESC4).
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
            definition: 'CA server: certutil -setreg policy\EditFlags +EDITF_AUDITCERTTEMPLATELOAD, certutil -setreg CA\AuditFilter 127 (restart CertSvc) and the audit subcategory "Certification Services"'
        detection:
            selection:
                EventID: 4900
            condition: selection
        falsepositives:
            - Planned permission changes by PKI administrators
        level: medium
        """#),
    ]
}
