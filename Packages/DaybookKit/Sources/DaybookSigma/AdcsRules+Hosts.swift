extension AdcsRules {
    static let hosts: [(path: String, yaml: String)] = [
        (folder + "adcs_pkinit_builtin_administrator.yml", #"""
        title: ADCS - Certificate Logon (PKINIT) Of The Built-In Administrator
        id: 3c1857c7-bec5-4e38-84a0-b9d46bf83fa8
        status: experimental
        description: |
            Detects a Kerberos TGT requested with a certificate (PKINIT, pre-authentication types 15-17) for
            the built-in Administrator (SID ending in -500). Most AD CS escalations (ESC1-ESC4, ESC6, ESC9,
            ESC10, ESC13-ESC16) end with such a logon of a privileged account. CertIssuerName,
            CertSerialNumber and CertThumbprint identify the certificate, IpAddress the client: find the
            issuance on the CA (4887; SerialNumber with the 2025 audit update) and compare its Requester.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.credential-access
            - attack.t1649
            - attack.t1550
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Kerberos Authentication Service"'
        detection:
            selection:
                EventID: 4768
                PreAuthType:
                    - '15'
                    - '16'
                    - '17'
                TargetSid|endswith: '-500'
            condition: selection
        falsepositives:
            - The built-in Administrator logging on with a smart card
        level: high
        """#),
        (folder + "adcs_pkinit_user_account.yml", #"""
        title: ADCS - Certificate Logon (PKINIT) Of A User Account
        id: e9b4e0f3-b45d-4e0e-b326-dfb5f4feecc3
        status: experimental
        description: |
            Lists Kerberos TGTs requested with a certificate (PKINIT) for user accounts. Where nobody logs on
            with smart cards, every such logon deserves a look: it is how a certificate obtained through AD CS
            abuse is used. Compare the account with the Requester of the certificate's issuance on the CA.
            Computer accounts are left out (see the SigmaHQ rule "PetitPotam Suspicious Kerberos TGT
            Request"), the built-in Administrator has its own rule.
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.credential-access
            - attack.t1649
            - attack.t1550
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Kerberos Authentication Service"'
        detection:
            selection:
                EventID: 4768
                PreAuthType:
                    - '15'
                    - '16'
                    - '17'
            filter_computer:
                TargetUserName|endswith: '$'
            filter_builtin_admin:
                TargetSid|endswith: '-500'
            condition: selection and not 1 of filter_*
        falsepositives:
            - Smart card logons, Windows Hello for Business, certificate-based authentication of Entra ID joined devices
        level: low
        """#),
        (folder + "adcs_kdc_certificate_rejected.yml", #"""
        title: ADCS ESC9/ESC10 - KDC Rejected A Certificate Older Than The Account Or With Another SID
        id: 96097002-7160-457a-8725-60e2ba75c8b9
        status: experimental
        description: |
            Detects KDC events of KB5014754: 40 (48 on Windows Server 2008 and 2008 R2) - a certificate without
            strong mapping that is older than the account it maps to; 49 (Windows Server 2008 and 2008 R2) - the
            SID in the certificate differs from the SID of the account. Both appear when a certificate is
            presented for an account it was not issued to: a UPN or name swap (ESC9, ESC10), a recreated
            account, CVE-2022-26923. On current domain controllers the SID mismatch is event 41, reported
            together with 39 by the SigmaHQ rule "Certificate Use With No Strong Mapping".
        references:
            - https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            service: system
        detection:
            selection:
                Provider_Name:
                    - 'Kerberos-Key-Distribution-Center'
                    - 'Microsoft-Windows-Kerberos-Key-Distribution-Center'
                EventID:
                    - 40
                    - 48
                    - 49
            condition: selection
        falsepositives:
            - Accounts deleted and recreated with the same name while their old certificates are still in use
        level: medium
        """#),
        (folder + "adcs_registry_editflags_san.yml", #"""
        title: ADCS ESC6 - EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled In The Registry
        id: 8d1df497-244a-4659-b366-93f33873e387
        status: experimental
        description: |
            Detects the policy module's EditFlags written with EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000) set,
            e.g. "certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2". After the CA restarts,
            every requester can put any name into the certificate through the SAN request attribute (ESC6).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            category: registry_set
        detection:
            selection:
                TargetObject|contains: '\Services\CertSvc\Configuration\'
                TargetObject|endswith: '\EditFlags'
                Details|re: '^DWORD \(0x[0-9a-fA-F]*[4-7c-fC-F][0-9a-fA-F]{4}\)$'
            condition: selection
        falsepositives:
            - CAs that need the flag by design; any other EditFlags change on such a CA
        level: high
        """#),
        (folder + "adcs_registry_interfaceflags_encryption.yml", #"""
        title: ADCS ESC11 - CA RPC Encryption Enforcement Disabled In The Registry
        id: 44378514-59aa-48b3-b3c5-e96c5809bf06
        status: experimental
        description: |
            Detects the CA's InterfaceFlags written without IF_ENFORCEENCRYPTICERTREQUEST (0x200), e.g.
            "certutil -setreg CA\InterfaceFlags -IF_ENFORCEENCRYPTICERTREQUEST". After the CA restarts it
            accepts unencrypted RPC requests, and NTLM authentication can be relayed to it (ESC11).
        references:
            - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            category: registry_set
        detection:
            selection:
                TargetObject|contains: '\Services\CertSvc\Configuration\'
                TargetObject|endswith: '\InterfaceFlags'
                Details|re: '^DWORD \(0x[0-9a-fA-F]*[014589cdCD][0-9a-fA-F]{2}\)$'
            condition: selection
        falsepositives:
            - CAs that still serve Windows XP / Server 2003 clients
        level: high
        """#),
        (folder + "adcs_registry_disableextensionlist.yml", #"""
        title: ADCS ESC16 - CA DisableExtensionList Changed In The Registry
        id: 0e286ada-0a65-41da-80bc-514674af2c25
        status: experimental
        description: |
            Detects a write of the policy module's DisableExtensionList, e.g. "certutil -setreg
            policy\DisableExtensionList +1.3.6.1.4.1.311.25.2". With szOID_NTDS_CA_SECURITY_EXT in the list
            no certificate of the CA carries the SID security extension, and certificates are mapped by name
            again (ESC16). The value is a list of OIDs; check whether 1.3.6.1.4.1.311.25.2 was added.
        references:
            - https://github.com/ly4k/Certipy/wiki
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            category: registry_set
        detection:
            selection:
                TargetObject|contains: '\Services\CertSvc\Configuration\'
                TargetObject|endswith: '\DisableExtensionList'
            condition: selection
        falsepositives:
            - Administrators editing the list of disabled extensions
        level: high
        """#),
        (folder + "adcs_registry_weak_certificate_mapping.yml", #"""
        title: ADCS ESC10 - Weak Certificate Mapping Enabled In The Registry
        id: 61f6b965-9163-4bee-b0b4-bdee089cc35d
        status: experimental
        description: |
            Detects StrongCertificateBindingEnforcement of the KDC set to 0 (disabled) or 1 (compatibility
            mode), or Schannel's CertificateMappingMethods written with the UPN mapping bit (0x4). Both let a
            certificate map to an account by its UPN alone, which ESC10 abuses after rewriting the UPN of an
            account the attacker controls. Domain controllers with the September 2025 update ignore
            StrongCertificateBindingEnforcement, but the change still shows the intent.
        references:
            - https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
            - https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            category: registry_set
        detection:
            selection_kdc:
                TargetObject|endswith: '\Services\Kdc\StrongCertificateBindingEnforcement'
                Details:
                    - 'DWORD (0x00000000)'
                    - 'DWORD (0x00000001)'
            selection_schannel:
                TargetObject|endswith: '\SecurityProviders\Schannel\CertificateMappingMethods'
                Details|re: '^DWORD \(0x[0-9a-fA-F]*[4-7c-fC-F]\)$'
            condition: 1 of selection_*
        falsepositives:
            - Compatibility settings kept for old certificates during the KB5014754 migration
        level: high
        """#),
        (folder + "adcs_registry_audit_ca_flags.yml", #"""
        title: ADCS ESC6/ESC11/ESC16 - CA Flags Changed (Registry Auditing)
        id: 459adbd9-78ae-4b8b-8f68-742e1b8176d1
        status: experimental
        description: |
            Detects a change of EditFlags, InterfaceFlags or DisableExtensionList of the CA recorded by registry
            auditing (4657): the settings behind ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2), ESC11
            (IF_ENFORCEENCRYPTICERTREQUEST) and ESC16 (szOID_NTDS_CA_SECURITY_EXT). Compare OldValue and
            NewValue.
        references:
            - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            service: security
            definition: 'CA server: audit subcategory "Registry" and a SACL (set value) on HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
        detection:
            selection:
                EventID: 4657
                ObjectName|contains: '\Services\CertSvc\Configuration\'
                ObjectValueName:
                    - 'EditFlags'
                    - 'InterfaceFlags'
                    - 'DisableExtensionList'
            condition: selection
        falsepositives:
            - Planned configuration changes by PKI administrators
        level: medium
        """#),
        (folder + "adcs_registry_audit_certificate_mapping.yml", #"""
        title: ADCS ESC10 - Certificate Mapping Settings Changed (Registry Auditing)
        id: 3b7361e7-6866-4c28-a7e0-de30ddca5695
        status: experimental
        description: |
            Detects a change of StrongCertificateBindingEnforcement (KDC) or CertificateMappingMethods
            (Schannel) recorded by registry auditing (4657). Lower values allow the weak UPN mapping ESC10
            abuses; compare OldValue and NewValue.
        references:
            - https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            service: security
            definition: 'Domain controllers: audit subcategory "Registry" and a SACL (set value) on the Kdc service key and the Schannel key'
        detection:
            selection:
                EventID: 4657
                ObjectValueName:
                    - 'StrongCertificateBindingEnforcement'
                    - 'CertificateMappingMethods'
            condition: selection
        falsepositives:
            - Settings changed during the KB5014754 migration
        level: high
        """#),
        (folder + "adcs_registry_yubihsm_secret_access.yml", #"""
        title: ADCS ESC12 - YubiHSM Key Storage Provider Registry Key Accessed
        id: 9a3cc2b4-1544-45b7-92dc-d49dbeab0cd0
        status: experimental
        description: |
            Detects access to HKLM\SOFTWARE\Yubico\YubiHSM by a process other than the CA service. The YubiHSM
            key storage provider keeps the password of the HSM there in clear text (AuthKeysetPassword);
            anyone with a shell on a CA whose key is in a YubiHSM 2 can read it and sign certificates with the
            CA key (ESC12).
        references:
            - https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.credential-access
            - attack.t1649
            - attack.t1552.002
        logsource:
            product: windows
            service: security
            definition: 'CA server: audit subcategory "Registry" and a SACL (query value) on HKLM\SOFTWARE\Yubico\YubiHSM'
        detection:
            selection:
                EventID:
                    - 4656
                    - 4663
                ObjectType: 'Key'
                ObjectName|contains: '\SOFTWARE\Yubico\YubiHSM'
            filter_ca:
                ProcessName|endswith: '\certsrv.exe'
            condition: selection and not filter_ca
        falsepositives:
            - Administrators configuring the YubiHSM key storage provider
        level: high
        """#),
        (folder + "adcs_proc_certutil_ca_weakened.yml", #"""
        title: ADCS ESC6/ESC11/ESC16 - CA Weakened With Certutil
        id: 1aeba09b-c4d6-440a-9eb1-794eeceea732
        status: experimental
        description: |
            Detects certutil -setreg command lines that turn on EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6), remove
            IF_ENFORCEENCRYPTICERTREQUEST (ESC11) or add szOID_NTDS_CA_SECURITY_EXT to DisableExtensionList
            (ESC16).
        references:
            - https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
            - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
        logsource:
            product: windows
            category: process_creation
        detection:
            selection_esc6:
                CommandLine|contains: '+EDITF_ATTRIBUTESUBJECTALTNAME2'
            selection_esc11:
                CommandLine|contains: '-IF_ENFORCEENCRYPTICERTREQUEST'
            selection_esc16:
                CommandLine|contains|all:
                    - 'DisableExtensionList'
                    - '+1.3.6.1.4.1.311.25.2'
            condition: 1 of selection_*
        falsepositives:
            - CAs configured for legacy clients on purpose
        level: high
        """#),
        (folder + "adcs_proc_certificate_mapping_changed.yml", #"""
        title: ADCS ESC10 - Certificate Mapping Registry Value Changed From The Command Line
        id: 48faf43c-80b9-4783-8761-738a557fa0e9
        status: experimental
        description: |
            Detects command lines that write StrongCertificateBindingEnforcement or CertificateMappingMethods
            (reg add, Set-ItemProperty, New-ItemProperty, WMI SetDWORDValue): the settings that allow the weak
            certificate mapping ESC10 abuses. Reading them (inventory scripts) is not reported.
        references:
            - https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.privilege-escalation
            - attack.t1649
            - attack.t1112
        logsource:
            product: windows
            category: process_creation
        detection:
            selection_value:
                CommandLine|contains:
                    - 'StrongCertificateBindingEnforcement'
                    - 'CertificateMappingMethods'
            selection_write:
                CommandLine|contains:
                    - ' add '
                    - 'Set-ItemProperty'
                    - 'New-ItemProperty'
                    - 'SetDWORDValue'
            condition: all of selection_*
        falsepositives:
            - Settings deployed during the KB5014754 migration
        level: high
        """#),
        (folder + "adcs_proc_yubihsm_secret.yml", #"""
        title: ADCS ESC12 - YubiHSM Key Storage Provider Secret Used From The Command Line
        id: 926ed440-819d-4a42-8fbd-98b182fba17c
        status: experimental
        description: |
            Detects command lines that read the YubiHSM key storage provider's AuthKeysetPassword
            (HKLM\SOFTWARE\Yubico\YubiHSM) or use the provider, e.g. certutil -csp "YubiHSM Key Storage
            Provider". With a shell on a CA whose key is in a YubiHSM 2 this signs arbitrary certificates
            with the CA key (ESC12).
        references:
            - https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm
        author: DayBook
        date: 2026-11-10
        tags:
            - attack.credential-access
            - attack.t1649
            - attack.t1552.002
        logsource:
            product: windows
            category: process_creation
        detection:
            selection:
                CommandLine|contains:
                    - 'AuthKeysetPassword'
                    - '\Yubico\YubiHSM'
                    - 'YubiHSM Key Storage Provider'
            condition: selection
        falsepositives:
            - Administrators installing or configuring the YubiHSM key storage provider
        level: high
        """#),
    ]
}
