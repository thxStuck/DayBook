enum WindowsVocabulary {
    static let fields = [

        "TargetUserName", "TargetDomainName", "TargetUserSid", "TargetSid", "TargetLogonId", "SubjectUserName",
        "SubjectDomainName", "SubjectUserSid", "SubjectLogonId", "LogonType", "LogonProcessName",
        "AuthenticationPackageName", "LmPackageName", "WorkstationName", "Workstation", "IpAddress", "IpPort",
        "ProcessName", "ProcessId", "Status", "SubStatus", "FailureReason", "TargetServerName", "TargetInfo",
        "ElevatedToken", "ImpersonationLevel", "PrivilegeList", "MemberName", "MemberSid", "UserPrincipalName",
        "SamAccountName", "DisplayName", "UserAccountControl", "AllowedToDelegateTo", "SidHistory",

        "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType", "PreAuthType", "CertIssuerName",
        "CertSerialNumber", "CertThumbprint", "TransmittedServices",

        "NewProcessName", "NewProcessId", "ParentProcessName", "CommandLine", "TokenElevationType", "MandatoryLabel",
        "ServiceFileName", "ServiceType", "StartType", "AccountName", "ImagePath", "TaskName", "TaskContent",
        "ScriptBlockText", "ScriptBlockId",

        "Image", "OriginalFileName", "ParentImage", "ParentCommandLine", "Hashes", "TargetFilename", "TargetObject",
        "Details", "EventType", "DestinationIp", "DestinationPort", "DestinationHostname", "SourceIp", "SourcePort",
        "Protocol", "Initiated", "QueryName", "ImageLoaded", "Signed", "Signature", "GrantedAccess", "SourceImage",
        "TargetImage", "PipeName",

        "ShareName", "ShareLocalPath", "RelativeTargetName", "AccessMask", "AccessList", "ObjectType", "ObjectName",
        "ObjectServer", "HandleId", "ObjectValueName", "OldValue", "NewValue", "OperationType",

        "ObjectDN", "ObjectClass", "ObjectGUID", "AttributeLDAPDisplayName", "AttributeValue", "OpCorrelationID",
        "Properties",

        "RequestId", "Requester", "Attributes", "Disposition", "SubjectKeyIdentifier", "Subject",
        "SubjectAlternativeName", "CertificateTemplate", "SerialNumber", "AuthenticationService",
        "AuthenticationLevel", "DCOMorRPC", "TemplateContent", "NewTemplateContent", "OldTemplateContent",
        "SecurityDescriptor", "NewSecurityDescriptor", "OldSecurityDescriptor", "Node", "Entry", "Value", "Property",
    ]
    private static let byLower = Dictionary(fields.map { ($0.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })

    static func field(_ lowercased: String) -> String? { byLower[lowercased] }
}
