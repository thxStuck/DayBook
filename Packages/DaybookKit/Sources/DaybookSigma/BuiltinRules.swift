import Foundation

public enum BuiltinRules {
    public static let source = "DayBook"

    public static let version = "2026-11-10"
    public static let url = ""

    static var files: [(path: String, yaml: String)] {
        AdcsRules.requests + AdcsRules.authority + AdcsRules.templates + AdcsRules.directory + AdcsRules.hosts
    }

    public static func ruleSet() -> SigmaRuleSet {
        var set = SigmaRuleSet()
        for f in files {
            do { set.rules.append(try SigmaParser.parse(yaml: f.yaml, source: source, path: f.path)) }
            catch let e as SigmaParseError { set.failures.append(e) }
            catch { set.failures.append(SigmaParseError(source: source, path: f.path, message: "\(error)", yaml: f.yaml, title: nil)) }
        }
        set.sources = [SigmaRuleSet.Source(name: source, url: url, version: version,
                                           license: "MIT + NO CLAUDE (MITNC-1.0)", licenseURL: "LICENSE",
                                           count: files.count)]
        return set
    }
}

enum AdcsRules {
    static let folder = "daybook/windows/adcs/"
}
