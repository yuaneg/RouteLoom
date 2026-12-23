import Foundation

@main struct UpdateTests {
    static func main() async throws {
        let base = "https://github.com/yuaneg/RouteLoom/releases/tag/v"
        precondition(Updates.version(URL(string: base + "2.0.14")!) == "2.0.14")
        for suffix in ["2.0", "2.0.14-beta", "2..1", "2.0.-1", "2.0.1/other"] {
            precondition(Updates.version(URL(string: base + suffix)!) == nil)
        }
        precondition(Updates.version(URL(string: "https://example.org/releases/tag/v9.9.9")!) == nil)
        let old = Updates.parts("2.0.9")!, new = Updates.parts("2.0.14")!
        precondition(old.lexicographicallyPrecedes(new))
        precondition(!new.lexicographicallyPrecedes(old) && !new.lexicographicallyPrecedes(new))
        if CommandLine.arguments.contains("--live") {
            let result = try await Updates.check(current: "0.0.0")
            print(result)
            precondition(result.1)
        }
        print("Release checks passed")
    }
}
