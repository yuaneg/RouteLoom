import Foundation

enum Updates {
    static let latest = URL(string: "https://github.com/yuaneg/RouteLoom/releases/latest")!

    static func parts(_ text: String) -> [Int]? {
        let fields = text.split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 3 else { return nil }
        let numbers = fields.compactMap { Int($0) }
        guard numbers.count == 3, numbers.map(String.init).joined(separator: ".") == text,
              numbers.allSatisfy({ $0 >= 0 }) else { return nil }
        return numbers
    }

    static func version(_ url: URL) -> String? {
        let prefix = "https://github.com/yuaneg/RouteLoom/releases/tag/v"
        guard url.absoluteString.hasPrefix(prefix) else { return nil }
        let value = String(url.absoluteString.dropFirst(prefix.count))
        return parts(value) == nil ? nil : value
    }

    static func check(current: String) async throws -> (String, Bool, URL) {
        // Follow GitHub's Latest link without downloading the page or a release asset.
        var request = URLRequest(url: latest, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 12)
        request.httpMethod = "HEAD"
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let (_, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              let url = http.url, let tag = version(url),
              let installed = parts(current), let remote = parts(tag)
        else { throw URLError(.badServerResponse) }
        return (tag, installed.lexicographicallyPrecedes(remote), url)
    }
}
