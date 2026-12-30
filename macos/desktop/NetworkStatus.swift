import Foundation
import Darwin

struct LineNetwork: Decodable {
    let interface: String
    let routes: [String]
    let servers: [String]
    let domains: [String]
    let full: Bool

    func match(_ address: String) -> String? {
        guard let ip = Self.ipv4(address) else { return nil }
        return routes.compactMap { route -> (Int, String)? in
            let parts = route.split(separator: "/")
            guard let first = parts.first, let network = Self.ipv4(String(first)),
                  let bits = parts.count == 1 ? 32 : Int(parts[1]), (1...32).contains(bits),
                  (network ^ ip).leadingZeroBitCount >= bits else { return nil }
            return (bits, route)
        }.max { $0.0 < $1.0 }?.1
    }

    private static func ipv4(_ text: String) -> UInt32? {
        var value = in_addr()
        guard inet_pton(AF_INET, text, &value) == 1 else { return nil }
        return UInt32(bigEndian: value.s_addr)
    }
}

struct EngineEvent: Decodable {
    enum Kind: String, Decodable {
        case dial, otp, challenge, authorization, authenticated, online, checking, degraded, noRoutes, retry, error
    }
    let kind: Kind
    let message: String
    let network: LineNetwork?
}

struct LineRuntime {
    var desired = false
    var state = "未连接"
    var details = ""
    var since: Date?
    var job: Process?
    var pipe: Pipe?
    var network: LineNetwork?
    var needsHelperHelp: Bool {
        state == "连接中断" && (details.contains("网络助手") || details == "授权取消或安装失败")
    }

    mutating func receive(_ event: EngineEvent) {
        network = event.network
        details = ""
        let established = [.online, .checking, .degraded, .noRoutes].contains(event.kind)
        since = established ? (since ?? Date()) : nil
        if established { details = event.message }
        switch event.kind {
        case .dial: state = "正在连接"
        case .otp: state = "等待新验证码"
        case .challenge: state = "等待验证码"
        case .authorization: state = "等待授权"
        case .authenticated: state = "配置网络"
        case .retry: state = "等待重连"; details = event.message
        case .online: state = "已连接"
        case .checking: state = "检测中"
        case .degraded: state = "网络异常"
        case .noRoutes: state = "无可用路由"
        case .error:
            state = "连接中断"
            details = event.message
        }
    }
}

// Resolve only on explicit request. Never send a probe to the destination.
enum NetworkDiagnosis {
    struct Destination {
        let ip: String
        let interface: String?
    }

    static func lookup(_ host: String) throws -> [Destination] {
        guard !host.isEmpty, host.utf8.count <= 254,
              host.utf8.allSatisfy({ $0 > 32 && $0 < 127 }),
              host.range(of: "^[a-zA-Z0-9._-]+$", options: .regularExpression) != nil else {
            throw Failure("请输入域名或 IPv4 地址，无需协议和端口。")
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &list) == 0, let first = list else {
            throw Failure("系统解析器没有返回 IPv4 地址。请检查域名和线路 DNS 配置。")
        }
        defer { freeaddrinfo(first) }
        var result = [Destination]()
        while let entry = list, result.count < 8 {
            let info = entry.pointee
            list = info.ai_next
            var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(info.ai_addr, info.ai_addrlen, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(cString: name)
            if result.contains(where: { $0.ip == ip }) { continue }
            let task = Process(), pipe = Pipe()
            task.executableURL = URL(fileURLWithPath: "/sbin/route")
            task.arguments = ["-n", "get", ip]
            task.standardOutput = pipe
            task.standardError = FileHandle.nullDevice
            try task.run()
            let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            task.waitUntilExit()
            let line = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .first { $0.hasPrefix("interface:") }
            let device = line.map { String($0.dropFirst(10)).trimmingCharacters(in: .whitespaces) }
            result.append(Destination(ip: ip, interface: device))
        }
        return result
    }
}
