import Foundation
import Darwin

struct Failure: LocalizedError {
    let message:String
    init(_ message:String){self.message=message}
    var errorDescription:String?{message}
}
enum Importer {
    // Permit client networking and TLS options only. Ignore pushed local routing policy.
    static let allowed=Set("static-challenge http-proxy socks-proxy pkcs12 extra-certs client tls-client dev proto remote remote-random remote-cert-tls remote-cert-ku remote-cert-eku verify-x509-name peer-fingerprint nobind persist-key persist-tun cipher data-ciphers data-ciphers-fallback auth auth-nocache auth-user-pass ca cert key tls-auth tls-crypt tls-crypt-v2 key-direction tls-version-min tls-version-max tls-cipher tls-ciphersuites reneg-sec resolv-retry connect-retry connect-retry-max connect-timeout keepalive ping ping-restart explicit-exit-notify comp-lzo compress allow-compression tun-mtu tun-mtu-extra mssfix fragment topology pull verb mute mute-replay-warnings sndbuf rcvbuf fast-io float port proto-force route-delay auth-retry ifconfig route-gateway tls-timeout hand-window replay-window remote-random-hostname server-poll-timeout".split(separator:" ").map(String.init))
    static let blocks:Set<String>=["ca","cert","key","tls-auth","tls-crypt","tls-crypt-v2","extra-certs"]
    // Single and double quotes, escaped spaces, and trailing option comments.
    static func arguments(_ line:String)throws->[String] {
        var fields=[String](), token="", escaped=false
        var quote:Character?
        for ch in line {
            if escaped { token.append(ch); escaped=false; continue }
            if ch=="\\" && quote != "'" { escaped=true; continue }
            if let q=quote {
                if ch==q {quote=nil}else{token.append(ch)}
            }else if ch=="\"" || ch=="'" {quote=ch}
            else if ch.isWhitespace {
                if !token.isEmpty {fields.append(token);token=""}
            }else if (ch=="#" || ch==";") && token.isEmpty {break}
            else {token.append(ch)}
        }
        guard !escaped && quote==nil else{throw Failure("文件引用中的引号或转义不完整")}
        if !token.isEmpty {fields.append(token)}
        return fields
    }
    static func attachment(_ option:String,_ file:String,relativeTo directory:URL)throws->Data{
        let url=URL(fileURLWithPath:file,relativeTo:directory).standardizedFileURL
        let label="\(option) · \(url.lastPathComponent)"
        guard url.resolvingSymlinksInPath().path==url.path else{throw Failure("请使用真实文件，不能引用符号链接：\(label)")}
        let fd=open(url.path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
        guard fd>=0 else{throw Failure("找不到或无法读取 \(label)，请检查相对于配置文件的路径")}
        let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer{try? handle.close()}
        var info=stat()
        guard fstat(fd,&info)==0,(info.st_mode & S_IFMT)==S_IFREG,info.st_size>0,info.st_size<=4194304 else{throw Failure("附件必须是 4 MB 以内的普通文件：\(label)")}
        let data=try handle.read(upToCount:4194305) ?? Data()
        guard data.count==info.st_size else{throw Failure("附件读取未完成：\(label)")}
        let text=String(decoding:data,as:UTF8.self)
        let valid:Bool
        switch option{
        case "pkcs12": valid=["p12","pfx"].contains(url.pathExtension.lowercased()) && data.first==0x30
        case "ca","cert","extra-certs":valid=text.contains("-----BEGIN CERTIFICATE-----")
        case "key":valid=["PRIVATE KEY","ENCRYPTED PRIVATE KEY","RSA PRIVATE KEY","EC PRIVATE KEY"].contains{text.contains("-----BEGIN "+$0+"-----")}
        case "tls-crypt-v2":valid=text.contains("-----BEGIN OpenVPN tls-crypt-v2 client key-----")
        default:valid=text.contains("-----BEGIN OpenVPN Static key V1-----")
        }
        guard valid else{throw Failure("不是支持的证书或密钥格式：\(label)")}
        return data
    }
    static func requiresAccount(_ path:String)throws->Bool{
        let text=try String(contentsOfFile:path,encoding:.utf8).trimmingCharacters(in:CharacterSet(charactersIn:"\u{FEFF}"))
        return text.split(whereSeparator:{$0.isNewline}).contains{line in
            line.split(whereSeparator:{$0.isWhitespace}).first=="auth-user-pass"
        }
    }
    static func copy(_ path:String,into base:URL) throws -> URL {
        let url=URL(fileURLWithPath:path)
        guard ["ovpn","conf"].contains(url.pathExtension.lowercased()) else{throw Failure("请选择 .ovpn 或 .conf 文件")}
        let text=try String(contentsOf:url,encoding:.utf8).replacingOccurrences(of:"\r\n",with:"\n").trimmingCharacters(in:CharacterSet(charactersIn:"\u{FEFF}"))
        let folder=base.appendingPathComponent(UUID().uuidString)
        let fm=FileManager.default
        try fm.createDirectory(at:folder,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        var saved=false
        defer{if !saved{try? fm.removeItem(at:folder)}}
        var output=[String](),block="",remote=false,device=false
        var copied=Set<String>()
        for raw in text.components(separatedBy:"\n"){
            let line=raw.trimmingCharacters(in:.whitespacesAndNewlines)
            guard !line.contains("\0") else{throw Failure("无效配置")}
            if !block.isEmpty {
                if line.hasPrefix("</") {
                    guard line=="</\(block)>" else{throw Failure("证书区块格式错误")}
                    block=""
                }
                output.append(line);continue
            }
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";"){continue}
            if line.hasPrefix("<"),line.hasSuffix(">"){
                block=String(line.dropFirst().dropLast())
                guard blocks.contains(block) else{throw Failure("不支持该内嵌区块")}
                output.append(line);continue
            }
            let fields=line.split(whereSeparator:{$0.isWhitespace}).map(String.init)
            guard let opt=fields.first else{continue}
            if ["redirect-gateway","redirect-private","route","route-ipv6","dhcp-option","block-outside-dns","register-dns","setenv","setenv-safe"].contains(opt){continue}
            if opt=="auth-retry-nointeract"{throw Failure("无效参数 auth-retry-nointeract，请使用 auth-retry nointeract")}
            guard allowed.contains(opt),!line.contains("\r"),!line.hasSuffix("\\") else{throw Failure("不支持或不安全的配置项：\(opt.prefix(40))")}
            if opt=="http-proxy" || opt=="socks-proxy" {
                let args=try arguments(line)
                guard args.count==3,args[1].range(of:"^[a-zA-Z0-9._:-]+$",options:.regularExpression) != nil,let port=UInt16(args[2]),port>0 else{throw Failure("代理仅支持主机和端口，不支持凭据文件")}
                output.append(opt+" "+args[1]+" "+String(port))
                continue
            }
            if opt=="static-challenge" {
                let args=try arguments(line)
                guard args.count==3,["0","1"].contains(args[2]),copied.insert(opt).inserted else{throw Failure("静态挑战格式错误")}
            }
            if opt=="dev"{device=fields.count>1 && ["tap","tun"].contains(fields[1])}
            if opt=="remote"{remote=fields.count>1}
            if opt=="auth-user-pass"{output.append(opt);continue}
            if blocks.contains(opt) || opt=="pkcs12" {
                let args=try arguments(line)
                guard args.count==2 || (opt=="tls-auth" && args.count==3 && ["0","1"].contains(args[2])) else{throw Failure("文件引用无效：\(opt)，带空格的路径请加引号")}
                guard copied.insert(opt).inserted else{throw Failure("重复的文件引用：\(opt)")}
                let data=try attachment(opt,args[1],relativeTo:url.deletingLastPathComponent())
                let dest=folder.appendingPathComponent(opt+(opt=="pkcs12" ? ".p12":".pem"))
                try data.write(to:dest,options:.withoutOverwriting)
                try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:dest.path)
                output.append(opt+" "+dest.lastPathComponent+(args.count==3 ? " "+args[2]:""))
            }else{output.append(line)}
        }
        guard block.isEmpty,device,remote else{throw Failure("需要完整的 dev tap 或 dev tun 及 remote 配置")}
        if copied.contains("static-challenge") && !output.contains("auth-user-pass"){throw Failure("静态挑战需要 auth-user-pass")}
        let dest=folder.appendingPathComponent("client.ovpn")
        try (output.joined(separator:"\n")+"\n").write(to:dest,atomically:true,encoding:.utf8)
        try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:dest.path)
        saved=true;return dest
    }
    static func clean(_ path:String,base:URL){
        let file=URL(fileURLWithPath:path).standardizedFileURL
        let root=file.deletingLastPathComponent()
        guard file.lastPathComponent=="client.ovpn",UUID(uuidString:root.lastPathComponent) != nil,root.deletingLastPathComponent().path==base.path else{return}
        try? FileManager.default.removeItem(at:root)
    }
}
