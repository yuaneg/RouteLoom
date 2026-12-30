import Foundation
import Security

extension Profile {
    var savedKeys: Set<String> { Set([credential,keyCredential,prefixCredential].compactMap{$0}) }
    var storageSummary: String {
        var items=[String]()
        if certOnly == true { items.append("客户端证书") }
        if credential != nil { items.append(dynamic ? "TOTP 密钥":"密码") }
        if prefixCredential != nil { items.append("固定密码") }
        if keyCredential != nil { items.append("私钥密码") }
        return items.isEmpty ? "尚未保存凭据" : items.joined(separator:" · ")
    }
}

extension Vault {
    // Only look up item metadata. Never fetch secrets to populate settings.
    static func accounts() throws -> Set<String> {
        var q=query("")
        q.removeValue(forKey:kSecAttrAccount as String)
        q[kSecReturnAttributes as String]=true
        q[kSecMatchLimit as String]=kSecMatchLimitAll
        var result:CFTypeRef?
        let status=SecItemCopyMatching(q as CFDictionary,&result)
        if status==errSecItemNotFound {return []}
        guard status==errSecSuccess,let rows=result as? [[String:Any]] else{
            throw Failure("无法检查钥匙串（\(status)）")
        }
        return Set(rows.compactMap{$0[kSecAttrAccount as String] as? String})
    }
    // Only UUID references are retained for a user-requested retry. A failed
    // deletion never restores references to keys that were already removed.
    static var pending: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey:"pendingKeyCleanup") ?? []) }
        set { UserDefaults.standard.set(Array(newValue), forKey:"pendingKeyCleanup") }
    }
    static func retired(_ ids:Set<String>, keeping:[Profile]) -> Set<String> {
        ids.subtracting(keeping.flatMap { $0.savedKeys })
    }
    static func retire(_ ids:Set<String>, keeping:[Profile]) throws {
        let unused = retired(ids, keeping:keeping)
        guard !unused.isEmpty else {return}
        pending.formUnion(unused)
        try erase(unused)
        pending.subtract(unused)
    }
    static func erase(_ ids:Set<String>)throws{
        for id in ids {
            let status=SecItemDelete(query(id) as CFDictionary)
            guard status==errSecSuccess || status==errSecItemNotFound else{
                throw Failure("钥匙串清理未完成（\(status)），请在“钥匙串访问”中检查。")
            }
        }
        guard try accounts().isDisjoint(with:ids) else{throw Failure("钥匙串中仍有未删除的条目")}
    }
}

enum Cleanup {
    static let label=AppIdentity.helper
    static let helperPaths=[
        "/Library/LaunchDaemons/\(label).plist",
        "/Library/PrivilegedHelperTools/\(label)",
        "/Library/PrivilegedHelperTools/\(AppIdentity.bundleId).users",
        "/var/run/\(AppIdentity.bundleId).sock"
    ]
    static var helperChecks:String {
        """
        launchctl print system/\(label)
        xattr \(helperPaths[1])
        xattr \(helperPaths[0])
        """
    }
    static var helperGuide:String {
        let plist = helperPaths[0], tool = helperPaths[1]
        return """
        第一步  检查服务和文件属性

        \(helperChecks)

        如果文件缺失，请回到「设置 → 网络助手管理」重新安装。不要直接粘贴整页内容。

        可选  处理隔离属性

        没有显示 com.apple.quarantine 时，跳过本段。以下命令会删除对应文件的隔离标记。仅在管理员已核实安装包来源、校验值及已安装文件可信，并允许解除隔离后，才对带有该标记的文件执行对应命令。无法确认时请停止。

        sudo xattr -d com.apple.quarantine \(tool)
        sudo xattr -d com.apple.quarantine \(plist)

        第二步  重新加载已安装的服务

        若第一步提示找不到服务，跳过 bootout。若服务正在运行，先执行

        sudo launchctl bootout system \(plist)

        再依次执行

        sudo launchctl bootstrap system \(plist)
        sudo launchctl kickstart -k system/\(label)
        launchctl print system/\(label)

        第三步  看到 state = running 后，重新打开应用并连接。若任一命令报错，请停止操作，记录报错并联系管理员。请勿发送管理员密码或 VPN 凭据。
        """
    }
    static var helperExists:Bool {helperPaths.contains{FileManager.default.fileExists(atPath:$0)}}
    static var enrolled:Bool {
        let ids=try? String(contentsOfFile:helperPaths[2],encoding:.utf8)
        return ids?.split(separator:"\n").contains(Substring(String(getuid()))) == true
    }
    static func removeHelper() throws {
        guard helperExists else{return}
        guard let script=Bundle.main.url(forResource:"uninstall",withExtension:"sh") else{throw Failure("缺少卸载脚本")}
        let task=Process()
        task.executableURL=URL(fileURLWithPath:"/usr/bin/osascript")
        task.arguments=["-e","""
        on run argv
        do shell script "/bin/sh " & quoted form of (item 1 of argv) with prompt (item 2 of argv) with administrator privileges
        end run
        ""","--",script.path,"移除本机所有用户共用的 \(AppIdentity.name) 网络助手和授权记录。"]
        try task.run()
        task.waitUntilExit()
        guard task.terminationStatus==0,!helperExists else{throw Failure("已取消或网络助手未完全移除，请检查系统服务。")}
    }
    static func cleanFiles(base:URL,profiles:Bool,cache:Bool)throws{
        let fm=FileManager.default
        guard fm.fileExists(atPath:base.path) else{return}
        guard base.standardizedFileURL.path==base.resolvingSymlinksInPath().path else{
            throw Failure("数据目录包含符号链接，请手动检查。")
        }
        for url in try fm.contentsOfDirectory(at:base,includingPropertiesForKeys:nil){
            let name=url.lastPathComponent
            let managed=UUID(uuidString:name) != nil && (try? url.resourceValues(forKeys:[.isSymbolicLinkKey]).isSymbolicLink)==false && fm.fileExists(atPath:url.appendingPathComponent("client.ovpn").path)
            if (profiles && name=="LearnedDomains") || (profiles && (name=="profiles.json" || managed)) ||
                (cache && ["Counters","Pushed",".DS_Store"].contains(name)) {
                try fm.removeItem(at:url)
            }
        }
        if try fm.contentsOfDirectory(atPath:base.path).isEmpty {try fm.removeItem(at:base)}
    }
}
