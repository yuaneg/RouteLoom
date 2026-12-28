import AppKit
import SwiftUI
import Security
import UniformTypeIdentifiers

enum AppIdentity {
    static func value(_ key:String)->String {
        if let value=Bundle.main.object(forInfoDictionaryKey:key) as? String { return value }
        // Standalone Swift tests run outside a bundled app.
        return ProcessInfo.processInfo.processName
    }
    static let bundleId=value("CFBundleIdentifier")
    static let client=value("ClientExecutable")
    static let helper=value("NetworkHelperLabel")
    static let folder=value("ProfileDirectory")
    static let name = Bundle.main.object(forInfoDictionaryKey:"CFBundleDisplayName") as? String
        ?? ProcessInfo.processInfo.processName
}

struct Profile: Codable,Identifiable {
    var id=UUID().uuidString
    var name="",path="",username=""
    var dynamic=false
    var certOnly:Bool?
    var smartDNS:Bool?
    var healthTarget:String?
    static func parseHealthTarget(_ value:String?) throws -> String? {
        let text=(value ?? "").trimmingCharacters(in:.whitespacesAndNewlines)
        if text.isEmpty { return nil }
        let parts=text.split(separator:":",omittingEmptySubsequences:false)
        var addr=in_addr()
        guard parts.count == 2, !text.contains("\0"), inet_pton(AF_INET,String(parts[0]),&addr) == 1,
              parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
              let port=UInt16(parts[1]),port>0 else {
            throw Failure("请填写内网 IPv4 和端口，如 10.0.0.8:443")
        }
        let ip=UInt32(bigEndian:addr.s_addr)
        guard ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8 else {
            throw Failure("健康检测仅支持私有 IPv4 地址")
        }
        return "\(parts[0]):\(port)"
    }
    // A missing field in an existing store denotes the original all-query policy.
    var inspectAllDNS:Bool? = false
    var smartDNSEnabled:Bool { smartDNS ?? true }
    var multiVPNDNS:Bool? = true
    var dnsOnlyDomains:[String]?
    // Existing system and explicitly split profiles keep their narrower scope.
    var multiVPNEnabled:Bool { smartDNSEnabled && (multiVPNDNS ?? (inspectAllDNS != false)) }
    static func parseDNSDomains(_ text:String)throws->[String] {
        let domains=try parseDomains(text)
        guard domains.count<=16,!domains.contains(where:{$0.hasPrefix("*.")}) else {
            throw Failure("最多填写 16 个专用域名，包含子域名，无需添加 *.")
        }
        return domains
    }
    static let defaultProxyDomain = "*.300.cn"
    var proxyBypass:Bool?
    var proxyDomains:[String]?
    var effectiveProxyDomains:[String]? {
        guard proxyBypass != false else { return nil }
        guard let proxyDomains, !proxyDomains.isEmpty else { return [Self.defaultProxyDomain] }
        return proxyDomains
    }
    static func parseDomains(_ text:String)throws->[String] {
        var result=[String]()
        for raw in text.lowercased().split(whereSeparator:{$0.isWhitespace || $0=="," || $0=="，"}) {
            var value=String(raw)
            let wildcard=value.hasPrefix("*.")
            if wildcard{value.removeFirst(2)}
            if value.hasSuffix("."){value.removeLast()}
            let labels=value.split(separator:".",omittingEmptySubsequences:false)
            guard value.utf8.count<=253,labels.count>1,
                  labels.last?.contains(where:{$0.isLetter}) == true,
                  labels.allSatisfy({label in
                      (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                      label.allSatisfy{$0.isASCII && ($0.isLetter || $0.isNumber || $0=="-")}
                  }) else {throw Failure("请填写完整域名，如 corp.example，不要包含网址路径或端口")}
            if wildcard{value="*."+value}
            if !result.contains(value){result.append(value)}
        }
        guard result.count<=32 else{throw Failure("最多填写 32 个域名")}
        return result
    }
    var keyCredential:String?,prefixCredential:String?
    var credential:String?
    static let folder=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support").appendingPathComponent(AppIdentity.folder)
    static let file=folder.appendingPathComponent("profiles.json")
    struct Store: Codable {
        let format: String
        let profiles: [Profile]
        static func decode(_ data:Data)throws->[Profile] {
            let store=try JSONDecoder().decode(Self.self,from:data)
            guard store.format=="RouteLoom/2" else{throw Failure("线路格式不受支持")}
            return store.profiles.map { saved in
                var p = saved
                p.multiVPNDNS = p.multiVPNEnabled
                if p.inspectAllDNS == nil {
                    p.inspectAllDNS = true
                    if p.proxyBypass != false { p.proxyDomains = p.effectiveProxyDomains }
                }
                return p
            }
        }
    }
    static func load() throws->[Profile] {
        if !FileManager.default.fileExists(atPath:file.path){return []}
        return try Store.decode(Data(contentsOf:file))
    }
    static func save(_ list:[Profile])throws{
        try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let encoder=JSONEncoder();encoder.outputFormatting=[.prettyPrinted,.sortedKeys]
        // Finish permissions before publishing. A failed save must leave the
        // old list intact so the caller can safely discard provisional keys.
        let temp = folder.appendingPathComponent(UUID().uuidString + ".tmp")
        defer { try? FileManager.default.removeItem(at:temp) }
        try encoder.encode(Store(format:"RouteLoom/2",profiles:list)).write(to:temp,options:.withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:temp.path)
        guard rename(temp.path, file.path) == 0 else { throw Failure("无法更新线路列表") }
    }
    static var preferMihomoDNS:Bool {
        get { !UserDefaults.standard.bool(forKey:"disableMihomoDNS") }
        set { UserDefaults.standard.set(!newValue,forKey:"disableMihomoDNS") }
    }
    func payload(preferMihomo:Bool=Profile.preferMihomoDNS)throws->Data{
        var fields=try JSONSerialization.jsonObject(with:JSONEncoder().encode(self)) as! [String:Any]
        fields["proxyDomains"]=effectiveProxyDomains
        fields["smartDNS"]=smartDNSEnabled
        fields["multiVPNDNS"]=multiVPNEnabled
        fields["mihomoDNS"]=multiVPNEnabled && preferMihomo
        fields["inspectAllDNS"]=multiVPNEnabled || inspectAllDNS == true
        if !multiVPNEnabled { fields.removeValue(forKey:"dnsOnlyDomains") }
        if let credential {fields["secret"]=try Vault.read(credential)}
        if let keyCredential {fields["keyPassword"]=try Vault.read(keyCredential)}
        if dynamic,let prefixCredential {fields["otpPrefix"]=try Vault.read(prefixCredential)}
        return try JSONSerialization.data(withJSONObject:fields)+Data([10])
    }
}
enum Vault {
    static func query(_ id:String)->[String:Any]{
        [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:AppIdentity.bundleId,kSecAttrAccount as String:id]
    }
    static func store(_ value:String)throws->String{
        let key=UUID().uuidString
        var q=query(key);q[kSecValueData as String]=Data(value.utf8)
        let code=SecItemAdd(q as CFDictionary,nil)
        guard code==errSecSuccess else{throw Failure("无法保存到钥匙串（\(code)）")}
        return key
    }
    static func read(_ id:String)throws->String{
        var q=query(id);q[kSecReturnData as String]=true
        var result:CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary,&result)==errSecSuccess,let data=result as? Data,let s=String(data:data,encoding:.utf8) else{throw Failure("无法读取钥匙串，请重新填写凭据")}
        return s
    }
    static func remove(_ id:String?){if let id{SecItemDelete(query(id) as CFDictionary)}}
}
@MainActor final class Draft:ObservableObject {
    @Published var value:Profile
    @Published var secret=""
    @Published var keyPassword=""
    @Published var prefix=""
    @Published var domains:String
    @Published var dnsDomains:String
    @Published var showAdvanced=false
    @Published var error=""
    let index:Int?
    init(_ p:Profile,_ i:Int?){
        value=p;index=i
        domains=p.proxyDomains?.joined(separator:", ") ?? ""
        dnsDomains=p.dnsOnlyDomains?.joined(separator:", ") ?? ""
    }
    func detectLogin(){
        guard let required=try? Importer.requiresAccount(value.path) else{return}
        value.certOnly = !required
        if !required{value.dynamic=false;value.username="";secret=""}
    }
    func choose(){
        let dialog=NSOpenPanel()
        dialog.allowedContentTypes=["ovpn","conf"].compactMap{UTType(filenameExtension:$0)}
        dialog.allowsMultipleSelection=false
        if dialog.runModal() == .OK,let url=dialog.url{
            value.path=url.path;detectLogin()
            if value.name.isEmpty{value.name=url.deletingPathExtension().lastPathComponent}
        }
    }
}
