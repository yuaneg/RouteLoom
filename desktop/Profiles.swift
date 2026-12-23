import AppKit
import SwiftUI
import Security
import UniformTypeIdentifiers

struct Profile: Codable,Identifiable {
    var id=UUID().uuidString
    var name="",path="",username=""
    var dynamic=false
    var certOnly:Bool?
    var keyCredential:String?,prefixCredential:String?
    var source:String?,otpName:String?,otpFile:String?,credential:String?
    static let folder=FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/DualVPN")
    static let file=folder.appendingPathComponent("profiles.json")
    static func load() throws->[Profile] {
        if !FileManager.default.fileExists(atPath:file.path){return []}
        return try JSONDecoder().decode([Profile].self,from:Data(contentsOf:file))
    }
    static func save(_ list:[Profile])throws{
        try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let encoder=JSONEncoder();encoder.outputFormatting=[.prettyPrinted,.sortedKeys]
        try encoder.encode(list).write(to:file,options:.atomic)
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
    }
    func payload()throws->Data{
        var fields=try JSONSerialization.jsonObject(with:JSONEncoder().encode(self)) as! [String:Any]
        if let credential {fields["secret"]=try Vault.read(credential)}
        if let keyCredential {fields["keyPassword"]=try Vault.read(keyCredential)}
        if dynamic,let prefixCredential {fields["otpPrefix"]=try Vault.read(prefixCredential)}
        return try JSONSerialization.data(withJSONObject:fields)+Data([10])
    }
}
enum Vault {
    static func query(_ id:String)->[String:Any]{
        [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"local.yuaneg.dualvpn",kSecAttrAccount as String:id]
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
    @Published var error=""
    let index:Int?
    init(_ p:Profile,_ i:Int?){value=p;index=i}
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
