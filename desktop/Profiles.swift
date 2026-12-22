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
struct Editor:View{
    @ObservedObject var vpn:VPN
    @ObservedObject var draft:Draft
    var body:some View{
        VStack(alignment:.leading,spacing:8){
            Label(draft.index==nil ? "导入 OpenVPN 线路":"编辑线路",systemImage:draft.index==nil ? "square.and.arrow.down":"pencil.circle").font(.title2.bold())
            Label("线路配置",systemImage:"network").foregroundStyle(.secondary)
            HStack{
                TextField("配置文件路径（.ovpn / .conf）",text:$draft.value.path)
                Button{draft.choose()}label:{Label("选择文件…",systemImage:"folder")}
            }
            TextField("线路名称",text:$draft.value.name)
            SecureField(draft.value.keyCredential == nil ? "私钥或 PKCS#12 密码（可选）":"私钥密码（留空保留，换文件需重填）",text:$draft.keyPassword)
            Divider()
            Label("登录凭据",systemImage:"person.crop.circle").foregroundStyle(.secondary)
            if draft.value.certOnly==true{
                Label("只使用客户端证书，无需用户名和密码",systemImage:"checkmark.seal.fill").foregroundStyle(.secondary)
                Button("改用账号登录"){draft.value.certOnly=false}
            }else{
            TextField(draft.value.source==nil ? "用户名":"用户名（留空沿用原凭据）",text:$draft.value.username)
            Picker("认证方式",selection:$draft.value.dynamic){
                Text("静态密码").tag(false);Text("动态验证码 TOTP").tag(true)
            }.pickerStyle(.segmented).onChange(of:draft.value.dynamic){_,_ in draft.secret=""}
            SecureField(draft.value.dynamic ? "Base32 密钥（非六位验证码）":"密码",text:$draft.secret)
            if draft.value.dynamic {
                SecureField(draft.value.prefixCredential == nil ? "验证码前的固定密码（可选）":"固定密码（留空保留）",text:$draft.prefix)
            }
            Text(draft.index==nil ? "密码或 TOTP 密钥保存在本机钥匙串。":"留空保留原密码。更换账号、配置或认证方式时需重新填写。").font(.caption).foregroundStyle(.secondary)
            }
            if !draft.error.isEmpty{Text(draft.error).foregroundStyle(.red).lineLimit(2)}
            Spacer(minLength:0)
            HStack{
                if let i=draft.index{Button("删除线路",role:.destructive){vpn.remove(i)}}
                Spacer()
                Button("取消"){vpn.draft=nil}.keyboardShortcut(.cancelAction)
                Button("保存"){do{try vpn.save(draft)}catch{draft.error=error.localizedDescription}}
                if draft.index==nil {
                    Button("导入并连接"){do{try vpn.save(draft,connect:true)}catch{draft.error=error.localizedDescription}}.keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent)
                }
            }
        }.textFieldStyle(.roundedBorder).controlSize(.large).padding(24).padding(.top,10)
    }
}
