import SwiftUI

struct Editor:View{
    @ObservedObject var vpn:VPN
    @ObservedObject var draft:Draft

    var body:some View{
        VStack(alignment:.leading,spacing:8){
            Label(draft.index==nil ? "导入 OpenVPN 线路":"编辑线路",systemImage:draft.index==nil ? "square.and.arrow.down":"pencil.circle").font(.title2.bold())
            ScrollView {
                VStack(alignment:.leading,spacing:8) {
                    Label("线路配置",systemImage:"network").foregroundStyle(.secondary)
                    HStack{
                        TextField("配置文件路径（.ovpn / .conf）",text:$draft.value.path)
                        Button{draft.choose()}label:{Label("选择文件…",systemImage:"folder")}
                    }
                    TextField("线路名称",text:$draft.value.name)
                    Divider()
                    Label("登录凭据",systemImage:"person.crop.circle").foregroundStyle(.secondary)
                    if draft.value.certOnly==true{
                        Label("只使用客户端证书，无需用户名和密码",systemImage:"checkmark.seal.fill").foregroundStyle(.secondary)
                        Button("改用账号登录"){draft.value.certOnly=false}
                    }else{
                        TextField("用户名",text:$draft.value.username)
                        Picker("认证方式",selection:$draft.value.dynamic){
                            Text("静态密码").tag(false);Text("动态验证码 TOTP").tag(true)
                        }.pickerStyle(.segmented).onChange(of:draft.value.dynamic){_,_ in draft.secret=""}
                        SecureField(draft.value.dynamic ? "Base32 密钥（非六位验证码）":"密码",text:$draft.secret)
                        Text(draft.index==nil ? "密码或 TOTP 密钥保存在本机钥匙串。":"留空保留原密码。更换账号、配置或认证方式时需重新填写。").font(.caption).foregroundStyle(.secondary)
                    }
                    Divider()
                    DisclosureGroup(isExpanded:$draft.showAdvanced) {
                        VStack(alignment:.leading,spacing:8) {
                            Toggle(isOn:Binding(get:{draft.value.proxyBypass ?? true},set:{draft.value.proxyBypass=$0})) {
                                Label("自动绕过系统代理",systemImage:"arrow.triangle.branch")
                            }.toggleStyle(.switch)
                            if draft.value.proxyBypass != false {
                                TextField("额外域名（可选），如 corp.example",text:$draft.domains)
                                Text("自动学习 ClashX Meta 直连失败的域名，随线路保留。重连时重新验证，首次失败可刷新重试。额外域名可留空，手填时包含子域。").font(.caption).foregroundStyle(.secondary)
                            }
                            Divider()
                            SecureField(draft.value.keyCredential == nil ? "私钥或 PKCS#12 密码（可选）":"私钥密码（留空保留，换文件需重填）",text:$draft.keyPassword)
                            if draft.value.certOnly != true && draft.value.dynamic {
                                SecureField(draft.value.prefixCredential == nil ? "验证码前的固定密码（可选）":"固定密码（留空保留）",text:$draft.prefix)
                            }
                        }.padding(.top,4)
                    } label: {
                        Label("高级设置",systemImage:"slider.horizontal.3")
                    }
                }.padding(3)
            }.scrollBounceBehavior(.basedOnSize)
            if !draft.error.isEmpty{Text(draft.error).foregroundStyle(.red).lineLimit(2)}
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
